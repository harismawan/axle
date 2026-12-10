use arc_swap::ArcSwap;
use axle::config::GatewayConfig;
use axle::proxy::GatewayState;
use axle::server::{
    build_tls_acceptor, reload_state_from_file_with_tls, run_server_with_tls_holder,
    TlsAcceptorHolder,
};
use axle::telemetry::init_logging_and_tracing;
use mimalloc::MiMalloc;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tracing::{error, info};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const TOP_USAGE: &str = "\
High-performance stateless YAML-configured API Gateway

Usage: axle <COMMAND>

Commands:
  run    Start the API gateway server (supports SIGHUP zero-downtime config reload)
  check  Validate configuration syntax, routes, and backend definitions (dry run)
  help   Print this message or the help of the given subcommand

Options:
  -h, --help     Print help
  -V, --version  Print version";

#[derive(Debug, PartialEq, Eq)]
enum Commands {
    Run { config: PathBuf },
    Check { config: PathBuf },
}

fn subcommand_usage(subcmd: &str) -> String {
    let about = match subcmd {
        "run" => "Start the API gateway server (supports SIGHUP zero-downtime config reload)",
        _ => "Validate configuration syntax, routes, and backend definitions (dry run)",
    };
    format!(
        "\
{about}

Usage: axle {subcmd} [OPTIONS]

Options:
  -c, --config <CONFIG>  Path to the YAML configuration file [default: axle.yaml]
  -h, --help             Print help"
    )
}

/// Strip a valid ASCII prefix from an `OsStr` without forcing UTF-8 conversion of the suffix.
fn strip_ascii_prefix(arg: &OsStr, prefix: &str) -> Option<PathBuf> {
    let bytes = arg.as_encoded_bytes();
    let suffix = bytes.strip_prefix(prefix.as_bytes())?;
    // SAFETY: `prefix` is valid ASCII so splitting immediately after it preserves
    // `OsStr`'s platform encoding invariants on the remainder `suffix`.
    let os_suffix = unsafe { OsStr::from_encoded_bytes_unchecked(suffix) };
    Some(PathBuf::from(os_suffix))
}

fn parse_config_flag(
    subcmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Result<PathBuf, i32> {
    let mut config = PathBuf::from("axle.yaml");
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            println!("{}", subcommand_usage(subcmd));
            return Err(0);
        }
        if arg == "--" {
            if let Some(extra) = args.next() {
                eprintln!("error: unexpected argument '{}'", extra.to_string_lossy());
                return Err(2);
            }
            break;
        }
        if arg == "-c" || arg == "--config" {
            let Some(val) = args.next() else {
                eprintln!(
                    "error: a value is required for '{} <CONFIG>' but none was supplied",
                    arg.to_string_lossy()
                );
                return Err(2);
            };
            config = PathBuf::from(val);
            continue;
        }
        if let Some(rest) = strip_ascii_prefix(&arg, "--config=") {
            config = rest;
            continue;
        }
        if let Some(rest) = strip_ascii_prefix(&arg, "-c=") {
            config = rest;
            continue;
        }
        if let Some(rest) = strip_ascii_prefix(&arg, "-c") {
            if !rest.as_os_str().is_empty() {
                config = rest;
                continue;
            }
        }
        eprintln!("error: unexpected argument '{}'", arg.to_string_lossy());
        return Err(2);
    }
    Ok(config)
}

fn parse_cli_from(mut args: impl Iterator<Item = OsString>) -> Result<Commands, i32> {
    let Some(first) = args.next() else {
        eprintln!("{TOP_USAGE}");
        return Err(2);
    };
    if first == "-h" || first == "--help" {
        println!("{TOP_USAGE}");
        return Err(0);
    }
    if first == "-V" || first == "--version" {
        println!("axle {VERSION}");
        return Err(0);
    }
    if first == "help" {
        match args.next() {
            None => {
                println!("{TOP_USAGE}");
                return Err(0);
            }
            Some(sub) if sub == "run" => {
                println!("{}", subcommand_usage("run"));
                return Err(0);
            }
            Some(sub) if sub == "check" => {
                println!("{}", subcommand_usage("check"));
                return Err(0);
            }
            Some(other) => {
                eprintln!(
                    "error: unrecognized subcommand '{}'\n\nFor more information, try '--help'.",
                    other.to_string_lossy()
                );
                return Err(2);
            }
        }
    }
    if first == "run" {
        return parse_config_flag("run", args).map(|config| Commands::Run { config });
    }
    if first == "check" {
        return parse_config_flag("check", args).map(|config| Commands::Check { config });
    }
    eprintln!(
        "error: unrecognized subcommand '{}'\n\nFor more information, try '--help'.",
        first.to_string_lossy()
    );
    Err(2)
}

fn parse_cli() -> Result<Commands, i32> {
    parse_cli_from(std::env::args_os().skip(1))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(unix)]
fn spawn_sighup_reloader(
    holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
    config_path: PathBuf,
) {
    tokio::spawn(async move {
        let Ok(mut sighup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };

        while sighup.recv().await.is_some() {
            info!(config = %config_path.display(), "SIGHUP received, reloading configuration...");
            match reload_state_from_file_with_tls(&holder, Some(&tls_holder), &config_path) {
                Ok(_) => {
                    let loaded = holder.load();
                    info!(
                        endpoints = loaded.config.endpoints.len(),
                        "configuration reloaded successfully (zero downtime)"
                    );
                }
                Err(err) => {
                    error!(
                        error = %err,
                        "configuration reload failed; keeping previous active configuration"
                    );
                }
            }
        }
    });
}

#[tokio::main]
async fn main() -> ExitCode {
    let command = match parse_cli() {
        Ok(cmd) => cmd,
        Err(0) => return ExitCode::SUCCESS,
        Err(code) => return ExitCode::from(code as u8),
    };

    match command {
        Commands::Check { config } => match GatewayConfig::from_file(&config) {
            Ok(cfg) => match GatewayState::from_config_for_check(&cfg) {
                Ok(_) => {
                    println!(
                        "OK: '{}' is valid ({} endpoints, listen={})",
                        config.display(),
                        cfg.endpoints.len(),
                        cfg.server.listen
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Run { config } => {
            let cfg = match GatewayConfig::from_file(&config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };

            let telemetry_guard =
                match init_logging_and_tracing(&cfg.logging, &cfg.tracing, &cfg.name) {
                    Ok(g) => g,
                    Err(e) => {
                        eprintln!("TRACING ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };

            let state = match GatewayState::from_config(&cfg) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    telemetry_guard.shutdown();
                    return ExitCode::FAILURE;
                }
            };

            let tls_acceptor = match &cfg.server.tls {
                Some(tls_cfg) => match build_tls_acceptor(tls_cfg) {
                    Ok(a) => Some(a),
                    Err(e) => {
                        eprintln!("TLS ERROR: {e}");
                        telemetry_guard.shutdown();
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };

            let holder = Arc::new(ArcSwap::from_pointee(state));
            let tls_holder = Arc::new(ArcSwap::from_pointee(tls_acceptor));

            #[cfg(unix)]
            spawn_sighup_reloader(Arc::clone(&holder), Arc::clone(&tls_holder), config);

            let run_res = run_server_with_tls_holder(holder, tls_holder, shutdown_signal()).await;
            telemetry_guard.shutdown();

            if let Err(e) = run_res {
                eprintln!("SERVER ERROR: {e}");
                return ExitCode::FAILURE;
            }

            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os<'a>(args: &'a [&'a str]) -> impl Iterator<Item = OsString> + 'a {
        args.iter().map(OsString::from)
    }

    #[test]
    fn cli_parses_all_config_flag_forms() {
        assert_eq!(
            parse_cli_from(os(&["run"])),
            Ok(Commands::Run {
                config: PathBuf::from("axle.yaml")
            })
        );
        assert_eq!(
            parse_cli_from(os(&["check", "-c", "/etc/axle.yaml"])),
            Ok(Commands::Check {
                config: PathBuf::from("/etc/axle.yaml")
            })
        );
        assert_eq!(
            parse_cli_from(os(&["run", "--config=/tmp/a.yaml"])),
            Ok(Commands::Run {
                config: PathBuf::from("/tmp/a.yaml")
            })
        );
        assert_eq!(
            parse_cli_from(os(&["run", "-c=/tmp/b.yaml"])),
            Ok(Commands::Run {
                config: PathBuf::from("/tmp/b.yaml")
            })
        );
        assert_eq!(
            parse_cli_from(os(&["check", "-c/tmp/c.yaml", "--"])),
            Ok(Commands::Check {
                config: PathBuf::from("/tmp/c.yaml")
            })
        );
        assert_eq!(parse_cli_from(os(&["help", "check"])), Err(0));
        assert_eq!(parse_cli_from(os(&["--version"])), Err(0));
        assert_eq!(parse_cli_from(os(&[])), Err(2));
        assert_eq!(parse_cli_from(os(&["unknown"])), Err(2));
    }

    #[cfg(unix)]
    #[test]
    fn cli_preserves_non_utf8_config_path() {
        use std::os::unix::ffi::OsStrExt;
        let raw = OsStr::from_bytes(b"--config=/tmp/\xff.yaml");
        let args = vec![OsString::from("check"), raw.to_os_string()];
        assert_eq!(
            parse_cli_from(args.into_iter()),
            Ok(Commands::Check {
                config: PathBuf::from(OsStr::from_bytes(b"/tmp/\xff.yaml"))
            })
        );
    }
}
