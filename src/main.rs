use arc_swap::ArcSwap;
use axle::config::GatewayConfig;
use axle::proxy::GatewayState;
use axle::server::{
    build_tls_acceptor, reload_state_from_file_with_tls, run_server_with_tls_holder,
    TlsAcceptorHolder,
};
use axle::telemetry::init_logging_and_tracing;
use mimalloc::MiMalloc;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tracing::{error, info};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

const VERSION: &str = env!("CARGO_PKG_VERSION");

enum Commands {
    Run { config: PathBuf },
    Check { config: PathBuf },
}

fn print_usage() {
    println!(
        "\
High-performance stateless YAML-configured API Gateway

Usage: axle <COMMAND>

Commands:
  run    Start the API gateway server (supports SIGHUP zero-downtime config reload)
  check  Validate configuration syntax, routes, and backend definitions (dry run)

Options:
  -h, --help     Print help
  -V, --version  Print version"
    );
}

fn print_subcommand_usage(subcmd: &str) {
    let about = match subcmd {
        "run" => "Start the API gateway server (supports SIGHUP zero-downtime config reload)",
        _ => "Validate configuration syntax, routes, and backend definitions (dry run)",
    };
    println!(
        "\
{about}

Usage: axle {subcmd} [OPTIONS]

Options:
  -c, --config <CONFIG>  Path to the YAML configuration file [default: axle.yaml]
  -h, --help             Print help"
    );
}

fn parse_config_flag(
    subcmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Result<PathBuf, i32> {
    let mut config = PathBuf::from("axle.yaml");
    while let Some(arg) = args.next() {
        let s = arg.to_string_lossy();
        match s.as_ref() {
            "-h" | "--help" => {
                print_subcommand_usage(subcmd);
                return Err(0);
            }
            "-c" | "--config" => {
                let Some(val) = args.next() else {
                    eprintln!(
                        "error: a value is required for '{s} <CONFIG>' but none was supplied"
                    );
                    return Err(2);
                };
                config = PathBuf::from(val);
            }
            _ => {
                if let Some(rest) = s.strip_prefix("--config=") {
                    config = PathBuf::from(rest);
                } else {
                    eprintln!("error: unexpected argument '{s}'");
                    return Err(2);
                }
            }
        }
    }
    Ok(config)
}

fn parse_cli() -> Result<Commands, i32> {
    let mut args = std::env::args_os().skip(1);
    let Some(first) = args.next() else {
        print_usage();
        return Err(2);
    };
    match first.to_string_lossy().as_ref() {
        "-h" | "--help" => {
            print_usage();
            Err(0)
        }
        "-V" | "--version" => {
            println!("axle {VERSION}");
            Err(0)
        }
        "run" => parse_config_flag("run", args).map(|config| Commands::Run { config }),
        "check" => parse_config_flag("check", args).map(|config| Commands::Check { config }),
        other => {
            eprintln!(
                "error: unrecognized subcommand '{other}'\n\nFor more information, try '--help'."
            );
            Err(2)
        }
    }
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
