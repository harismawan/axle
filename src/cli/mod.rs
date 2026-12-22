mod common;
#[cfg(feature = "k8s")]
mod kube;
#[cfg(feature = "pangolin")]
mod pangolin;

#[cfg(feature = "k8s")]
pub(crate) use kube::KubeCliArgs;
#[cfg(feature = "pangolin")]
pub(crate) use pangolin::PangolinCliArgs;

use common::strip_ascii_prefix;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq)]
pub(crate) enum Commands {
    Run {
        config: PathBuf,
    },
    Check {
        config: PathBuf,
    },
    #[cfg(feature = "k8s")]
    Kube(Box<KubeCliArgs>),
    #[cfg(feature = "pangolin")]
    Pangolin(Box<PangolinCliArgs>),
}

fn top_usage() -> String {
    let mut s = String::from(
        "High-performance stateless YAML-configured API Gateway\n\n\
Usage: axle <COMMAND>\n\n\
Commands:\n  \
run       Start the API gateway server (supports SIGHUP zero-downtime config reload)\n  \
check     Validate configuration syntax, routes, and backend definitions (dry run)\n",
    );
    #[cfg(feature = "k8s")]
    s.push_str("  kube      Run as an embedded Kubernetes Ingress & Gateway API controller\n");
    #[cfg(feature = "pangolin")]
    s.push_str("  pangolin  Run as a full drop-in Traefik replacement for Pangolin DMZ\n");
    s.push_str(
        "  help      Print this message or the help of the given subcommand\n\n\
Options:\n  \
-h, --help     Print help\n  \
-V, --version  Print version",
    );
    s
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

/// An argument that is not understood may still be, or contain, a URL with credentials.
fn shown_argument(arg: &OsStr) -> String {
    axle::config::redact_configured_url(&arg.to_string_lossy())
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
                eprintln!("error: unexpected argument '{}'", shown_argument(&extra));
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
        eprintln!("error: unexpected argument '{}'", shown_argument(&arg));
        return Err(2);
    }
    Ok(config)
}

pub(crate) fn parse_cli_from(mut args: impl Iterator<Item = OsString>) -> Result<Commands, i32> {
    let Some(first) = args.next() else {
        eprintln!("{}", top_usage());
        return Err(2);
    };
    if first == "-h" || first == "--help" {
        println!("{}", top_usage());
        return Err(0);
    }
    if first == "-V" || first == "--version" {
        println!("axle {VERSION}");
        return Err(0);
    }
    if first == "help" {
        match args.next() {
            None => {
                println!("{}", top_usage());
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
            #[cfg(feature = "k8s")]
            Some(sub) if sub == "kube" => {
                println!("{}", kube::KUBE_USAGE);
                return Err(0);
            }
            #[cfg(feature = "pangolin")]
            Some(sub) if sub == "pangolin" => {
                println!("{}", pangolin::PANGOLIN_USAGE);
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
    #[cfg(feature = "k8s")]
    if first == "kube" {
        return kube::parse_kube_flags(args).map(|k| Commands::Kube(Box::new(k)));
    }
    #[cfg(feature = "pangolin")]
    if first == "pangolin" {
        return pangolin::parse_pangolin_flags(args).map(|p| Commands::Pangolin(Box::new(p)));
    }
    eprintln!(
        "error: unrecognized subcommand '{}'\n\nFor more information, try '--help'.",
        first.to_string_lossy()
    );
    Err(2)
}

pub(crate) fn parse_cli() -> Result<Commands, i32> {
    parse_cli_from(std::env::args_os().skip(1))
}
