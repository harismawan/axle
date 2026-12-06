use arc_swap::ArcSwap;
use axle::config::{GatewayConfig, LogFormat};
use axle::proxy::GatewayState;
use axle::server::{
    build_tls_acceptor, reload_state_from_file_with_tls, run_server_with_tls_holder,
    TlsAcceptorHolder,
};
use clap::{Parser, Subcommand};
use mimalloc::MiMalloc;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Parser)]
#[command(
    name = "axle",
    version,
    about = "High-performance stateless YAML-configured API Gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the API gateway server (supports SIGHUP zero-downtime config reload)
    Run {
        /// Path to the YAML configuration file
        #[arg(short, long, default_value = "axle.yaml")]
        config: PathBuf,
    },
    /// Validate configuration syntax, routes, and backend definitions (dry run)
    Check {
        /// Path to the YAML configuration file
        #[arg(short, long, default_value = "axle.yaml")]
        config: PathBuf,
    },
}

fn init_logging(level: &str, format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    match format {
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .init();
        }
        LogFormat::Pretty => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .compact()
                .init();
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
        let Ok(mut sighup) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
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
    let cli = Cli::parse();

    match cli.command {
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

            init_logging(&cfg.logging.level, cfg.logging.format);

            let state = match GatewayState::from_config(&cfg) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };

            let tls_acceptor = match &cfg.server.tls {
                Some(tls_cfg) => match build_tls_acceptor(tls_cfg) {
                    Ok(a) => Some(a),
                    Err(e) => {
                        eprintln!("TLS ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };

            let holder = Arc::new(ArcSwap::from_pointee(state));
            let tls_holder = Arc::new(ArcSwap::from_pointee(tls_acceptor));

            #[cfg(unix)]
            spawn_sighup_reloader(Arc::clone(&holder), Arc::clone(&tls_holder), config);

            if let Err(e) =
                run_server_with_tls_holder(holder, tls_holder, shutdown_signal()).await
            {
                eprintln!("SERVER ERROR: {e}");
                return ExitCode::FAILURE;
            }

            ExitCode::SUCCESS
        }
    }
}
