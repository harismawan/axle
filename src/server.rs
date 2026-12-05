use crate::config::{GatewayConfig, TlsConfig};
use crate::proxy::{handle_request, GatewayState};
use arc_swap::ArcSwap;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::fs::File;
use std::future::Future;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Once};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

static INIT_TLS_CRYPTO: Once = Once::new();

pub fn build_tls_acceptor(tls: &TlsConfig) -> std::io::Result<TlsAcceptor> {
    #[allow(deprecated)]
    INIT_TLS_CRYPTO.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });

    let cert_file = File::open(&tls.cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("no certificates found in '{}'", tls.cert_path),
        ));
    }

    let key_file = File::open(&tls.key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)?.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("no private key found in '{}'", tls.key_path),
        )
    })?;

    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;

    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Reload YAML configuration from disk into an existing `ArcSwap<GatewayState>` without downtime.
pub fn reload_state_from_file(
    holder: &ArcSwap<GatewayState>,
    path: &Path,
) -> Result<(), crate::config::ConfigError> {
    let new_cfg = GatewayConfig::from_file(path)?;
    reload_state_from_config(holder, &new_cfg)
}

/// Reload a parsed `GatewayConfig` into an existing `ArcSwap<GatewayState>`, preserving metrics.
pub fn reload_state_from_config(
    holder: &ArcSwap<GatewayState>,
    cfg: &GatewayConfig,
) -> Result<(), crate::config::ConfigError> {
    let current = holder.load();
    let metrics = Arc::clone(&current.metrics);
    let new_state = GatewayState::from_config_with_metrics(cfg, metrics)?;
    new_state.metrics.config_reloads.fetch_add(1, Ordering::Relaxed);
    holder.store(Arc::new(new_state));
    Ok(())
}

pub async fn run_server(
    state_holder: Arc<ArcSwap<GatewayState>>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let snapshot = state_holder.load();
    let listen_addr: SocketAddr = snapshot
        .config
        .server
        .listen
        .parse()
        .expect("listen address already validated");

    let tls_acceptor = match &snapshot.config.server.tls {
        Some(tls_cfg) => Some(build_tls_acceptor(tls_cfg)?),
        None => None,
    };

    let listener = TcpListener::bind(listen_addr).await?;
    info!(
        gateway = %snapshot.config.name,
        listen = %listen_addr,
        tls = tls_acceptor.is_some(),
        endpoints = snapshot.config.endpoints.len(),
        "axle gateway listening"
    );
    serve_with_listener(listener, state_holder, tls_acceptor, shutdown).await
}

pub async fn serve_with_listener(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_acceptor: Option<TlsAcceptor>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let initial = state_holder.load();
    let tcp_nodelay = initial.config.server.tcp_nodelay;
    let shutdown_timeout = initial.config.server.shutdown_timeout;
    drop(initial);

    tokio::pin!(shutdown);

    let mut active_tasks = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("shutdown signal received, draining connections...");
                let _ = shutdown_tx.send(true);
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!(error = %e, "failed to accept TCP connection");
                        continue;
                    }
                };

                if tcp_nodelay {
                    let _ = stream.set_nodelay(true);
                }

                let holder = Arc::clone(&state_holder);
                let mut conn_shutdown = shutdown_rx.clone();
                let acceptor = tls_acceptor.clone();

                // Reap finished connection tasks opportunistically
                while active_tasks.try_join_next().is_some() {}

                active_tasks.spawn(async move {
                    let service = service_fn(move |req| {
                        let st = holder.load_full();
                        handle_request(st, req, peer_addr)
                    });

                    let builder = auto::Builder::new(TokioExecutor::new());

                    if let Some(tls) = acceptor {
                        let tls_stream = match tls.accept(stream).await {
                            Ok(s) => s,
                            Err(err) => {
                                debug!(peer = %peer_addr, error = %err, "TLS handshake failed");
                                return;
                            }
                        };
                        let io = TokioIo::new(tls_stream);
                        let conn = builder.serve_connection_with_upgrades(io, service);
                        tokio::pin!(conn);

                        tokio::select! {
                            res = conn.as_mut() => {
                                if let Err(err) = res {
                                    debug!(peer = %peer_addr, error = %err, "TLS connection closed with error");
                                }
                            }
                            _ = conn_shutdown.changed() => {
                                conn.as_mut().graceful_shutdown();
                                if let Err(err) = conn.await {
                                    debug!(peer = %peer_addr, error = %err, "TLS connection error during drain");
                                }
                            }
                        }
                    } else {
                        let io = TokioIo::new(stream);
                        let conn = builder.serve_connection_with_upgrades(io, service);
                        tokio::pin!(conn);

                        tokio::select! {
                            res = conn.as_mut() => {
                                if let Err(err) = res {
                                    debug!(peer = %peer_addr, error = %err, "connection closed with error");
                                }
                            }
                            _ = conn_shutdown.changed() => {
                                conn.as_mut().graceful_shutdown();
                                if let Err(err) = conn.await {
                                    debug!(peer = %peer_addr, error = %err, "connection error during drain");
                                }
                            }
                        }
                    }
                });
            }
        }
    }

    // Drain active connections within shutdown_timeout
    let drain = async {
        while active_tasks.join_next().await.is_some() {}
    };

    if tokio::time::timeout(shutdown_timeout, drain).await.is_err() {
        warn!(
            remaining = active_tasks.len(),
            "shutdown timeout reached, aborting remaining connections"
        );
        active_tasks.abort_all();
    }

    info!("axle gateway stopped cleanly");
    Ok(())
}
