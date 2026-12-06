use crate::config::{GatewayConfig, TlsConfig};
use crate::proxy::{handle_request_with_peer_header, ip_to_header_value, GatewayState};
use arc_swap::ArcSwap;
use hyper::body::{Body, Frame, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use std::fs::File;
use std::future::Future;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

static INIT_TLS_CRYPTO: Once = Once::new();

const ACCEPT_ERR_BACKOFF_INITIAL: Duration = Duration::from_millis(50);
const ACCEPT_ERR_BACKOFF_MAX: Duration = Duration::from_secs(1);
const IDLE_GRACEFUL_DRAIN_CAP: Duration = Duration::from_secs(2);

struct ConnActivity {
    peer_ip_header: http::HeaderValue,
    seen_first: AtomicBool,
    in_flight: AtomicUsize,
    activity_epoch: AtomicU64,
    first_notify: Notify,
}

impl ConnActivity {
    fn new(peer_ip: std::net::IpAddr) -> Self {
        Self {
            peer_ip_header: ip_to_header_value(peer_ip),
            seen_first: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            activity_epoch: AtomicU64::new(0),
            first_notify: Notify::new(),
        }
    }

    #[inline]
    fn begin_request(self: &Arc<Self>) -> RequestActivityGuard {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        if !self.seen_first.load(Ordering::Relaxed) {
            self.seen_first.store(true, Ordering::Release);
            self.first_notify.notify_waiters();
        }
        RequestActivityGuard {
            activity: Arc::clone(self),
        }
    }
}

struct RequestActivityGuard {
    activity: Arc<ConnActivity>,
}

impl RequestActivityGuard {
    #[inline]
    fn touch(&self) {
        self.activity.activity_epoch.fetch_add(1, Ordering::Relaxed);
    }
}

impl Drop for RequestActivityGuard {
    fn drop(&mut self) {
        self.activity.activity_epoch.fetch_add(1, Ordering::Relaxed);
        self.activity.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Zero-Box response body wrapper that keeps `RequestActivityGuard` alive until the response
/// body finishes or is dropped, touching `activity_epoch` only on `Pending -> Ready` transitions
/// (for slow streams) and on completion to avoid per-frame overhead on fast responses.
struct TrackedBody<B> {
    inner: B,
    guard: Option<RequestActivityGuard>,
    was_pending: bool,
}

impl<B: Body + Unpin> Body for TrackedBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_frame(cx);
        match &poll {
            Poll::Ready(Some(Ok(_))) => {
                if this.was_pending {
                    this.was_pending = false;
                    if let Some(g) = &this.guard {
                        g.touch();
                    }
                }
            }
            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                // End-of-stream or stream error: release in-flight counter immediately
                this.guard.take();
            }
            Poll::Pending => {
                this.was_pending = true;
            }
        }
        poll
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Clone, Copy)]
struct ConnTimeouts {
    header_read: Duration,
    http2_keep_alive_interval: Duration,
    http2_keep_alive_timeout: Duration,
    idle: Duration,
}

async fn serve_connection_bounded<I>(
    stream: I,
    holder: Arc<ArcSwap<GatewayState>>,
    peer_addr: SocketAddr,
    is_tls: bool,
    timeouts: ConnTimeouts,
    mut conn_shutdown: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let peer_ip = peer_addr.ip();
    let activity = Arc::new(ConnActivity::new(peer_ip));
    let svc_activity = Arc::clone(&activity);

    let service = service_fn(move |req| {
        let st = holder.load_full();
        let guard = svc_activity.begin_request();
        async move {
            let resp = match handle_request_with_peer_header(
                st,
                req,
                peer_ip,
                &guard.activity.peer_ip_header,
                is_tls,
            )
            .await
            {
                Ok(r) => r,
                Err(never) => match never {},
            };
            let (parts, body) = resp.into_parts();
            let body_guard = if body.is_end_stream() {
                drop(guard);
                None
            } else {
                Some(guard)
            };
            Ok::<_, std::convert::Infallible>(http::Response::from_parts(
                parts,
                TrackedBody {
                    inner: body,
                    guard: body_guard,
                    was_pending: false,
                },
            ))
        }
    });

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(timeouts.header_read);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(timeouts.http2_keep_alive_interval)
        .keep_alive_timeout(timeouts.http2_keep_alive_timeout);

    let io = TokioIo::new(stream);
    let conn = builder.serve_connection_with_upgrades(io, service);
    tokio::pin!(conn);

    // Phase 1: bound time from accept (or post-TLS handshake) until the first request arrives.
    // Prevents silent TCP sockets stuck in hyper-util auto::Builder ReadVersion or H2 preface
    // without streams from holding max_connections permits forever.
    let first_sleep = tokio::time::sleep_until(Instant::now() + timeouts.header_read);
    tokio::pin!(first_sleep);

    if !activity.seen_first.load(Ordering::Acquire) {
        tokio::select! {
            res = conn.as_mut() => {
                if let Err(err) = res {
                    debug!(peer = %peer_addr, tls = is_tls, error = %err, "connection closed before first request");
                }
                return;
            }
            _ = conn_shutdown.changed() => {
                return;
            }
            _ = activity.first_notify.notified() => {}
            _ = &mut first_sleep => {
                if !activity.seen_first.load(Ordering::Acquire) {
                    debug!(peer = %peer_addr, tls = is_tls, "closing idle connection before first request");
                    return;
                }
            }
        }
    }

    // Phase 2: serve keep-alive HTTP/1.1 and HTTP/2 streams with an idle connection cap.
    // Polls at half `idle_timeout` without taking timestamps on the request hot path; closes
    // after two consecutive idle ticks (~1.0x-1.5x idle_timeout) with zero in-flight requests/bodies.
    let check_interval = (timeouts.idle / 2).max(Duration::from_millis(10));
    let mut last_seen_epoch = activity.activity_epoch.load(Ordering::Relaxed);
    let mut idle_ticks: u8 = 0;

    loop {
        let idle_sleep = tokio::time::sleep(check_interval);

        tokio::select! {
            res = conn.as_mut() => {
                if let Err(err) = res {
                    debug!(peer = %peer_addr, tls = is_tls, error = %err, "connection closed with error");
                }
                return;
            }
            _ = conn_shutdown.changed() => {
                conn.as_mut().graceful_shutdown();
                if let Err(err) = conn.await {
                    debug!(peer = %peer_addr, tls = is_tls, error = %err, "connection error during drain");
                }
                return;
            }
            _ = idle_sleep => {
                if activity.in_flight.load(Ordering::Relaxed) > 0 {
                    idle_ticks = 0;
                    last_seen_epoch = activity.activity_epoch.load(Ordering::Relaxed);
                    continue;
                }
                let cur_epoch = activity.activity_epoch.load(Ordering::Relaxed);
                if cur_epoch == last_seen_epoch {
                    idle_ticks = idle_ticks.saturating_add(1);
                    if idle_ticks >= 2 {
                        debug!(peer = %peer_addr, tls = is_tls, "closing idle keep-alive connection");
                        conn.as_mut().graceful_shutdown();
                        let _ = tokio::time::timeout(IDLE_GRACEFUL_DRAIN_CAP, conn.as_mut()).await;
                        return;
                    }
                } else {
                    idle_ticks = 0;
                    last_seen_epoch = cur_epoch;
                }
            }
        }
    }
}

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
    new_state
        .metrics
        .config_reloads
        .fetch_add(1, Ordering::Relaxed);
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
        max_connections = snapshot.config.server.max_connections,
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
    let tls_handshake_timeout = initial.config.server.tls_handshake_timeout;
    let max_connections = initial.config.server.max_connections;
    let conn_timeouts = ConnTimeouts {
        header_read: initial.config.server.header_read_timeout,
        http2_keep_alive_interval: initial.config.server.http2_keep_alive_interval,
        http2_keep_alive_timeout: initial.config.server.http2_keep_alive_timeout,
        idle: initial.config.server.idle_timeout,
    };
    drop(initial);

    let conn_semaphore = Arc::new(Semaphore::new(max_connections));
    let mut accept_backoff = ACCEPT_ERR_BACKOFF_INITIAL;

    tokio::pin!(shutdown);

    let mut active_tasks = tokio::task::JoinSet::new();

    loop {
        // Reap finished connection tasks opportunistically
        while active_tasks.try_join_next().is_some() {}

        // Enforce server.max_connections before accepting new sockets
        let permit = tokio::select! {
            _ = &mut shutdown => {
                info!("shutdown signal received, draining connections...");
                let _ = shutdown_tx.send(true);
                break;
            }
            p = Arc::clone(&conn_semaphore).acquire_owned() => {
                match p {
                    Ok(permit) => permit,
                    Err(_) => break,
                }
            }
        };

        tokio::select! {
            _ = &mut shutdown => {
                drop(permit);
                info!("shutdown signal received, draining connections...");
                let _ = shutdown_tx.send(true);
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => {
                        accept_backoff = ACCEPT_ERR_BACKOFF_INITIAL;
                        pair
                    }
                    Err(e) => {
                        drop(permit);
                        error!(
                            error = %e,
                            backoff_ms = accept_backoff.as_millis() as u64,
                            "failed to accept TCP connection"
                        );
                        tokio::select! {
                            _ = &mut shutdown => {
                                info!("shutdown signal received during accept backoff, draining...");
                                let _ = shutdown_tx.send(true);
                                break;
                            }
                            _ = tokio::time::sleep(accept_backoff) => {}
                        }
                        accept_backoff = (accept_backoff * 2).min(ACCEPT_ERR_BACKOFF_MAX);
                        continue;
                    }
                };

                if tcp_nodelay {
                    let _ = stream.set_nodelay(true);
                }

                let holder = Arc::clone(&state_holder);
                let conn_shutdown = shutdown_rx.clone();
                let acceptor = tls_acceptor.clone();

                active_tasks.spawn(async move {
                    let _permit = permit;
                    if let Some(tls) = acceptor {
                        let tls_stream = match tokio::time::timeout(
                            tls_handshake_timeout,
                            tls.accept(stream),
                        )
                        .await
                        {
                            Ok(Ok(s)) => s,
                            Ok(Err(err)) => {
                                debug!(peer = %peer_addr, error = %err, "TLS handshake failed");
                                return;
                            }
                            Err(_) => {
                                debug!(peer = %peer_addr, "TLS handshake timed out");
                                return;
                            }
                        };
                        serve_connection_bounded(
                            tls_stream,
                            holder,
                            peer_addr,
                            true,
                            conn_timeouts,
                            conn_shutdown,
                        )
                        .await;
                    } else {
                        serve_connection_bounded(
                            stream,
                            holder,
                            peer_addr,
                            false,
                            conn_timeouts,
                            conn_shutdown,
                        )
                        .await;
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
