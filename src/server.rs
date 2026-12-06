use crate::config::{GatewayConfig, TlsConfig};
use crate::proxy::{handle_admin_request, handle_request, GatewayState};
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
    started: Instant,
    seen_first: AtomicBool,
    in_flight: AtomicUsize,
    last_activity_ms: AtomicU64,
    first_notify: Notify,
}

impl ConnActivity {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            seen_first: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            last_activity_ms: AtomicU64::new(0),
            first_notify: Notify::new(),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    #[inline]
    fn begin_request(self: &Arc<Self>) -> RequestActivityGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        self.last_activity_ms
            .store(self.now_ms(), Ordering::Release);
        if !self.seen_first.swap(true, Ordering::AcqRel) {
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
        self.activity
            .last_activity_ms
            .store(self.activity.now_ms(), Ordering::Release);
    }
}

impl Drop for RequestActivityGuard {
    fn drop(&mut self) {
        self.touch();
        self.activity.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Zero-Box response body wrapper that keeps `RequestActivityGuard` alive (and refreshes
/// `last_activity_ms` on every yielded frame) until the response body finishes or is dropped.
struct TrackedBody<B> {
    inner: B,
    guard: Option<RequestActivityGuard>,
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
                if let Some(g) = &this.guard {
                    g.touch();
                }
            }
            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                // End-of-stream or stream error: release in-flight counter immediately
                this.guard.take();
            }
            Poll::Pending => {}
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

#[derive(Clone, Copy)]
enum ListenerMode {
    Public,
    Admin,
}

async fn serve_connection_bounded<I>(
    stream: I,
    holder: Arc<ArcSwap<GatewayState>>,
    peer_addr: SocketAddr,
    is_tls: bool,
    mode: ListenerMode,
    timeouts: ConnTimeouts,
    mut conn_shutdown: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let activity = Arc::new(ConnActivity::new());
    let svc_activity = Arc::clone(&activity);

    let service = service_fn(move |req| {
        let st = holder.load_full();
        let guard = svc_activity.begin_request();
        async move {
            let resp = match mode {
                ListenerMode::Public => match handle_request(st, req, peer_addr, is_tls).await {
                    Ok(r) => r,
                    Err(never) => match never {},
                },
                ListenerMode::Admin => match handle_admin_request(st, req).await {
                    Ok(r) => r,
                    Err(never) => match never {},
                },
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
    let first_deadline = activity.started + timeouts.header_read;
    let first_sleep = tokio::time::sleep_until(first_deadline);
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
    let idle_ms = timeouts.idle.as_millis().max(1) as u64;
    loop {
        let last_ms = activity.last_activity_ms.load(Ordering::Acquire);
        let now_ms = activity.now_ms();
        let wait_ms = if activity.in_flight.load(Ordering::Acquire) > 0 {
            idle_ms
        } else {
            idle_ms.saturating_sub(now_ms.saturating_sub(last_ms))
        };
        let idle_sleep = tokio::time::sleep(Duration::from_millis(wait_ms.max(1)));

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
                if activity.in_flight.load(Ordering::Acquire) == 0 {
                    let latest = activity.last_activity_ms.load(Ordering::Acquire);
                    if activity.now_ms().saturating_sub(latest) >= idle_ms {
                        debug!(peer = %peer_addr, tls = is_tls, "closing idle keep-alive connection");
                        conn.as_mut().graceful_shutdown();
                        let _ = tokio::time::timeout(IDLE_GRACEFUL_DRAIN_CAP, conn.as_mut()).await;
                        return;
                    }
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

    let admin_listener = match &snapshot.config.server.admin_listen {
        Some(admin_str) => {
            let admin_addr: SocketAddr = admin_str
                .parse()
                .expect("admin_listen address already validated");
            let l = TcpListener::bind(admin_addr).await?;
            info!(
                admin_listen = %admin_addr,
                "axle admin listener bound for /__health and /__metrics"
            );
            Some(l)
        }
        None => {
            if snapshot.config.server.metrics_enabled && !listen_addr.ip().is_loopback() {
                warn!(
                    listen = %listen_addr,
                    "metrics endpoint /__metrics is exposed on a non-loopback address; set server.admin_listen to isolate operational endpoints"
                );
            }
            None
        }
    };

    info!(
        gateway = %snapshot.config.name,
        listen = %listen_addr,
        tls = tls_acceptor.is_some(),
        max_connections = snapshot.config.server.max_connections,
        endpoints = snapshot.config.endpoints.len(),
        "axle gateway listening"
    );
    drop(snapshot);

    if let Some(admin_listener) = admin_listener {
        let (stop_tx, stop_rx_pub) = watch::channel(false);
        let mut stop_rx_admin = stop_rx_pub.clone();
        let mut stop_rx_pub = stop_rx_pub;

        let admin_holder = Arc::clone(&state_holder);
        let admin_task = tokio::spawn(async move {
            let _ = serve_admin_with_listener(admin_listener, admin_holder, async move {
                let _ = stop_rx_admin.changed().await;
            })
            .await;
        });

        let pub_task = serve_with_listener(listener, state_holder, tls_acceptor, async move {
            let _ = stop_rx_pub.changed().await;
        });

        tokio::pin!(pub_task);
        tokio::pin!(shutdown);

        let pub_res = tokio::select! {
            res = &mut pub_task => {
                let _ = stop_tx.send(true);
                res
            }
            _ = &mut shutdown => {
                let _ = stop_tx.send(true);
                pub_task.await
            }
        };
        let _ = admin_task.await;
        pub_res
    } else {
        serve_with_listener(listener, state_holder, tls_acceptor, shutdown).await
    }
}

pub async fn serve_with_listener(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_acceptor: Option<TlsAcceptor>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    serve_listener_inner(
        listener,
        state_holder,
        tls_acceptor,
        ListenerMode::Public,
        shutdown,
    )
    .await
}

/// Serve only operational endpoints (`/__health`, `/__metrics`) on a dedicated admin listener.
pub async fn serve_admin_with_listener(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    serve_listener_inner(listener, state_holder, None, ListenerMode::Admin, shutdown).await
}

async fn serve_listener_inner(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_acceptor: Option<TlsAcceptor>,
    mode: ListenerMode,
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
                            mode,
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
                            mode,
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
