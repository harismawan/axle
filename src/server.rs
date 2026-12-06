use crate::config::{GatewayConfig, ServerConfig, TlsConfig};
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
    /// Non-zero (`now_ms + 1`) while a response frame has been handed to hyper and hyper has
    /// not polled `TrackedBody::poll_frame` again yet (slow/stalled client reader detection).
    /// Cleared to `0` on the next `poll_frame` call, end-of-stream, error, or body drop so
    /// quiet upstreams returning `Poll::Pending` (e.g. idle SSE streams) are never disconnected.
    pending_write_since_ms: AtomicU64,
    first_notify: Notify,
}

impl ConnActivity {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            seen_first: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            last_activity_ms: AtomicU64::new(0),
            pending_write_since_ms: AtomicU64::new(0),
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

    #[inline]
    fn mark_pending_write(&self) {
        let now = self.activity.now_ms();
        self.activity.last_activity_ms.store(now, Ordering::Release);
        self.activity
            .pending_write_since_ms
            .store(now.saturating_add(1), Ordering::Release);
    }

    #[inline]
    fn clear_pending_write(&self) {
        self.activity
            .pending_write_since_ms
            .store(0, Ordering::Release);
    }
}

impl Drop for RequestActivityGuard {
    fn drop(&mut self) {
        self.touch();
        if self.activity.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.clear_pending_write();
        }
    }
}

/// Zero-Box response body wrapper that keeps `RequestActivityGuard` alive (and refreshes
/// `last_activity_ms` and `pending_write_since_ms` on every yielded frame) until the
/// response body finishes or is dropped.
struct TrackedBody<B> {
    inner: B,
    guard: Option<RequestActivityGuard>,
    waiting_drain: bool,
}

impl<B> Drop for TrackedBody<B> {
    fn drop(&mut self) {
        if self.waiting_drain {
            if let Some(g) = &self.guard {
                g.clear_pending_write();
            }
        }
    }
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
        if this.waiting_drain {
            this.waiting_drain = false;
            if let Some(g) = &this.guard {
                g.clear_pending_write();
            }
        }
        let poll = Pin::new(&mut this.inner).poll_frame(cx);
        match &poll {
            Poll::Ready(Some(Ok(_))) => {
                this.waiting_drain = true;
                if let Some(g) = &this.guard {
                    g.mark_pending_write();
                }
            }
            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                // End-of-stream or stream error: clear pending write and release in-flight counter
                this.waiting_drain = false;
                if let Some(g) = this.guard.take() {
                    g.clear_pending_write();
                }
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
    write: Duration,
}

#[derive(Clone, Copy)]
enum ListenerMode {
    Public { serve_ops: bool },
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
        let st = holder.load();
        let guard = svc_activity.begin_request();
        async move {
            let resp = match mode {
                ListenerMode::Public { serve_ops } => {
                    match handle_request(&st, req, peer_addr, is_tls, serve_ops).await {
                        Ok(r) => r,
                        Err(never) => match never {},
                    }
                }
                ListenerMode::Admin => match handle_admin_request(&st, req).await {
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
                    waiting_drain: false,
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

    // Phase 2: serve keep-alive HTTP/1.1 and HTTP/2 streams with idle and slow-reader write caps.
    let idle_ms = timeouts.idle.as_millis().max(1) as u64;
    let write_ms = timeouts.write.as_millis().max(1) as u64;
    loop {
        let now_ms = activity.now_ms();
        let pending_since = activity.pending_write_since_ms.load(Ordering::Acquire);
        if pending_since != 0 && now_ms.saturating_sub(pending_since - 1) >= write_ms {
            debug!(
                peer = %peer_addr,
                tls = is_tls,
                "closing connection due to write_timeout (slow reader)"
            );
            return;
        }

        let wait_ms = if pending_since != 0 {
            let elapsed = now_ms.saturating_sub(pending_since - 1);
            write_ms.saturating_sub(elapsed).max(1)
        } else if activity.in_flight.load(Ordering::Acquire) > 0 {
            // Active response stream: wake within half a write_timeout so a newly stalled
            // frame is caught promptly without per-frame Notify overhead on the hot path.
            (write_ms / 2).max(1).min(idle_ms)
        } else {
            let last_ms = activity.last_activity_ms.load(Ordering::Acquire);
            idle_ms.saturating_sub(now_ms.saturating_sub(last_ms)).max(1)
        };
        let idle_sleep = tokio::time::sleep(Duration::from_millis(wait_ms));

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
                let now_ms = activity.now_ms();
                let pending_since = activity.pending_write_since_ms.load(Ordering::Acquire);
                if pending_since != 0 && now_ms.saturating_sub(pending_since - 1) >= write_ms {
                    debug!(
                        peer = %peer_addr,
                        tls = is_tls,
                        "closing connection due to write_timeout (slow reader)"
                    );
                    return;
                }
                if activity.in_flight.load(Ordering::Acquire) == 0 {
                    let latest = activity.last_activity_ms.load(Ordering::Acquire);
                    if now_ms.saturating_sub(latest) >= idle_ms {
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

/// Shared atomic holder for the active TLS acceptor, allowing zero-downtime certificate rotation on SIGHUP.
pub type TlsAcceptorHolder = Arc<ArcSwap<Option<TlsAcceptor>>>;

/// Compare two `ServerConfig` values and return names of listener/connection fields that
/// are captured at startup and require a full process restart to take effect.
pub fn diff_restart_required_server_fields(
    old: &ServerConfig,
    new: &ServerConfig,
) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if old.listen != new.listen {
        changed.push("server.listen");
    }
    if old.admin_listen != new.admin_listen {
        changed.push("server.admin_listen");
    }
    if old.max_connections != new.max_connections {
        changed.push("server.max_connections");
    }
    if old.header_read_timeout != new.header_read_timeout {
        changed.push("server.header_read_timeout");
    }
    if old.tls_handshake_timeout != new.tls_handshake_timeout {
        changed.push("server.tls_handshake_timeout");
    }
    if old.http2_keep_alive_interval != new.http2_keep_alive_interval {
        changed.push("server.http2_keep_alive_interval");
    }
    if old.http2_keep_alive_timeout != new.http2_keep_alive_timeout {
        changed.push("server.http2_keep_alive_timeout");
    }
    if old.idle_timeout != new.idle_timeout {
        changed.push("server.idle_timeout");
    }
    if old.write_timeout != new.write_timeout {
        changed.push("server.write_timeout");
    }
    if old.tcp_nodelay != new.tcp_nodelay {
        changed.push("server.tcp_nodelay");
    }
    if old.shutdown_timeout != new.shutdown_timeout {
        changed.push("server.shutdown_timeout");
    }
    if old.tls.is_some() != new.tls.is_some() {
        changed.push("server.tls (enabled/disabled)");
    }
    changed
}

/// Reload YAML configuration from disk into an existing `ArcSwap<GatewayState>` without downtime.
pub fn reload_state_from_file(
    holder: &ArcSwap<GatewayState>,
    path: &Path,
) -> Result<(), crate::config::ConfigError> {
    reload_state_from_file_with_tls(holder, None, path).map(|_| ())
}

/// Reload YAML configuration from disk, rotating TLS certificates when `tls_holder` is provided.
/// Returns the list of changed `server.*` fields that require a restart to take effect.
pub fn reload_state_from_file_with_tls(
    holder: &ArcSwap<GatewayState>,
    tls_holder: Option<&ArcSwap<Option<TlsAcceptor>>>,
    path: &Path,
) -> Result<Vec<&'static str>, crate::config::ConfigError> {
    let new_cfg = GatewayConfig::from_file(path)?;
    reload_state_from_config_with_tls(holder, tls_holder, &new_cfg)
}

/// Reload a parsed `GatewayConfig` into an existing `ArcSwap<GatewayState>`, preserving metrics.
pub fn reload_state_from_config(
    holder: &ArcSwap<GatewayState>,
    cfg: &GatewayConfig,
) -> Result<(), crate::config::ConfigError> {
    reload_state_from_config_with_tls(holder, None, cfg).map(|_| ())
}

/// Reload a parsed `GatewayConfig`, atomically swapping TLS certificates when `tls_holder` is provided
/// and warning about any changed restart-only `server.*` fields.
pub fn reload_state_from_config_with_tls(
    holder: &ArcSwap<GatewayState>,
    tls_holder: Option<&ArcSwap<Option<TlsAcceptor>>>,
    cfg: &GatewayConfig,
) -> Result<Vec<&'static str>, crate::config::ConfigError> {
    let current = holder.load();
    let restart_only = diff_restart_required_server_fields(&current.config.server, &cfg.server);

    // Reload TLS certificates before swapping gateway state so invalid certs abort the reload cleanly.
    let new_tls = if let (Some(_), Some(tls_cfg)) = (tls_holder, &cfg.server.tls) {
        if current.config.server.tls.is_some() {
            Some(build_tls_acceptor(tls_cfg).map_err(|e| {
                crate::config::ConfigError::Compile(format!("failed to reload TLS certificates: {e}"))
            })?)
        } else {
            None
        }
    } else {
        None
    };

    let metrics = Arc::clone(&current.metrics);
    let new_state = GatewayState::from_config_with_metrics(cfg, metrics)?;
    new_state
        .metrics
        .config_reloads
        .fetch_add(1, Ordering::Relaxed);

    if let (Some(th), Some(acceptor)) = (tls_holder, new_tls) {
        th.store(Arc::new(Some(acceptor)));
        if let Some(tls_cfg) = &cfg.server.tls {
            info!(
                cert_path = %tls_cfg.cert_path,
                "TLS certificates reloaded for new connections"
            );
        }
    }

    if !restart_only.is_empty() {
        warn!(
            changed_fields = %restart_only.join(", "),
            "configuration reload detected changes to server fields that require a restart to take effect"
        );
    }

    holder.store(Arc::new(new_state));
    Ok(restart_only)
}

pub async fn run_server(
    state_holder: Arc<ArcSwap<GatewayState>>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let tls_holder = {
        let snapshot = state_holder.load();
        let acceptor = match &snapshot.config.server.tls {
            Some(tls_cfg) => Some(build_tls_acceptor(tls_cfg)?),
            None => None,
        };
        Arc::new(ArcSwap::from_pointee(acceptor))
    };
    run_server_with_tls_holder(state_holder, tls_holder, shutdown).await
}

pub async fn run_server_with_tls_holder(
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let snapshot = state_holder.load();
    let listen_addr: SocketAddr = snapshot
        .config
        .server
        .listen
        .parse()
        .expect("listen address already validated");

    let tls_enabled = tls_holder.load().is_some();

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
        tls = tls_enabled,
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

        let pub_task = serve_listener_inner(
            listener,
            state_holder,
            tls_holder,
            ListenerMode::Public { serve_ops: false },
            async move {
                let _ = stop_rx_pub.changed().await;
            },
        );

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
        serve_listener_inner(
            listener,
            state_holder,
            tls_holder,
            ListenerMode::Public { serve_ops: true },
            shutdown,
        )
        .await
    }
}

pub async fn serve_with_listener(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_acceptor: Option<TlsAcceptor>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let tls_holder = Arc::new(ArcSwap::from_pointee(tls_acceptor));
    serve_with_listener_and_tls_holder(listener, state_holder, tls_holder, shutdown).await
}

pub async fn serve_with_listener_and_tls_holder(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let serve_ops = state_holder.load().config.server.admin_listen.is_none();
    serve_listener_inner(
        listener,
        state_holder,
        tls_holder,
        ListenerMode::Public { serve_ops },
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
    let no_tls = Arc::new(ArcSwap::from_pointee(None));
    serve_listener_inner(listener, state_holder, no_tls, ListenerMode::Admin, shutdown).await
}

async fn serve_listener_inner(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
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
        write: initial.config.server.write_timeout,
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
                let acceptor = tls_holder.load_full();

                active_tasks.spawn(async move {
                    let _permit = permit;
                    if let Some(tls) = acceptor.as_ref() {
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
