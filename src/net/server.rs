use crate::config::{GatewayConfig, ServerConfig};
use crate::middleware::auth::ClientCertIdentity;
use crate::net::client_auth::{AcceptedClient, ClientSocket, ConnectionHandle};
use crate::proxy::l7::{handle_admin_request, ip_to_header_value, GatewayState, RequestState};
use crate::proxy_protocol::{read_proxy_header, ProxyHeader};
pub use crate::tls::build_tls_acceptor;
use arc_swap::ArcSwap;
use hyper::body::{Body, Frame, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use parking_lot::Mutex;
use std::cell::Cell;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

/// Process-wide safety latch: if HTTP/2 `service_fn` <-> `Executor::execute` pairing ever
/// breaks (e.g. due to an internal `hyper` scheduling change), per-stream HTTP/2 resets are
/// permanently disabled so healthy streams can never be reset by mistake.
static H2_PER_STREAM_RESET_DISABLED: AtomicBool = AtomicBool::new(false);

const ACCEPT_ERR_BACKOFF_INITIAL: Duration = Duration::from_millis(50);
const ACCEPT_ERR_BACKOFF_MAX: Duration = Duration::from_secs(1);
const IDLE_GRACEFUL_DRAIN_CAP: Duration = Duration::from_secs(2);

thread_local! {
    /// Pairs each HTTP/2 `service_fn` invocation with the synchronous `Executor::execute` call
    /// that `hyper::proto::h2::server` performs immediately afterward on the same thread.
    static PENDING_H2_STREAM: Cell<Option<(usize, Arc<H2StreamTracker>)>> = const { Cell::new(None) };
    /// Thread-local free-list recycling finished `H2StreamTracker` `Arc` allocations so
    /// steady HTTP/2 traffic incurs zero heap allocations per stream.
    static FREE_H2_TRACKERS: std::cell::RefCell<Vec<Arc<H2StreamTracker>>> = const { std::cell::RefCell::new(Vec::new()) };
}

const MAX_FREE_H2_TRACKERS: usize = 64;

/// Bit 0: a response frame was handed to hyper and has not been drained yet.
const H2_WAITING_BIT: u64 = 1;
/// Bit 1: stream response completed or guard dropped; eligible for reap/recycle.
const H2_FINISHED_BIT: u64 = 2;

/// Fast check for hyper's `H2Stream` executor future type. Checking the exact prefix first
/// matches at byte 0 (constant-folded by LLVM per monomorphization), with `.contains("H2Stream")`
/// as a fallback if wrapped.
#[inline(always)]
fn is_h2_stream_type<F>() -> bool {
    let name = std::any::type_name::<F>();
    name.starts_with("hyper::proto::h2::server::H2Stream") || name.contains("H2Stream")
}

/// Compact 8-byte per-stream stall tracker for HTTP/2 responses.
///
/// Packs `(frame_seq << 2) | H2_FINISHED_BIT | H2_WAITING_BIT` into a single `AtomicU64` so
/// `TrackedBody::poll_frame` updates stall state with one release store and zero `Instant::now()`
/// syscalls. `AbortHandle` and stall timestamps live only on the connection task in
/// `RegisteredH2Stream`.
struct H2StreamTracker {
    state: AtomicU64,
}

impl H2StreamTracker {
    #[inline]
    fn acquire() -> Arc<Self> {
        FREE_H2_TRACKERS.with(|cell| {
            if let Ok(mut free) = cell.try_borrow_mut() {
                if let Some(t) = free.pop() {
                    return t;
                }
            }
            Arc::new(Self {
                state: AtomicU64::new(0),
            })
        })
    }

    #[inline]
    fn recycle(mut tracker: Arc<Self>) {
        // `Arc::get_mut` synchronizes with the last releasing drop via `Acquire`, preventing
        // weak-memory-model races between an old stream's `H2_FINISHED_BIT` store and reuse.
        let Some(inner) = Arc::get_mut(&mut tracker) else {
            return;
        };
        *inner.state.get_mut() = 0;
        FREE_H2_TRACKERS.with(|cell| {
            if let Ok(mut free) = cell.try_borrow_mut() {
                if free.len() < MAX_FREE_H2_TRACKERS {
                    free.push(tracker);
                }
            }
        });
    }
}

struct RegisteredH2Stream {
    tracker: Arc<H2StreamTracker>,
    abort_handle: Option<tokio::task::AbortHandle>,
    last_seq: u64,
    stall_since_ms: u64,
}

struct ConnActivity {
    started: Instant,
    seen_first: AtomicBool,
    in_flight: AtomicUsize,
    /// Set to `true` on request completion or WebSocket activity (zero `Instant::now()` on the
    /// hot path; cleared lazily when Phase 2 evaluates `idle_timeout`).
    active_since_check: AtomicBool,
    /// HTTP/1.1 single-response stall state: `(frame_seq << 1) | waiting_drain`.
    /// Cleared on next `poll_frame`, EOS, error, or drop so quiet `Poll::Pending` streams are
    /// never disconnected, without calling `Instant::now()` per frame.
    h1_write_state: AtomicU64,
    /// HTTP/2 active per-stream trackers; never touched on HTTP/1.1 connections or per frame.
    h2_streams: Mutex<Vec<RegisteredH2Stream>>,
    has_h2_streams: AtomicBool,
    h2_reset_disabled: &'static AtomicBool,
    first_notify: Notify,
    /// Set by Phase 2 of `serve_connection_bounded` only when arming a long idle sleep that
    /// exceeds half a `write_timeout`; allows `begin_request` (`0 -> 1` in-flight transition)
    /// to wake the loop immediately so `write_timeout` / H2 slow-reader reset is never delayed
    /// up to `idle_timeout` after a keep-alive connection went idle.
    idle_sleeping: AtomicBool,
    wake_notify: Notify,
}

impl ConnActivity {
    fn new() -> Self {
        Self::new_with_disable_flag(&H2_PER_STREAM_RESET_DISABLED)
    }

    fn new_with_disable_flag(h2_reset_disabled: &'static AtomicBool) -> Self {
        Self {
            started: Instant::now(),
            seen_first: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            active_since_check: AtomicBool::new(false),
            h1_write_state: AtomicU64::new(0),
            h2_streams: Mutex::new(Vec::new()),
            has_h2_streams: AtomicBool::new(false),
            h2_reset_disabled,
            first_notify: Notify::new(),
            idle_sleeping: AtomicBool::new(false),
            wake_notify: Notify::new(),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    #[inline]
    fn mark_active(&self) {
        self.active_since_check.store(true, Ordering::Release);
    }

    fn disable_h2_per_stream_reset(&self, reason: &'static str) {
        if !self.h2_reset_disabled.swap(true, Ordering::AcqRel) {
            warn!(
                reason,
                "HTTP/2 per-stream write_timeout pairing invariant broken; permanently disabling per-stream resets"
            );
        }
        // Drop any registered trackers without aborting them so healthy streams are never reset.
        let mut streams = self.h2_streams.lock();
        streams.clear();
        self.has_h2_streams.store(false, Ordering::Release);
        FREE_H2_TRACKERS.with(|cell| {
            if let Ok(mut free) = cell.try_borrow_mut() {
                free.clear();
            }
        });
    }

    #[inline]
    fn begin_request(self: &Arc<Self>, is_h2: bool) -> RequestActivityGuard {
        // `begin_request` runs synchronously inside `conn.as_mut().poll()` on the exact same
        // task as Phase 2 of `serve_connection_bounded`, so `idle_sleeping` only needs Relaxed
        // ordering (avoiding extra `SeqCst` barriers on the hot path while `in_flight` retains
        // `AcqRel` for H2 `RequestActivityGuard::drop` on spawned stream tasks).
        let prev_in_flight = self.in_flight.fetch_add(1, Ordering::AcqRel);
        if prev_in_flight == 0 && self.idle_sleeping.load(Ordering::Relaxed) {
            self.wake_notify.notify_one();
        }
        if !self.seen_first.load(Ordering::Relaxed) && !self.seen_first.swap(true, Ordering::AcqRel)
        {
            self.first_notify.notify_waiters();
        }
        let tracker = if !is_h2 {
            StreamWriteTracker::H1
        } else if self.h2_reset_disabled.load(Ordering::Acquire) {
            StreamWriteTracker::Disabled
        } else {
            let h2_tracker = H2StreamTracker::acquire();
            let conn_id = Arc::as_ptr(self) as usize;
            let leftover = PENDING_H2_STREAM
                .with(|cell| cell.replace(Some((conn_id, Arc::clone(&h2_tracker)))));
            if leftover.is_some() {
                PENDING_H2_STREAM.with(|cell| {
                    cell.set(None);
                });
                self.disable_h2_per_stream_reset(
                    "leftover unconsumed HTTP/2 stream tracker in thread-local slot",
                );
                StreamWriteTracker::Disabled
            } else {
                StreamWriteTracker::H2(h2_tracker)
            }
        };
        RequestActivityGuard {
            activity: Arc::clone(self),
            tracker,
        }
    }

    fn take_pending_h2_stream(&self, is_h2_stream: bool) -> Option<Arc<H2StreamTracker>> {
        let conn_id = (self as *const Self) as usize;
        if self.h2_reset_disabled.load(Ordering::Acquire) {
            PENDING_H2_STREAM.with(|cell| match cell.take() {
                Some((id, _)) if id == conn_id => {}
                other => cell.set(other),
            });
            return None;
        }
        let matched = PENDING_H2_STREAM.with(|cell| match cell.take() {
            Some((id, t)) if id == conn_id => {
                if is_h2_stream {
                    Some(t)
                } else {
                    cell.set(Some((id, t)));
                    None
                }
            }
            other => {
                cell.set(other);
                None
            }
        });
        if matched.is_none() && is_h2_stream {
            self.disable_h2_per_stream_reset(
                "HTTP/2 stream executor invoked without a paired stream tracker",
            );
        }
        matched
    }

    fn register_h2_stream(
        &self,
        tracker: Arc<H2StreamTracker>,
        abort_handle: Option<tokio::task::AbortHandle>,
    ) {
        if self.h2_reset_disabled.load(Ordering::Acquire) {
            return;
        }
        if (tracker.state.load(Ordering::Acquire) & H2_FINISHED_BIT) != 0 {
            H2StreamTracker::recycle(tracker);
            return;
        }
        let entry = RegisteredH2Stream {
            tracker,
            abort_handle,
            last_seq: 0,
            stall_since_ms: 0,
        };
        let mut streams = self.h2_streams.lock();
        // Fast serial/ping-pong path: reuse the finished tail slot in-place so `streams`
        // stays at length 1 with zero Vec growth or bulk compaction.
        if let Some(last) = streams.last_mut() {
            if (last.tracker.state.load(Ordering::Acquire) & H2_FINISHED_BIT) != 0 {
                let old = std::mem::replace(last, entry);
                drop(streams);
                H2StreamTracker::recycle(old.tracker);
                return;
            }
        }
        if streams.len() >= 16 {
            let mut i = 0;
            while i < streams.len() {
                if (streams[i].tracker.state.load(Ordering::Acquire) & H2_FINISHED_BIT) != 0 {
                    let removed = streams.swap_remove(i);
                    H2StreamTracker::recycle(removed.tracker);
                } else {
                    i += 1;
                }
            }
        }
        streams.push(entry);
        self.has_h2_streams.store(true, Ordering::Release);
    }

    fn abort_all_h2_streams(&self) {
        if !self.has_h2_streams.load(Ordering::Acquire) {
            return;
        }
        let mut streams = self.h2_streams.lock();
        for entry in streams.drain(..) {
            if (entry.tracker.state.swap(H2_FINISHED_BIT, Ordering::AcqRel) & H2_FINISHED_BIT) == 0
            {
                if let Some(handle) = &entry.abort_handle {
                    handle.abort();
                }
            }
            H2StreamTracker::recycle(entry.tracker);
        }
        self.has_h2_streams.store(false, Ordering::Release);
    }
}

/// Aborts any remaining spawned HTTP/2 stream tasks if `serve_connection_bounded` exits early.
struct ConnH2Cleanup(Arc<ConnActivity>);

impl Drop for ConnH2Cleanup {
    fn drop(&mut self) {
        self.0.abort_all_h2_streams();
    }
}

/// Custom `hyper::rt::Executor` that records each HTTP/2 stream task's `AbortHandle` in
/// `ConnActivity` so `serve_connection_bounded` can reset individual stalled streams with
/// `RST_STREAM(CANCEL)` without closing the connection or affecting healthy sibling streams.
#[derive(Clone)]
struct ConnExecutor {
    activity: Arc<ConnActivity>,
}

impl<F> hyper::rt::Executor<F> for ConnExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        let is_h2_stream = is_h2_stream_type::<F>();
        let tracker = self.activity.take_pending_h2_stream(is_h2_stream);
        let handle = tokio::spawn(fut);
        if let Some(tracker) = tracker {
            self.activity
                .register_h2_stream(tracker, Some(handle.abort_handle()));
        }
    }
}

enum StreamWriteTracker {
    /// HTTP/1.1 connection: single active response tracked via `ConnActivity::h1_write_state`.
    H1,
    /// HTTP/2 stream: per-stream tracker that can be reset via `RST_STREAM(CANCEL)`.
    H2(Arc<H2StreamTracker>),
    /// HTTP/2 stream after pairing safety net degraded: never marks stalls or resets streams.
    Disabled,
}

struct RequestActivityGuard {
    activity: Arc<ConnActivity>,
    tracker: StreamWriteTracker,
}

impl RequestActivityGuard {
    #[inline]
    fn mark_pending_write(&self, seq: u64) {
        match &self.tracker {
            StreamWriteTracker::H1 => {
                // Keep HTTP/1.1 frame sequence strictly monotonic across the entire connection
                // lifetime so a subsequent request's frame 1 can never alias an earlier request's
                // sampled `h1_stall` sequence (prevents ABA false write_timeout disconnects).
                let next =
                    (self.activity.h1_write_state.load(Ordering::Relaxed) >> 1).wrapping_add(1);
                self.activity
                    .h1_write_state
                    .store((next << 1) | 1, Ordering::Release);
            }
            StreamWriteTracker::H2(stream) => {
                stream
                    .state
                    .store((seq << 2) | H2_WAITING_BIT, Ordering::Release);
            }
            StreamWriteTracker::Disabled => {}
        }
    }

    #[inline]
    fn clear_pending_write(&self, seq: u64) {
        match &self.tracker {
            StreamWriteTracker::H1 => {
                let cur = self.activity.h1_write_state.load(Ordering::Relaxed);
                self.activity
                    .h1_write_state
                    .store(cur & !1, Ordering::Release);
            }
            StreamWriteTracker::H2(stream) => {
                stream.state.store(seq << 2, Ordering::Release);
            }
            StreamWriteTracker::Disabled => {}
        }
    }
}

impl Drop for RequestActivityGuard {
    #[inline]
    fn drop(&mut self) {
        self.activity.mark_active();
        if let StreamWriteTracker::H2(stream) = &self.tracker {
            stream.state.store(H2_FINISHED_BIT, Ordering::Release);
        }
        if self.activity.in_flight.fetch_sub(1, Ordering::AcqRel) == 1
            && matches!(self.tracker, StreamWriteTracker::H1)
        {
            let cur = self.activity.h1_write_state.load(Ordering::Relaxed);
            self.activity
                .h1_write_state
                .store(cur & !1, Ordering::Release);
        }
    }
}

/// Zero-Box response body wrapper that keeps `RequestActivityGuard` alive (and updates stall
/// state with a single atomic store, zero `Instant::now()` calls) until the response body finishes
/// or is dropped.
struct TrackedBody<B> {
    inner: B,
    guard: Option<RequestActivityGuard>,
    waiting_drain: bool,
    seq: u64,
}

impl<B> Drop for TrackedBody<B> {
    #[inline]
    fn drop(&mut self) {
        if self.waiting_drain {
            if let Some(g) = &self.guard {
                // H2 `RequestActivityGuard::drop` immediately overwrites the same atomic with
                // `H2_FINISHED_BIT`; only HTTP/1.1 needs to clear the waiting bit here.
                if matches!(g.tracker, StreamWriteTracker::H1) {
                    g.clear_pending_write(self.seq);
                }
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
                g.clear_pending_write(this.seq);
            }
        }
        let poll = Pin::new(&mut this.inner).poll_frame(cx);
        match &poll {
            Poll::Ready(Some(Ok(_))) => {
                this.waiting_drain = true;
                this.seq = this.seq.wrapping_add(1);
                if let Some(g) = &this.guard {
                    g.mark_pending_write(this.seq);
                }
            }
            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                // End-of-stream or stream error: drop guard (which clears pending write and releases in-flight counter)
                this.waiting_drain = false;
                let _ = this.guard.take();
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
    Public {
        serve_ops: bool,
    },
    Admin,
    #[cfg(feature = "pangolin")]
    TraefikApi,
}

struct ServeConnParams {
    #[cfg(feature = "k8s")]
    separate_routes: bool,
    holder: Arc<ArcSwap<GatewayState>>,
    peer_addr: SocketAddr,
    is_tls: bool,
    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    negotiated_sni: Option<Arc<str>>,
    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    handshake_mtls_policy: u64,
    handshake_listener_mtls_policy: u64,
    client_cert: Option<Arc<ClientCertIdentity>>,
    allow_l7_proxy_trust: bool,
    mode: ListenerMode,
    timeouts: ConnTimeouts,
}

async fn serve_connection_bounded<I>(
    stream: I,
    params: ServeConnParams,
    conn_shutdown: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[cfg(feature = "k8s")]
    if params.separate_routes {
        let conn = serve_connection::<I, crate::proxy::l7::OwnRoute>(stream, params, conn_shutdown);
        Box::pin(conn).await;
        return;
    }
    serve_connection::<I, Arc<GatewayState>>(stream, params, conn_shutdown).await;
}

async fn serve_connection<I, S: RequestState>(
    stream: I,
    params: ServeConnParams,
    mut conn_shutdown: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ServeConnParams {
        #[cfg(feature = "k8s")]
            separate_routes: _,
        holder,
        peer_addr,
        is_tls,
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        negotiated_sni,
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        handshake_mtls_policy,
        handshake_listener_mtls_policy,
        client_cert,
        allow_l7_proxy_trust,
        mode,
        timeouts,
    } = params;
    let activity = Arc::new(ConnActivity::new());
    let _h2_cleanup = ConnH2Cleanup(Arc::clone(&activity));
    let svc_activity = Arc::clone(&activity);
    // Format peer IP header once per TCP connection instead of per request
    let peer_ip_header = ip_to_header_value(peer_addr.ip());
    let ws_activity = Arc::clone(&activity);
    let ws_tracker = crate::proxy::l7::passthrough::WsTunnelTracker::new_with_touch(
        conn_shutdown.clone(),
        timeouts.idle,
        Arc::new(move || {
            ws_activity.mark_active();
        }),
    );
    let svc_ws_tracker = ws_tracker.clone();

    let service = service_fn(move |req| {
        // Use `load_full()` rather than `load()` so an `arc_swap::Guard` is never held across
        // `.await` points (avoids overflowing `arc_swap`'s 8 per-thread fast debt slots under
        // HTTP/1.1 concurrency or HTTP/2 multiplexing).
        let st = holder.load_full();
        let is_h2_websocket = crate::proxy::l7::passthrough::is_h2_websocket_connect(
            req.method(),
            req.version(),
            req.extensions(),
        );
        let method = crate::proxy::l7::passthrough::routing_method(req.method(), is_h2_websocket);
        let held = S::new(st, is_tls, method, req.uri(), req.headers());
        let guard = svc_activity.begin_request(req.version() == http::Version::HTTP_2);
        let peer_ip_hdr = peer_ip_header.clone();
        let client_cert = client_cert.clone();
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        let negotiated_sni = negotiated_sni.clone();
        let ws_tracker = if is_h2_websocket
            || (req.method() == http::Method::GET
                && req.version() == http::Version::HTTP_11
                && req.headers().contains_key(http::header::UPGRADE))
        {
            Some(svc_ws_tracker.clone())
        } else {
            None
        };
        async move {
            let resp = match mode {
                ListenerMode::Public { serve_ops } => {
                    let conn_ctx = crate::proxy::l7::RequestConnCtx {
                        router: held.router(),
                        peer_addr,
                        peer_ip_header: &peer_ip_hdr,
                        is_tls,
                        is_h3: false,
                        #[cfg(any(feature = "k8s", feature = "pangolin"))]
                        negotiated_sni: negotiated_sni.as_deref(),
                        #[cfg(any(feature = "k8s", feature = "pangolin"))]
                        handshake_mtls_policy,
                        handshake_listener_mtls_policy,
                        client_cert: client_cert.as_deref(),
                        serve_ops,
                        allow_l7_proxy_trust,
                        ws_tracker: ws_tracker.as_ref(),
                        check_ws_upgrade: ws_tracker.is_some(),
                    };
                    match crate::proxy::l7::handle_request(held.state(), req, &conn_ctx).await {
                        Ok(r) => r,
                        Err(never) => match never {},
                    }
                }
                ListenerMode::Admin => match handle_admin_request(held.state(), req).await {
                    Ok(r) => r,
                    Err(never) => match never {},
                },
                #[cfg(feature = "pangolin")]
                ListenerMode::TraefikApi => {
                    match crate::proxy::l7::handle_traefik_api_request(held.state(), req).await {
                        Ok(r) => r,
                        Err(never) => match never {},
                    }
                }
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
                    seq: 0,
                },
            ))
        }
    });

    let mut builder = auto::Builder::new(ConnExecutor {
        activity: Arc::clone(&activity),
    });
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(timeouts.header_read);
    if let Some(bytes) = S::MAX_HTTP1_BUFFER {
        builder.http1().max_buf_size(bytes);
    }
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(timeouts.http2_keep_alive_interval)
        .keep_alive_timeout(timeouts.http2_keep_alive_timeout)
        .enable_connect_protocol();

    // Scope `conn` inside `'conn_loop` so it is ALWAYS dropped before `ws_tracker.await_tunnel()`.
    // Otherwise a pending `hyper::upgrade::on` inside the tunnel task could deadlock waiting for
    // `conn` to finish/drop while `serve_connection_bounded` waits for the tunnel task.
    'conn_loop: {
        let io = TokioIo::new(stream);
        let conn = builder.serve_connection_with_upgrades(io, service);
        tokio::pin!(conn);

        // Phase 1: bound time from accept (or post-TLS handshake) until the first request arrives.
        // Register `first_notified` via `enable()` BEFORE checking `seen_first` so a concurrent
        // `notify_waiters()` when `conn` is polled first in `select!` can never be lost.
        let safe_header_read = timeouts
            .header_read
            .min(crate::config::duration::MAX_SAFE_DURATION);
        let first_deadline = activity
            .started
            .checked_add(safe_header_read)
            .unwrap_or(activity.started);
        let first_sleep = tokio::time::sleep_until(first_deadline);
        tokio::pin!(first_sleep);
        let first_notified = activity.first_notify.notified();
        tokio::pin!(first_notified);
        first_notified.as_mut().enable();

        if !activity.seen_first.load(Ordering::Acquire) {
            tokio::select! {
                res = conn.as_mut() => {
                    if let Err(err) = res {
                        debug!(peer = %peer_addr, tls = is_tls, error = %err, "connection closed before first request");
                    }
                    break 'conn_loop;
                }
                _ = conn_shutdown.changed() => {
                    break 'conn_loop;
                }
                _ = &mut first_notified => {}
                _ = &mut first_sleep => {
                    if !activity.seen_first.load(Ordering::Acquire) {
                        debug!(peer = %peer_addr, tls = is_tls, "closing idle connection before first request");
                        break 'conn_loop;
                    }
                }
            }
        }

        // Phase 2: serve keep-alive HTTP/1.1 and HTTP/2 streams with idle and slow-reader write caps.
        let idle_ms = u64::try_from(
            timeouts
                .idle
                .min(crate::config::duration::MAX_SAFE_DURATION)
                .as_millis()
                .max(1),
        )
        .unwrap_or(u64::MAX);
        let write_ms = u64::try_from(
            timeouts
                .write
                .min(crate::config::duration::MAX_SAFE_DURATION)
                .as_millis()
                .max(1),
        )
        .unwrap_or(u64::MAX);
        let mut last_activity_ms = activity.now_ms();
        let mut h1_stall: Option<(u64, u64)> = None;
        loop {
            let now_ms = activity.now_ms();
            if activity.active_since_check.swap(false, Ordering::AcqRel) {
                last_activity_ms = now_ms;
            }

            // HTTP/1.1 slow-reader check: one active response at a time -> hard-close connection.
            let h1_ws = activity.h1_write_state.load(Ordering::Acquire);
            if (h1_ws & 1) != 0 {
                let seq = h1_ws >> 1;
                match h1_stall {
                    Some((prev_seq, since)) if prev_seq == seq => {
                        if now_ms.saturating_sub(since) >= write_ms {
                            debug!(
                                peer = %peer_addr,
                                tls = is_tls,
                                "closing HTTP/1 connection due to write_timeout (slow reader)"
                            );
                            break 'conn_loop;
                        }
                    }
                    _ => {
                        h1_stall = Some((seq, now_ms));
                    }
                }
            } else {
                h1_stall = None;
            }

            // HTTP/2 per-stream slow-reader check: abort only stalled streams so h2 sends
            // RST_STREAM(CANCEL) for each stalled stream while keeping the connection and
            // healthy sibling streams alive. Skipped permanently if pairing safety net tripped.
            let mut h2_next_wake_ms: Option<u64> = None;
            if activity.has_h2_streams.load(Ordering::Acquire) {
                if activity.h2_reset_disabled.load(Ordering::Acquire) {
                    let mut streams = activity.h2_streams.lock();
                    streams.clear();
                    activity.has_h2_streams.store(false, Ordering::Release);
                } else {
                    let mut streams = activity.h2_streams.lock();
                    let mut i = 0;
                    while i < streams.len() {
                        let st = streams[i].tracker.state.load(Ordering::Acquire);
                        if (st & H2_FINISHED_BIT) != 0 {
                            let removed = streams.swap_remove(i);
                            H2StreamTracker::recycle(removed.tracker);
                            continue;
                        }
                        if (st & H2_WAITING_BIT) != 0 {
                            let seq = st >> 2;
                            if streams[i].stall_since_ms != 0 && streams[i].last_seq == seq {
                                let elapsed = now_ms.saturating_sub(streams[i].stall_since_ms - 1);
                                if elapsed >= write_ms {
                                    debug!(
                                        peer = %peer_addr,
                                        tls = is_tls,
                                        "resetting stalled HTTP/2 stream due to write_timeout"
                                    );
                                    let removed = streams.swap_remove(i);
                                    removed
                                        .tracker
                                        .state
                                        .store(H2_FINISHED_BIT, Ordering::Release);
                                    if let Some(handle) = &removed.abort_handle {
                                        handle.abort();
                                    }
                                    H2StreamTracker::recycle(removed.tracker);
                                    continue;
                                }
                                let rem = write_ms.saturating_sub(elapsed).max(1);
                                h2_next_wake_ms =
                                    Some(h2_next_wake_ms.map_or(rem, |cur| cur.min(rem)));
                            } else {
                                streams[i].last_seq = seq;
                                streams[i].stall_since_ms = now_ms.saturating_add(1);
                                h2_next_wake_ms =
                                    Some(h2_next_wake_ms.map_or(write_ms, |cur| cur.min(write_ms)));
                            }
                        } else {
                            streams[i].stall_since_ms = 0;
                        }
                        i += 1;
                    }
                    if streams.is_empty() {
                        activity.has_h2_streams.store(false, Ordering::Release);
                    }
                }
            }

            let active_poll_ms = (write_ms / 2).max(1).min(idle_ms);
            let mut is_idle_wait = false;
            let mut wait_ms = if let Some((_, since)) = h1_stall {
                let elapsed = now_ms.saturating_sub(since);
                write_ms.saturating_sub(elapsed).min(active_poll_ms).max(1)
            } else if activity.in_flight.load(Ordering::Acquire) > 0
                || ws_tracker.has_active_tunnels()
            {
                // Active response stream(s): wake within half a write_timeout so a newly stalled
                // frame is caught promptly without per-frame Notify overhead on the hot path.
                active_poll_ms
            } else {
                is_idle_wait = true;
                idle_ms
                    .saturating_sub(now_ms.saturating_sub(last_activity_ms))
                    .max(1)
            };
            if let Some(h2_rem) = h2_next_wake_ms {
                wait_ms = wait_ms.min(h2_rem);
            }

            // When entering a long idle sleep (> active_poll_ms), arm `wake_notify` before
            // polling `conn.as_mut()` so any new request starting via `begin_request` on this
            // connection task immediately re-arms the shorter `write_timeout` watchdog.
            let arm_idle_wake = is_idle_wait && wait_ms > active_poll_ms;
            let idle_woken = activity.wake_notify.notified();
            tokio::pin!(idle_woken);
            if arm_idle_wake {
                idle_woken.as_mut().enable();
                activity.idle_sleeping.store(true, Ordering::Relaxed);
                if activity.in_flight.load(Ordering::Acquire) > 0
                    || (activity.h1_write_state.load(Ordering::Acquire) & 1) != 0
                    || ws_tracker.has_active_tunnels()
                {
                    activity.idle_sleeping.store(false, Ordering::Relaxed);
                    continue;
                }
            }

            let idle_sleep = tokio::time::sleep(Duration::from_millis(wait_ms));

            tokio::select! {
                res = conn.as_mut() => {
                    if arm_idle_wake {
                        activity.idle_sleeping.store(false, Ordering::Relaxed);
                    }
                    if let Err(err) = res {
                        debug!(peer = %peer_addr, tls = is_tls, error = %err, "connection closed with error");
                    }
                    break 'conn_loop;
                }
                _ = conn_shutdown.changed() => {
                    if arm_idle_wake {
                        activity.idle_sleeping.store(false, Ordering::Relaxed);
                    }
                    conn.as_mut().graceful_shutdown();
                    if let Err(err) = conn.await {
                        debug!(peer = %peer_addr, tls = is_tls, error = %err, "connection error during drain");
                    }
                    break 'conn_loop;
                }
                _ = &mut idle_woken, if arm_idle_wake => {
                    activity.idle_sleeping.store(false, Ordering::Relaxed);
                }
                _ = idle_sleep => {
                    if arm_idle_wake {
                        activity.idle_sleeping.store(false, Ordering::Relaxed);
                    }
                    if activity.in_flight.load(Ordering::Acquire) == 0
                        && !ws_tracker.has_active_tunnels()
                    {
                        let now_ms = activity.now_ms();
                        if activity.active_since_check.swap(false, Ordering::AcqRel) {
                            last_activity_ms = now_ms;
                        } else if now_ms.saturating_sub(last_activity_ms) >= idle_ms {
                            debug!(peer = %peer_addr, tls = is_tls, "closing idle keep-alive connection");
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(IDLE_GRACEFUL_DRAIN_CAP, conn.as_mut()).await;
                            break 'conn_loop;
                        }
                    }
                }
            }
        }
    }
    ws_tracker.await_tunnel().await;
}

/// Shared atomic holder for the active TLS acceptor, allowing zero-downtime certificate rotation on SIGHUP.
pub type TlsAcceptorHolder = Arc<ArcSwap<Option<TlsAcceptor>>>;

/// Compare two `ServerConfig` values and return names of listener/connection fields that
/// are captured at startup and require a full process restart to take effect.
pub fn diff_restart_required_server_fields(
    old: &ServerConfig,
    new: &ServerConfig,
) -> Vec<&'static str> {
    old.diff_restart_required(new)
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
    use crate::core::storage::{retry_for, PATIENCE_OF_RARE_READERS};
    retry_for(PATIENCE_OF_RARE_READERS, || {
        let new_cfg = GatewayConfig::from_file(path)?;
        reload_state_from_config_with_tls(holder, tls_holder, &new_cfg)
    })
}

/// Repeat `load` for up to a minute while files that it reads are on storage that does not answer, which
/// may just be slow to come up.
pub fn wait_for_storage<T, E>(load: impl Fn() -> Result<T, E>) -> Result<T, E> {
    crate::core::storage::retry_for(crate::core::storage::PATIENCE_AT_STARTUP, load)
}

/// Like [`wait_for_storage`], for files that are read before logging is set up.
pub fn wait_for_storage_before_logging<T, E>(load: impl Fn() -> Result<T, E>) -> Result<T, E> {
    let tell = |blocked: &[std::path::PathBuf]| {
        for path in blocked {
            eprintln!(
                "warning: storage does not answer for '{}'; waiting for it",
                path.display()
            );
        }
    };
    let limit = crate::core::storage::PATIENCE_AT_STARTUP;
    crate::core::storage::retry_for_and_tell(limit, tell, load)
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
    let mut restart_only = diff_restart_required_server_fields(&current.config.server, &cfg.server);
    if current.config.startup_tls_enabled == cfg.server.tls.is_some() {
        restart_only.retain(|f| *f != "server.tls (enabled/disabled)");
    } else if !restart_only.contains(&"server.tls (enabled/disabled)") {
        restart_only.push("server.tls (enabled/disabled)");
    }
    if current.config.metrics_latency_buckets != cfg.metrics.latency_buckets {
        restart_only.push("metrics.latency_buckets");
    }
    if current.config.logging.level != cfg.logging.level
        || current.config.logging.format != cfg.logging.format
    {
        restart_only.push("logging");
    }
    if current.config.tracing.enabled != cfg.tracing.enabled
        || current.config.tracing.otlp_endpoint != cfg.tracing.otlp_endpoint
        || current.config.tracing.protocol != cfg.tracing.protocol
        || current.config.tracing.service_name != cfg.tracing.service_name
        || current.config.tracing.sample_ratio.to_bits() != cfg.tracing.sample_ratio.to_bits()
        || current.config.tracing.headers != cfg.tracing.headers
    {
        restart_only.push("tracing");
    }

    if current.config.server.proxy_protocol
        && cfg.server.proxy_protocol_trusted_proxies.is_empty()
        && cfg.server.trusted_proxies.is_empty()
    {
        return Err(crate::config::ConfigError::Validation(vec![
            "cannot clear trusted_proxies/proxy_protocol_trusted_proxies while server.proxy_protocol is active on the running listener (restart required to disable proxy_protocol)".into(),
        ]));
    }

    // Reload TLS certificates before swapping gateway state so invalid certs abort the reload cleanly.
    // Check `startup_tls_enabled` (not `current.config.server.tls.is_some()`) so a two-step reload
    // that temporarily omitted `server.tls` never permanently disables certificate rotation.
    let new_tls = if let (Some(_), Some(tls_cfg)) = (tls_holder, &cfg.server.tls) {
        if current.config.startup_tls_enabled {
            Some(build_tls_acceptor(tls_cfg).map_err(|e| {
                crate::config::ConfigError::Compile(format!(
                    "failed to reload TLS certificates: {e}"
                ))
            })?)
        } else {
            None
        }
    } else {
        None
    };

    let reloaded_tls_mtls_hash = new_tls
        .as_ref()
        .map(|acceptor| crate::tls::listener_mtls_policy_hash_for_config(acceptor.config()));

    let new_state =
        GatewayState::from_config_reloading_with_tls_status(cfg, &current, reloaded_tls_mtls_hash)?;
    new_state
        .metrics
        .config_reloads
        .fetch_add(1, Ordering::Relaxed);

    // Swap `state_holder` BEFORE `tls_holder` with zero intervening I/O so any connection
    // handshaked with `new_tls` is guaranteed to observe `new_state` (zero false-positive 421),
    // while connections handshaked with the old `TlsAcceptor` observe `new_state` and fail closed
    // with `421 Misdirected Request`.
    holder.store(Arc::new(new_state));
    if let (Some(th), Some(acceptor)) = (tls_holder, new_tls) {
        let client_auth = crate::tls::client_auth_for_config(acceptor.config());
        let policy = (reloaded_tls_mtls_hash.unwrap_or(0), client_auth);
        let connections = Arc::clone(&holder.load().client_connections);
        // First, so that handshakes with the new acceptor always find the policy for it.
        connections.set_policies(move |_| policy.clone());
        th.store(Arc::new(Some(acceptor)));
        if let Some(tls_cfg) = &cfg.server.tls {
            let cert_count =
                usize::from(!tls_cfg.cert_path.trim().is_empty()) + tls_cfg.certificates.len();
            info!(cert_count, "TLS certificates reloaded for new connections");
        }
    }

    if !restart_only.is_empty() {
        warn!(
            changed_fields = %restart_only.join(", "),
            "configuration reload detected changes to server fields that require a restart to take effect"
        );
    }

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

/// Manages standalone YAML `l4:` TCP/UDP proxy listeners (including SIGHUP hot-reload) and
/// guarantees cleanup even on early errors or future cancellation via `Drop`.
struct StandaloneL4Guard {
    manager: Arc<crate::proxy::l4::L4Manager>,
    watch_task: Option<tokio::task::JoinHandle<()>>,
    shut_down: bool,
}

impl StandaloneL4Guard {
    fn start(bind_ip: std::net::IpAddr, state_holder: Arc<ArcSwap<GatewayState>>) -> Self {
        let initial = state_holder.load();
        let limits = crate::proxy::l4::L4Limits::from_config(&initial.config.l4);
        let runtime =
            crate::proxy::l4::tcp::L4RuntimeContext::with_metrics(Arc::clone(&initial.metrics));
        Self::start_with_manager(
            Arc::new(crate::proxy::l4::L4Manager::new_with_limits_and_context(
                bind_ip, limits, runtime,
            )),
            state_holder,
        )
    }

    #[cfg(target_os = "linux")]
    fn start_with_workers(
        bind_ip: std::net::IpAddr,
        senders: Vec<tokio::sync::mpsc::UnboundedSender<crate::proxy::l4::L4WorkerCmd>>,
        state_holder: Arc<ArcSwap<GatewayState>>,
    ) -> Self {
        let initial = state_holder.load();
        let limits = crate::proxy::l4::L4Limits::from_config(&initial.config.l4);
        let runtime =
            crate::proxy::l4::tcp::L4RuntimeContext::with_metrics(Arc::clone(&initial.metrics));
        Self::start_with_manager(
            Arc::new(
                crate::proxy::l4::L4Manager::with_external_workers_and_context(
                    bind_ip, senders, limits, runtime,
                ),
            ),
            state_holder,
        )
    }

    fn start_with_manager(
        manager: Arc<crate::proxy::l4::L4Manager>,
        state_holder: Arc<ArcSwap<GatewayState>>,
    ) -> Self {
        let mut last_l4 = {
            let initial = state_holder.load();
            manager.reconcile_config(&initial.config.l4);
            initial.config.l4.clone()
        };
        let watch_mgr = Arc::clone(&manager);
        let watch_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                let cur_l4 = {
                    let cur = state_holder.load();
                    if cur.config.l4 == last_l4 {
                        None
                    } else {
                        Some(cur.config.l4.clone())
                    }
                };
                if let Some(next_l4) = cur_l4 {
                    watch_mgr.reconcile_config(&next_l4);
                    last_l4 = next_l4;
                }
            }
        });
        Self {
            manager,
            watch_task: Some(watch_task),
            shut_down: false,
        }
    }

    #[cfg(target_os = "linux")]
    fn drain_timeout_ms(&self) -> Arc<std::sync::atomic::AtomicU64> {
        self.manager.drain_timeout_ms()
    }

    async fn shutdown(mut self) {
        self.shut_down = true;
        if let Some(task) = self.watch_task.take() {
            task.abort();
            let _ = task.await;
        }
        self.manager.shutdown_all_async().await;
    }
}

impl Drop for StandaloneL4Guard {
    fn drop(&mut self) {
        if let Some(task) = self.watch_task.take() {
            task.abort();
        }
        if !self.shut_down {
            // Non-blocking cancellation on unexpected drop/early return: signals all L4 listeners
            // and worker pool threads to stop immediately without risking blocking an async thread.
            self.manager.stop_all_nonblocking();
        }
    }
}

fn parse_socket_addr_field(field: &str, raw: &str) -> std::io::Result<SocketAddr> {
    raw.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid {field} '{raw}': {e}"),
        )
    })
}

async fn bind_admin_listener_and_warn(
    admin_addr: Option<SocketAddr>,
    listen_addr: SocketAddr,
    http_addr: Option<SocketAddr>,
    metrics_enabled: bool,
) -> std::io::Result<Option<TcpListener>> {
    match admin_addr {
        Some(aa) => {
            let l = TcpListener::bind(aa).await?;
            info!(
                admin_listen = %aa,
                "axle admin listener bound for /__health and /__metrics"
            );
            Ok(Some(l))
        }
        None => {
            let non_loopback_http = http_addr.is_some_and(|a| !a.ip().is_loopback());
            if metrics_enabled && (!listen_addr.ip().is_loopback() || non_loopback_http) {
                warn!(
                    listen = %listen_addr,
                    "metrics endpoint /__metrics is exposed on a non-loopback address; set server.admin_listen to isolate operational endpoints"
                );
            }
            Ok(None)
        }
    }
}

/// Isolate HTTP/3 from TCP so UDP/QUIC floods can never starve TCP HTTPS while keeping the
/// combined connection budget within `max_connections`.
#[inline]
fn split_connection_budget(max_connections: usize, http3_active: bool) -> (usize, usize) {
    if http3_active {
        let h3_budget = (max_connections / 2).max(1);
        let tcp_budget = max_connections.saturating_sub(h3_budget).max(1);
        (tcp_budget, h3_budget)
    } else {
        (max_connections, 0)
    }
}

fn record_listener_task_result(
    label: &str,
    res: Result<std::io::Result<()>, tokio::task::JoinError>,
    first_err: &mut Option<std::io::Error>,
) {
    match res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            error!(error = %e, "{label} exited with error");
            if first_err.is_none() {
                *first_err = Some(e);
            }
        }
        Err(e) => {
            error!(error = %e, "{label} task panicked");
            if first_err.is_none() {
                *first_err = Some(std::io::Error::other(e.to_string()));
            }
        }
    }
}

pub async fn run_server_with_tls_holder(
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let snapshot = state_holder.load();
    let listen_addr = parse_socket_addr_field("server.listen", &snapshot.config.server.listen)?;

    let tls_enabled = tls_holder.load().is_some();
    let http3_enabled = snapshot.config.server.is_http3_enabled();

    let listener = TcpListener::bind(listen_addr).await?;
    let bound_addr = listener.local_addr()?;

    let http3_endpoint = if http3_enabled {
        if snapshot.config.server.proxy_protocol {
            warn!(
                listen = %bound_addr,
                "server.http3 cannot be enabled alongside server.proxy_protocol (PROXY protocol is TCP-only and raw UDP peers would skew ClientIP/rate-limit/CrowdSec); HTTP/3 will not start"
            );
            None
        } else if tls_enabled {
            let transport_settings =
                crate::tls::QuicTransportSettings::from_server_config(&snapshot.config.server);
            let ep =
                crate::http3::bind_http3_endpoint(bound_addr, &tls_holder, transport_settings)?;
            let effective_port = snapshot
                .config
                .server
                .effective_http3_advertised_port()
                .unwrap_or(bound_addr.port());
            let ma = snapshot.config.server.http3_alt_svc_max_age;
            let alt_svc_val =
                http::HeaderValue::from_str(&format!("h3=\":{effective_port}\"; ma={ma}")).ok();
            snapshot
                .bound_http3_alt_svc
                .store(Arc::new(alt_svc_val.clone()));
            info!(
                http3_listen = %bound_addr,
                alt_svc = ?alt_svc_val,
                "axle HTTP/3 (QUIC) listener bound alongside TLS listener"
            );
            Some(ep)
        } else {
            warn!(
                listen = %bound_addr,
                "server.http3 is enabled but TLS is not configured; HTTP/3 requires TLS and will not start"
            );
            None
        }
    } else {
        None
    };

    let http_listener = match &snapshot.config.server.http_listen {
        Some(http_str) => {
            let http_addr = parse_socket_addr_field("server.http_listen", http_str)?;
            let l = TcpListener::bind(http_addr).await?;
            info!(
                http_listen = %http_addr,
                https_redirect = snapshot.config.https_redirect.is_some(),
                "axle plain-HTTP listener bound alongside TLS listener"
            );
            Some((l, http_addr))
        }
        None => None,
    };

    let admin_addr = snapshot
        .config
        .server
        .admin_listen
        .as_deref()
        .map(|s| parse_socket_addr_field("server.admin_listen", s))
        .transpose()?;
    let admin_listener = bind_admin_listener_and_warn(
        admin_addr,
        listen_addr,
        http_listener.as_ref().map(|(_, a)| *a),
        snapshot.config.server.metrics_enabled,
    )
    .await?;

    let max_connections = snapshot.config.server.max_connections;

    info!(
        gateway = %snapshot.config.name,
        listen = %listen_addr,
        tls = tls_enabled,
        http3 = http3_endpoint.is_some(),
        proxy_protocol = snapshot.config.server.proxy_protocol,
        max_connections,
        endpoints = snapshot.config.endpoints.len(),
        "axle gateway listening"
    );
    drop(snapshot);

    let serve_ops = admin_listener.is_none();
    let (tcp_max_conns, h3_max_conns) =
        split_connection_budget(max_connections, http3_endpoint.is_some());
    let shared_public_sem = Arc::new(Semaphore::new(tcp_max_conns.min(Semaphore::MAX_PERMITS)));

    let l4_guard = StandaloneL4Guard::start(bound_addr.ip(), Arc::clone(&state_holder));
    let res = if admin_listener.is_some() || http_listener.is_some() || http3_endpoint.is_some() {
        let (stop_tx, stop_rx_pub) = watch::channel(false);
        let mut stop_rx_pub = stop_rx_pub;

        let mut admin_task = admin_listener.map(|admin_l| {
            let mut stop_rx_admin = stop_tx.subscribe();
            let admin_holder = Arc::clone(&state_holder);
            tokio::spawn(async move {
                serve_admin_with_listener(admin_l, admin_holder, async move {
                    let _ = stop_rx_admin.changed().await;
                })
                .await
            })
        });

        let mut http3_task = http3_endpoint.map(|(h3_ep, shared_quic)| {
            let mut stop_rx_h3 = stop_tx.subscribe();
            let h3_holder = Arc::clone(&state_holder);
            let h3_tls = Arc::clone(&tls_holder);
            let h3_sem = Arc::new(Semaphore::new(h3_max_conns.min(Semaphore::MAX_PERMITS)));
            tokio::spawn(async move {
                crate::http3::serve_http3_listener(
                    h3_ep,
                    shared_quic,
                    h3_holder,
                    h3_tls,
                    serve_ops,
                    h3_sem,
                    async move {
                        let _ = stop_rx_h3.changed().await;
                    },
                )
                .await
            })
        });

        let mut http_task = http_listener.map(|(http_l, _)| {
            let mut stop_rx_http = stop_tx.subscribe();
            let http_holder = Arc::clone(&state_holder);
            let no_tls = Arc::new(ArcSwap::from_pointee(None));
            let http_sem = Arc::clone(&shared_public_sem);
            tokio::spawn(async move {
                serve_listener_inner(
                    http_l,
                    http_holder,
                    no_tls,
                    ListenerMode::Public { serve_ops },
                    http_sem,
                    async move {
                        let _ = stop_rx_http.changed().await;
                    },
                )
                .await
            })
        });

        let pub_task = serve_listener_inner(
            listener,
            state_holder,
            tls_holder,
            ListenerMode::Public { serve_ops },
            shared_public_sem,
            async move {
                let _ = stop_rx_pub.changed().await;
            },
        );

        tokio::pin!(pub_task);
        tokio::pin!(shutdown);

        async fn poll_opt_task(
            opt: &mut Option<tokio::task::JoinHandle<std::io::Result<()>>>,
        ) -> Result<std::io::Result<()>, tokio::task::JoinError> {
            match opt {
                Some(handle) => handle.await,
                None => std::future::pending().await,
            }
        }

        let mut http_err: Option<std::io::Error> = None;
        let pub_res = tokio::select! {
            res = &mut pub_task => {
                let _ = stop_tx.send(true);
                res
            }
            hres = poll_opt_task(&mut http_task) => {
                let _ = stop_tx.send(true);
                http_task = None;
                record_listener_task_result("plain-HTTP listener", hres, &mut http_err);
                pub_task.await
            }
            h3res = poll_opt_task(&mut http3_task) => {
                let _ = stop_tx.send(true);
                http3_task = None;
                record_listener_task_result("HTTP/3 listener", h3res, &mut http_err);
                pub_task.await
            }
            ares = poll_opt_task(&mut admin_task) => {
                let _ = stop_tx.send(true);
                admin_task = None;
                record_listener_task_result("admin listener", ares, &mut http_err);
                pub_task.await
            }
            _ = &mut shutdown => {
                let _ = stop_tx.send(true);
                pub_task.await
            }
        };
        if let Some(task) = http_task {
            record_listener_task_result("plain-HTTP listener", task.await, &mut http_err);
        }
        if let Some(task) = http3_task {
            record_listener_task_result("HTTP/3 listener", task.await, &mut http_err);
        }
        if let Some(task) = admin_task {
            record_listener_task_result("admin listener", task.await, &mut http_err);
        }
        pub_res.and(match http_err {
            Some(e) => Err(e),
            None => Ok(()),
        })
    } else {
        serve_listener_inner(
            listener,
            state_holder,
            tls_holder,
            ListenerMode::Public { serve_ops: true },
            shared_public_sem,
            shutdown,
        )
        .await
    };
    l4_guard.shutdown().await;
    res
}

#[cfg(target_os = "linux")]
fn bind_reuseport_std_listener(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    crate::util::bind_reuseport_tcp_socket(addr)
}

/// Thread-per-core Linux runner using `SO_REUSEPORT` + per-worker `current_thread` Tokio runtimes.
///
/// Each worker thread owns its own accept socket, `epoll` reactor, timer wheel, and lock-free
/// thread-local HTTP/1.1 upstream connection pool — eliminating Tokio work-stealing, cross-core
/// cache bouncing, and pool mutex contention. Falls back to `run_server_with_tls_holder` on
/// non-Linux platforms or when binding ephemeral port `0`.
pub async fn run_server_thread_per_core(
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        run_server_with_tls_holder(state_holder, tls_holder, shutdown).await
    }

    #[cfg(target_os = "linux")]
    {
        let snapshot = state_holder.load();
        let listen_addr = parse_socket_addr_field("server.listen", &snapshot.config.server.listen)?;
        let http_addr = snapshot
            .config
            .server
            .http_listen
            .as_deref()
            .map(|s| parse_socket_addr_field("server.http_listen", s))
            .transpose()?;
        let admin_addr = snapshot
            .config
            .server
            .admin_listen
            .as_deref()
            .map(|s| parse_socket_addr_field("server.admin_listen", s))
            .transpose()?;

        // Ephemeral port 0 cannot be shared across independent SO_REUSEPORT sockets reliably.
        if listen_addr.port() == 0 || http_addr.is_some_and(|a| a.port() == 0) {
            drop(snapshot);
            return run_server_with_tls_holder(state_holder, tls_holder, shutdown).await;
        }

        let num_workers = worker_count();

        let mut pub_listeners = Vec::with_capacity(num_workers);
        for _ in 0..num_workers {
            pub_listeners.push(bind_reuseport_std_listener(listen_addr)?);
        }

        let mut http_listeners =
            Vec::with_capacity(if http_addr.is_some() { num_workers } else { 0 });
        if let Some(ha) = http_addr {
            for _ in 0..num_workers {
                http_listeners.push(bind_reuseport_std_listener(ha)?);
            }
            info!(
                http_listen = %ha,
                https_redirect = snapshot.config.https_redirect.is_some(),
                workers = num_workers,
                "axle plain-HTTP SO_REUSEPORT listeners bound alongside TLS listener"
            );
        }

        let admin_listener = bind_admin_listener_and_warn(
            admin_addr,
            listen_addr,
            http_addr,
            snapshot.config.server.metrics_enabled,
        )
        .await?;

        let tls_enabled = tls_holder.load().is_some();
        let http3_enabled = snapshot.config.server.is_http3_enabled();
        let max_connections = snapshot.config.server.max_connections;

        let bound_pub_addr = pub_listeners[0].local_addr()?;
        let (mut http3_udp_sockets, http3_initial_cfg) = if http3_enabled {
            if snapshot.config.server.proxy_protocol {
                warn!(
                    listen = %bound_pub_addr,
                    "server.http3 cannot be enabled alongside server.proxy_protocol (PROXY protocol is TCP-only and raw UDP peers would skew ClientIP/rate-limit/CrowdSec); HTTP/3 will not start"
                );
                (Vec::new(), None)
            } else if tls_enabled {
                let transport_settings =
                    crate::tls::QuicTransportSettings::from_server_config(&snapshot.config.server);
                let (initial_cfg, shared_quic) =
                    crate::http3::build_initial_http3_config(&tls_holder, transport_settings)?;
                let mut udp_socks = Vec::with_capacity(num_workers);
                for _ in 0..num_workers {
                    udp_socks.push(crate::http3::bind_reuseport_udp_socket(bound_pub_addr)?);
                }
                let effective_port = snapshot
                    .config
                    .server
                    .effective_http3_advertised_port()
                    .unwrap_or(bound_pub_addr.port());
                let ma = snapshot.config.server.http3_alt_svc_max_age;
                let alt_svc_val =
                    http::HeaderValue::from_str(&format!("h3=\":{effective_port}\"; ma={ma}")).ok();
                snapshot
                    .bound_http3_alt_svc
                    .store(Arc::new(alt_svc_val.clone()));
                info!(
                    http3_listen = %bound_pub_addr,
                    workers = num_workers,
                    alt_svc = ?alt_svc_val,
                    "axle HTTP/3 (QUIC) SO_REUSEPORT listeners bound alongside TLS listener"
                );
                (udp_socks, Some((initial_cfg, shared_quic)))
            } else {
                warn!(
                    listen = %bound_pub_addr,
                    "server.http3 is enabled but TLS is not configured; HTTP/3 requires TLS and will not start"
                );
                (Vec::new(), None)
            }
        } else {
            (Vec::new(), None)
        };
        let http3_active = http3_initial_cfg.is_some();

        info!(
            gateway = %snapshot.config.name,
            listen = %bound_pub_addr,
            tls = tls_enabled,
            http3 = http3_active,
            workers = num_workers,
            proxy_protocol = snapshot.config.server.proxy_protocol,
            max_connections,
            endpoints = snapshot.config.endpoints.len(),
            "axle gateway listening (thread-per-core SO_REUSEPORT)"
        );
        drop(snapshot);

        let serve_ops = admin_listener.is_none();
        let http_serve_ops = serve_ops;
        let (tcp_budget, h3_budget) = split_connection_budget(max_connections, http3_active);
        // Divide TCP and HTTP/3 connection budgets across workers (min 1 per worker) to avoid cross-core Semaphore contention.
        let per_worker_max_conns = (tcp_budget / num_workers).max(1);
        let per_worker_h3_max_conns = (h3_budget / num_workers).max(1);
        let (stop_tx, _) = watch::channel(false);
        let (worker_exit_tx, mut worker_exit_rx) =
            tokio::sync::mpsc::unbounded_channel::<(usize, std::io::Result<()>)>();

        struct WorkerExitGuard {
            worker_idx: usize,
            tx: tokio::sync::mpsc::UnboundedSender<(usize, std::io::Result<()>)>,
            result: Option<std::io::Result<()>>,
        }
        impl Drop for WorkerExitGuard {
            fn drop(&mut self) {
                let res = self.result.take().unwrap_or_else(|| {
                    Err(std::io::Error::other(format!(
                        "axle worker {} panicked",
                        self.worker_idx
                    )))
                });
                let _ = self.tx.send((self.worker_idx, res));
            }
        }

        let mut admin_task = admin_listener.map(|admin_l| {
            let mut stop_rx_admin = stop_tx.subscribe();
            let admin_holder = Arc::clone(&state_holder);
            tokio::spawn(async move {
                serve_admin_with_listener(admin_l, admin_holder, async move {
                    let _ = stop_rx_admin.changed().await;
                })
                .await
            })
        });

        let mut l4_senders = Vec::with_capacity(num_workers);
        let mut l4_receivers = Vec::with_capacity(num_workers);
        for _ in 0..num_workers {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<crate::proxy::l4::L4WorkerCmd>();
            l4_senders.push(tx);
            l4_receivers.push(rx);
        }
        let l4_limits = crate::proxy::l4::L4Limits::from_config(&state_holder.load().config.l4);
        let l4_guard = StandaloneL4Guard::start_with_workers(
            bound_pub_addr.ip(),
            l4_senders,
            Arc::clone(&state_holder),
        );
        let l4_drain_timeout_ms = l4_guard.drain_timeout_ms();
        let mut worker_handles = Vec::with_capacity(num_workers);
        for worker_idx in 0..num_workers {
            let pub_std = pub_listeners.remove(0);
            let http_std = if !http_listeners.is_empty() {
                Some(http_listeners.remove(0))
            } else {
                None
            };
            let h3_udp_std = if !http3_udp_sockets.is_empty() {
                Some(http3_udp_sockets.remove(0))
            } else {
                None
            };
            let h3_cfg = http3_initial_cfg.clone();
            let l4_rx = l4_receivers.remove(0);
            let w_l4_drain_ms = Arc::clone(&l4_drain_timeout_ms);
            let w_holder = Arc::clone(&state_holder);
            let w_tls = Arc::clone(&tls_holder);
            let w_stop = stop_tx.subscribe();
            let w_exit_tx = worker_exit_tx.clone();

            let handle = std::thread::Builder::new()
                .name(format!("axle-worker-{worker_idx}"))
                .spawn(move || -> std::io::Result<()> {
                    let mut exit_guard = WorkerExitGuard {
                        worker_idx,
                        tx: w_exit_tx,
                        result: None,
                    };
                    crate::proxy::l7::fast_http1::set_thread_per_core_mode(true);
                    crate::proxy::l7::client::set_worker_shard_idx(worker_idx);
                    let res = (|| -> std::io::Result<()> {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;
                        rt.block_on(async move {
                            let pub_l = TcpListener::from_std(pub_std)?;
                            let w_sem = Arc::new(Semaphore::new(
                                per_worker_max_conns.min(Semaphore::MAX_PERMITS),
                            ));
                            let h3_bound = match (h3_udp_std, h3_cfg) {
                                (Some(udp), Some((cfg, shared_quic))) => Some((
                                    crate::http3::bind_http3_endpoint_from_socket(
                                        udp,
                                        &cfg,
                                        &shared_quic,
                                    )?,
                                    shared_quic,
                                )),
                                _ => None,
                            };

                            // Worker-local stop signal: fires when global `w_stop` fires OR when
                            // any sibling listener (public/http/h3) exits unexpectedly so a dead
                            // HTTP/3 listener is never silently swallowed behind `tokio::join!`.
                            let (local_stop_tx, _) = watch::channel(false);
                            let mut fwd_w_stop = w_stop.clone();
                            let fwd_local_tx = local_stop_tx.clone();
                            let fwd_task = tokio::spawn(async move {
                                let _ = fwd_w_stop.changed().await;
                                let _ = fwd_local_tx.send(true);
                            });

                            let h3_holder = Arc::clone(&w_holder);
                            let h3_tls = Arc::clone(&w_tls);
                            let h3_sem = Arc::new(Semaphore::new(
                                per_worker_h3_max_conns.min(Semaphore::MAX_PERMITS),
                            ));
                            let mut h3_stop = local_stop_tx.subscribe();
                            let h3_fail_tx = local_stop_tx.clone();
                            let h3_global_stop = w_stop.clone();
                            let h3_fut = async move {
                                if let Some((ep, shared_quic)) = h3_bound {
                                    let res = crate::http3::serve_http3_listener(
                                        ep,
                                        shared_quic,
                                        h3_holder,
                                        h3_tls,
                                        serve_ops,
                                        h3_sem,
                                        async move {
                                            if !*h3_stop.borrow() {
                                                let _ = h3_stop.changed().await;
                                            }
                                        },
                                    )
                                    .await;
                                    if !*h3_global_stop.borrow() {
                                        let _ = h3_fail_tx.send(true);
                                        return match res {
                                            Ok(()) => Err(std::io::Error::other(
                                                "HTTP/3 listener exited unexpectedly",
                                            )),
                                            Err(e) => Err(e),
                                        };
                                    }
                                    res
                                } else {
                                    Ok(())
                                }
                            };

                            let w_holder_http = Arc::clone(&w_holder);
                            let w_sem_http = Arc::clone(&w_sem);
                            let mut pub_stop = local_stop_tx.subscribe();
                            let pub_fail_tx = local_stop_tx.clone();
                            let pub_global_stop = w_stop.clone();
                            let pub_fut = async move {
                                let res = serve_listener_inner(
                                    pub_l,
                                    w_holder,
                                    w_tls,
                                    ListenerMode::Public { serve_ops },
                                    w_sem,
                                    async move {
                                        if !*pub_stop.borrow() {
                                            let _ = pub_stop.changed().await;
                                        }
                                    },
                                )
                                .await;
                                if !*pub_global_stop.borrow() {
                                    let _ = pub_fail_tx.send(true);
                                }
                                res
                            };

                            let l4_stop = local_stop_tx.subscribe();
                            let l4_fut = crate::proxy::l4::run_l4_worker_dispatcher(
                                l4_rx,
                                num_workers,
                                l4_limits,
                                w_l4_drain_ms,
                                l4_stop,
                            );

                            let res = if let Some(h_std) = http_std {
                                let http_l = TcpListener::from_std(h_std)?;
                                let mut h_stop = local_stop_tx.subscribe();
                                let h_fail_tx = local_stop_tx.clone();
                                let h_global_stop = w_stop.clone();
                                let no_tls = Arc::new(ArcSwap::from_pointee(None));
                                let http_fut = async move {
                                    let res = serve_listener_inner(
                                        http_l,
                                        w_holder_http,
                                        no_tls,
                                        ListenerMode::Public {
                                            serve_ops: http_serve_ops,
                                        },
                                        w_sem_http,
                                        async move {
                                            if !*h_stop.borrow() {
                                                let _ = h_stop.changed().await;
                                            }
                                        },
                                    )
                                    .await;
                                    if !*h_global_stop.borrow() {
                                        let _ = h_fail_tx.send(true);
                                    }
                                    res
                                };
                                let (pub_res, http_res, h3_res, ()) =
                                    tokio::join!(pub_fut, http_fut, h3_fut, l4_fut);
                                pub_res.and(http_res).and(h3_res)
                            } else {
                                let (pub_res, h3_res, ()) = tokio::join!(pub_fut, h3_fut, l4_fut);
                                pub_res.and(h3_res)
                            };
                            fwd_task.abort();
                            res
                        })
                    })();
                    exit_guard.result = Some(match &res {
                        Ok(()) => Ok(()),
                        Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
                    });
                    res
                })?;
            worker_handles.push(handle);
        }
        drop(worker_exit_tx);

        let mut first_err: Option<std::io::Error> = None;
        tokio::select! {
            _ = shutdown => {}
            Some((worker_idx, res)) = worker_exit_rx.recv() => {
                match res {
                    Ok(()) => {
                        error!(worker = worker_idx, "axle worker exited unexpectedly");
                        first_err = Some(std::io::Error::other(format!(
                            "axle worker {worker_idx} exited unexpectedly"
                        )));
                    }
                    Err(e) => {
                        error!(worker = worker_idx, error = %e, "axle worker exited with error");
                        first_err = Some(e);
                    }
                }
            }
            admin_res = async {
                match admin_task.as_mut() {
                    Some(task) => task.await,
                    None => std::future::pending().await,
                }
            } => {
                admin_task = None;
                match admin_res {
                    Ok(Ok(())) => {
                        error!("admin listener exited unexpectedly");
                        first_err = Some(std::io::Error::other("admin listener exited unexpectedly"));
                    }
                    Ok(Err(e)) => {
                        error!(error = %e, "admin listener exited with error");
                        first_err = Some(e);
                    }
                    Err(e) => {
                        error!(error = %e, "admin listener task failed");
                        first_err = Some(std::io::Error::other(format!("admin listener task failed: {e}")));
                    }
                }
            }
        }
        let _ = stop_tx.send(true);
        l4_guard.shutdown().await;

        if let Some(task) = admin_task {
            match task.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    error!(error = %e, "admin listener exited with error");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => {
                    error!(error = %e, "admin listener task failed");
                    if first_err.is_none() {
                        first_err = Some(std::io::Error::other(format!(
                            "admin listener task failed: {e}"
                        )));
                    }
                }
            }
        }

        let join_res = tokio::task::spawn_blocking(move || {
            let mut err: Option<std::io::Error> = None;
            for h in worker_handles {
                match h.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        if err.is_none() {
                            err = Some(e);
                        }
                    }
                    Err(_) => {
                        if err.is_none() {
                            err = Some(std::io::Error::other("axle worker thread panicked"));
                        }
                    }
                }
            }
            err
        })
        .await;

        if let Ok(Some(e)) = join_res {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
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
    let snap = state_holder.load();
    let serve_ops = snap.config.server.admin_listen.is_none();
    let sem = Arc::new(Semaphore::new(
        snap.config
            .server
            .max_connections
            .min(Semaphore::MAX_PERMITS),
    ));
    drop(snap);
    serve_listener_inner(
        listener,
        state_holder,
        tls_holder,
        ListenerMode::Public { serve_ops },
        sem,
        shutdown,
    )
    .await
}

/// Serve only operational endpoints (`/__health`, `/__metrics`, `/ping`, plus optional `/api/*`)
/// on a dedicated admin listener.
pub async fn serve_admin_with_listener(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let no_tls = Arc::new(ArcSwap::from_pointee(None));
    let sem = Arc::new(Semaphore::new(
        state_holder
            .load()
            .config
            .server
            .max_connections
            .min(Semaphore::MAX_PERMITS),
    ));
    serve_listener_inner(
        listener,
        state_holder,
        no_tls,
        ListenerMode::Admin,
        sem,
        shutdown,
    )
    .await
}

/// Serve the dedicated Traefik v3 read-only REST API (`/api/*`, `/ping`, and `/metrics` when
/// `--traefik-metrics` is enabled) on a dedicated listener (`--traefik-api-listen`).
#[cfg(feature = "pangolin")]
pub async fn serve_traefik_api_with_listener(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let no_tls = Arc::new(ArcSwap::from_pointee(None));
    let sem = Arc::new(Semaphore::new(
        state_holder
            .load()
            .config
            .server
            .max_connections
            .min(Semaphore::MAX_PERMITS),
    ));
    serve_listener_inner(
        listener,
        state_holder,
        no_tls,
        ListenerMode::TraefikApi,
        sem,
        shutdown,
    )
    .await
}

/// RAII guard decrementing `axle_active_connections` (and optional `traefik_open_connections`)
/// when a public TCP connection closes.
struct ActiveConnMetricGuard {
    metrics: Arc<crate::metrics::Metrics>,
    #[cfg(feature = "pangolin")]
    traefik_is_tls: Option<bool>,
}

impl Drop for ActiveConnMetricGuard {
    #[inline]
    fn drop(&mut self) {
        self.metrics.dec_active_connection();
        #[cfg(feature = "pangolin")]
        if let Some(is_tls) = self.traefik_is_tls {
            self.metrics.dec_traefik_open_connection(is_tls, "tcp");
        }
    }
}

struct TlsStreamServeCtx {
    #[cfg(feature = "k8s")]
    separate_routes: bool,
    holder: Arc<ArcSwap<GatewayState>>,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    acceptor: Arc<Option<TlsAcceptor>>,
    #[cfg(feature = "pangolin")]
    passthrough_routes: Option<Arc<Vec<crate::proxy::l4::tcp::TcpRoute>>>,
    tls_handshake_timeout: Duration,
    allow_l7_proxy_trust: bool,
    mode: ListenerMode,
    conn_timeouts: ConnTimeouts,
}

async fn serve_stream_with_optional_tls<S>(
    stream: S,
    #[cfg_attr(not(feature = "pangolin"), allow(unused_mut))] mut ctx: TlsStreamServeCtx,
    #[cfg_attr(not(feature = "pangolin"), allow(unused_mut))] mut conn_shutdown: watch::Receiver<
        bool,
    >,
) where
    S: AsyncRead + AsyncWrite + ClientSocket + Unpin + Send + 'static,
{
    #[cfg(not(feature = "pangolin"))]
    let _ = ctx.local_addr;

    #[cfg(feature = "pangolin")]
    if ctx.acceptor.is_some() && matches!(ctx.mode, ListenerMode::Public { .. }) {
        if let Some(routes) = ctx.passthrough_routes.take() {
            let mut stream = stream;
            let peek_timeout = ctx
                .tls_handshake_timeout
                .min(crate::proxy::l4::sni::DEFAULT_SNI_PEEK_TIMEOUT);
            let peek_started = Instant::now();
            let peek_res = tokio::select! {
                _ = conn_shutdown.changed() => return,
                res = crate::proxy::l4::sni::peek_client_hello_sni(&mut stream, peek_timeout) => res,
            };
            let (sni, peeked) = match peek_res {
                Ok(pair) => pair,
                Err(err) => {
                    let st = ctx.holder.load();
                    if st.config.server.metrics_enabled {
                        st.metrics.record_tls_handshake(false);
                    }
                    debug!(peer = %ctx.peer_addr, error = %err, "HTTPS listener SNI peek failed");
                    return;
                }
            };
            // Gate HTTPS (`websecure`) TLS passthrough strictly on a valid extracted TLS ClientHello
            // SNI so non-TLS plaintext, 0-byte EOF, malformed records, and timed-out connections
            // never match passthrough rules (including `!HostSNI(...)`) and fall through to TLS termination.
            if let Some(sni_host) = sni.as_deref() {
                let client_ip = ctx.peer_addr.ip();
                let Ok(route) =
                    crate::proxy::l4::tcp::find_tcp_route(&routes, Some(sni_host), client_ip)
                else {
                    let st = ctx.holder.load();
                    if st.config.server.metrics_enabled {
                        st.metrics.record_l4_tcp_error();
                    }
                    return;
                };
                if let Some(route) = route {
                    let (access_log, passthrough_metrics) = {
                        let st = ctx.holder.load();
                        let m = st
                            .config
                            .server
                            .metrics_enabled
                            .then(|| Arc::clone(&st.metrics));
                        (st.pangolin_access_log.clone(), m)
                    };
                    crate::proxy::l4::tcp::serve_matched_passthrough_stream(
                        stream,
                        peeked,
                        crate::proxy::l4::tcp::MatchedPassthroughCtx {
                            peer_addr: ctx.peer_addr,
                            local_addr: ctx.local_addr,
                            route,
                            sni: Some(sni_host),
                            access_log: access_log.as_deref(),
                            metrics: passthrough_metrics,
                        },
                        || ctx.holder.load().config.l4.tcp_drain_timeout,
                        conn_shutdown,
                    )
                    .await;
                    return;
                }
            }
            ctx.tls_handshake_timeout = ctx
                .tls_handshake_timeout
                .saturating_sub(peek_started.elapsed())
                .max(Duration::from_millis(100));
            let prefixed = crate::proxy_protocol::PrefixedStream::new(
                bytes::BytesMut::from(peeked.as_slice()),
                stream,
            );
            serve_stream_with_tls_inner(prefixed, ctx, conn_shutdown).await;
            return;
        }
    }

    serve_stream_with_tls_inner(stream, ctx, conn_shutdown).await;
}

async fn accept_plain_tls<S>(
    stream: S,
    tls: &TlsAcceptor,
    holder: &ArcSwap<GatewayState>,
    peer_addr: SocketAddr,
    tls_handshake_timeout: Duration,
    conn_shutdown: &mut watch::Receiver<bool>,
) -> Option<tokio_rustls::server::TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        _ = conn_shutdown.changed() => None,
        res = tokio::time::timeout(tls_handshake_timeout, tls.accept(stream)) => match res {
            Ok(Ok(s)) => {
                let st = holder.load();
                if st.config.server.metrics_enabled {
                    st.metrics.record_tls_handshake(true);
                }
                Some(s)
            }
            Ok(Err(err)) => {
                let st = holder.load();
                if st.config.server.metrics_enabled {
                    st.metrics.record_tls_handshake(false);
                }
                debug!(peer = %peer_addr, error = %err, "TLS handshake failed");
                None
            }
            Err(_) => {
                let st = holder.load();
                if st.config.server.metrics_enabled {
                    st.metrics.record_tls_handshake(false);
                }
                debug!(peer = %peer_addr, "TLS handshake timed out");
                None
            }
        }
    }
}

async fn serve_stream_with_tls_inner<S>(
    stream: S,
    ctx: TlsStreamServeCtx,
    mut conn_shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + ClientSocket + Unpin + Send + 'static,
{
    let TlsStreamServeCtx {
        #[cfg(feature = "k8s")]
        separate_routes,
        holder,
        peer_addr,
        local_addr: _,
        acceptor,
        tls_handshake_timeout,
        allow_l7_proxy_trust,
        mode,
        conn_timeouts,
        #[cfg(feature = "pangolin")]
        passthrough_routes,
    } = ctx;
    #[cfg(feature = "pangolin")]
    drop(passthrough_routes);
    if let Some(tls) = acceptor.as_ref() {
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        let (per_host_tls, acme_challenges) = {
            let st = holder.load();
            let ph = st.per_host_tls.as_ref().and_then(|table| table.load());
            #[cfg(not(feature = "pangolin"))]
            let acme = None::<()>;
            #[cfg(feature = "pangolin")]
            let acme = st
                .acme_challenges
                .as_ref()
                .filter(|s| s.has_tls_alpn_challenges())
                .cloned();
            (ph, acme)
        };

        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        let mut handshake_mtls_policy: u64 =
            crate::tls::default_mtls_policy_hash_for_config(tls.config());
        let handshake_listener_mtls_policy: u64 =
            crate::tls::listener_mtls_policy_hash_for_config(tls.config());
        // Without either hash there is no client authentication, and nothing to look up.
        let has_policy = handshake_listener_mtls_policy != 0;
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        let has_policy =
            has_policy || handshake_mtls_policy != crate::tls::DEFAULT_MTLS_POLICY_HASH;
        #[cfg_attr(not(any(feature = "k8s", feature = "pangolin")), allow(unused_mut))]
        let mut asks_for_certificate =
            has_policy && crate::tls::client_auth_for_config(tls.config()).asks_for_certificate();

        // Of a host whose clients are served without a valid certificate too.
        #[cfg(feature = "k8s")]
        let mut unverified = None;
        let tls_stream = {
            #[cfg(any(feature = "k8s", feature = "pangolin"))]
            if per_host_tls.is_some() || acme_challenges.is_some() {
                let fallback_cfg = Arc::clone(tls.config());
                let accept_fut = async move {
                    let start = tokio_rustls::LazyConfigAcceptor::new(
                        rustls::server::Acceptor::default(),
                        stream,
                    )
                    .await?;
                    let sni_owned = start.client_hello().server_name().map(str::to_string);
                    #[cfg(feature = "pangolin")]
                    let offers_acme_alpn = start
                        .client_hello()
                        .alpn()
                        .is_some_and(|mut it| it.any(|proto| proto == crate::tls::ACME_TLS_ALPN));

                    #[cfg(feature = "pangolin")]
                    if offers_acme_alpn {
                        if let (Some(store), Some(sni)) = (&acme_challenges, sni_owned.as_deref()) {
                            if let Some(alpn_cert) = store.get_tls_alpn(sni) {
                                let acme_cfg =
                                    crate::tls::build_acme_tls_alpn_server_config(alpn_cert)?;
                                let mut acme_stream = start.into_stream(acme_cfg).await?;
                                let _ = tokio::io::AsyncWriteExt::shutdown(&mut acme_stream).await;
                                // RFC 8737: close cleanly after TLS-ALPN-01 handshake; never serve HTTP.
                                return Ok::<_, std::io::Error>(None);
                            }
                        }
                    }

                    let (cfg, policy_hash, client_auth) = if let Some(ph) = per_host_tls {
                        let host = ph.lookup_ref(sni_owned.as_deref());
                        let client_auth = host.client_auth.clone();
                        (
                            Arc::clone(&host.config),
                            host.policy_hash,
                            Some(client_auth),
                        )
                    } else {
                        (fallback_cfg, handshake_mtls_policy, None)
                    };
                    #[cfg_attr(not(feature = "pangolin"), allow(unused_mut))]
                    let mut tls_s = start.into_stream(cfg).await?;
                    // Defense in depth: never route HTTP traffic if acme-tls/1 was ever negotiated.
                    #[cfg(feature = "pangolin")]
                    if tls_s.get_ref().1.alpn_protocol() == Some(crate::tls::ACME_TLS_ALPN) {
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls_s).await;
                        return Ok(None);
                    }
                    Ok::<_, std::io::Error>(Some((tls_s, policy_hash, client_auth)))
                };
                tokio::select! {
                    _ = conn_shutdown.changed() => return,
                    res = tokio::time::timeout(tls_handshake_timeout, accept_fut) => match res {
                        Ok(Ok(Some((s, policy_hash, client_auth)))) => {
                            let st = holder.load();
                            if st.config.server.metrics_enabled {
                                st.metrics.record_tls_handshake(true);
                            }
                            handshake_mtls_policy = policy_hash;
                            if let Some(client_auth) = client_auth {
                                asks_for_certificate = client_auth.asks_for_certificate();
                                #[cfg(feature = "k8s")]
                                if matches!(client_auth, crate::net::client_auth::ClientAuth::Unverified(_)) {
                                    unverified = Some(client_auth);
                                }
                            }
                            s
                        }
                        Ok(Ok(None)) => return,
                        Ok(Err(err)) => {
                            let st = holder.load();
                            if st.config.server.metrics_enabled {
                                st.metrics.record_tls_handshake(false);
                            }
                            debug!(peer = %peer_addr, error = %err, "per-host/ACME TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            let st = holder.load();
                            if st.config.server.metrics_enabled {
                                st.metrics.record_tls_handshake(false);
                            }
                            debug!(peer = %peer_addr, "per-host/ACME TLS handshake timed out");
                            return;
                        }
                    }
                }
            } else {
                let Some(s) = accept_plain_tls(
                    stream,
                    tls,
                    &holder,
                    peer_addr,
                    tls_handshake_timeout,
                    &mut conn_shutdown,
                )
                .await
                else {
                    return;
                };
                s
            }
            #[cfg(not(any(feature = "k8s", feature = "pangolin")))]
            {
                let Some(s) = accept_plain_tls(
                    stream,
                    tls,
                    &holder,
                    peer_addr,
                    tls_handshake_timeout,
                    &mut conn_shutdown,
                )
                .await
                else {
                    return;
                };
                s
            }
        };
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        let negotiated_sni: Option<Arc<str>> = tls_stream.get_ref().1.server_name().map(Arc::from);
        let client_chain = tls_stream.get_ref().1.peer_certificates();
        // One that is not valid counts as none, and is not kept.
        #[cfg(feature = "k8s")]
        let client_chain = match unverified.take() {
            Some(client_auth) => client_chain.filter(|chain| client_auth.identifies(chain)),
            None => client_chain,
        };
        let _open_connection = if asks_for_certificate {
            let stream = tls_stream.get_ref().0;
            #[cfg(any(feature = "k8s", feature = "pangolin"))]
            let (name, policy) = match handshake_listener_mtls_policy {
                0 => (negotiated_sni.clone(), handshake_mtls_policy),
                policy => (None, policy),
            };
            #[cfg(not(any(feature = "k8s", feature = "pangolin")))]
            let (name, policy) = (None, handshake_listener_mtls_policy);
            let client = AcceptedClient {
                peer: peer_addr,
                name,
                chain: client_chain.unwrap_or_default().into(),
                policy,
            };
            let handle = ConnectionHandle::tcp(stream.client_socket());
            let connections = Arc::clone(&holder.load().client_connections);
            let Some(guard) = connections.add(client, handle).await else {
                return;
            };
            Some(guard)
        } else {
            None
        };
        let client_cert = client_chain
            .and_then(|certs| certs.first())
            .and_then(|leaf| {
                let parsed = ClientCertIdentity::from_der(leaf.as_ref());
                if parsed.is_none() {
                    warn!(
                        peer = %peer_addr,
                        "failed to parse verified client leaf certificate DER for mTLS identity"
                    );
                }
                parsed
            })
            .map(Arc::new);
        serve_connection_bounded(
            tls_stream,
            ServeConnParams {
                #[cfg(feature = "k8s")]
                separate_routes,
                holder,
                peer_addr,
                is_tls: true,
                #[cfg(any(feature = "k8s", feature = "pangolin"))]
                negotiated_sni,
                #[cfg(any(feature = "k8s", feature = "pangolin"))]
                handshake_mtls_policy,
                handshake_listener_mtls_policy,
                client_cert,
                allow_l7_proxy_trust,
                mode,
                timeouts: conn_timeouts,
            },
            conn_shutdown,
        )
        .await;
    } else {
        serve_connection_bounded(
            stream,
            ServeConnParams {
                #[cfg(feature = "k8s")]
                separate_routes,
                holder,
                peer_addr,
                is_tls: false,
                #[cfg(any(feature = "k8s", feature = "pangolin"))]
                negotiated_sni: None,
                #[cfg(any(feature = "k8s", feature = "pangolin"))]
                handshake_mtls_policy: crate::tls::DEFAULT_MTLS_POLICY_HASH,
                handshake_listener_mtls_policy: 0,
                client_cert: None,
                allow_l7_proxy_trust,
                mode,
                timeouts: conn_timeouts,
            },
            conn_shutdown,
        )
        .await;
    }
}

async fn serve_listener_inner(
    listener: TcpListener,
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
    mode: ListenerMode,
    conn_semaphore: Arc<Semaphore>,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let listener_local_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let initial = state_holder.load();
    let tcp_nodelay = initial.config.server.tcp_nodelay;
    let shutdown_timeout = initial.config.server.shutdown_timeout;
    let tls_handshake_timeout = initial.config.server.tls_handshake_timeout;
    #[cfg(feature = "k8s")]
    let separate_routes =
        initial.has_separate_routes() && matches!(mode, ListenerMode::Public { .. });
    let proxy_protocol =
        initial.config.server.proxy_protocol && matches!(mode, ListenerMode::Public { .. });
    let conn_timeouts = ConnTimeouts {
        header_read: initial.config.server.header_read_timeout,
        http2_keep_alive_interval: initial.config.server.http2_keep_alive_interval,
        http2_keep_alive_timeout: initial.config.server.http2_keep_alive_timeout,
        idle: initial.config.server.idle_timeout,
        write: initial.config.server.write_timeout,
    };
    drop(initial);

    let mut accept_backoff = ACCEPT_ERR_BACKOFF_INITIAL;

    tokio::pin!(shutdown);

    let mut active_tasks = tokio::task::JoinSet::new();
    let begin_shutdown = |reason: &'static str| {
        if matches!(mode, ListenerMode::Public { .. }) {
            state_holder.load().metrics.set_draining();
        }
        info!("{reason}");
        let _ = shutdown_tx.send(true);
    };

    loop {
        // Reap finished connection tasks opportunistically
        while active_tasks.try_join_next().is_some() {}

        // Enforce server.max_connections before accepting new sockets
        let permit = tokio::select! {
            _ = &mut shutdown => {
                begin_shutdown("shutdown signal received, draining connections...");
                break;
            }
            p = Arc::clone(&conn_semaphore).acquire_owned() => {
                match p {
                    Ok(permit) => permit,
                    Err(_) => break,
                }
            }
        };

        let accepted = loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => {
                    begin_shutdown("shutdown signal received, draining connections...");
                    break None;
                }
                res = listener.accept() => break Some(res),
                Some(_) = active_tasks.join_next(), if !active_tasks.is_empty() => {
                    while active_tasks.try_join_next().is_some() {}
                }
            }
        };
        let Some(accepted) = accepted else {
            drop(permit);
            break;
        };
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
                        begin_shutdown("shutdown signal received during accept backoff, draining...");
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
        // Snapshot `https_tcp_passthrough` and `conn_local_addr` atomically together so
        // normal L7 listeners avoid a per-accept `getsockname()` syscall (`stream.local_addr()`)
        // while wildcard-bound Pangolin HTTPS TCP passthrough routes always receive the
        // real destination socket IP (no live-reload TOCTOU on outbound PROXY headers).
        #[cfg(feature = "pangolin")]
        let (passthrough_routes, conn_local_addr) =
            if acceptor.is_some() && matches!(mode, ListenerMode::Public { .. }) {
                let st = holder.load();
                if st.https_tcp_passthrough.is_empty() {
                    (None, listener_local_addr)
                } else {
                    let local = if listener_local_addr.ip().is_unspecified() {
                        stream.local_addr().unwrap_or(listener_local_addr)
                    } else {
                        listener_local_addr
                    };
                    (Some(Arc::clone(&st.https_tcp_passthrough)), local)
                }
            } else {
                (None, listener_local_addr)
            };
        #[cfg(not(feature = "pangolin"))]
        let conn_local_addr = listener_local_addr;
        let conn_metric_guard = if matches!(mode, ListenerMode::Public { .. }) {
            let m = Arc::clone(&holder.load().metrics);
            m.inc_active_connection();
            #[cfg(feature = "pangolin")]
            let traefik_is_tls = if m.has_traefik_metrics() {
                let is_tls = acceptor.is_some();
                m.inc_traefik_open_connection(is_tls, "tcp");
                Some(is_tls)
            } else {
                None
            };
            Some(ActiveConnMetricGuard {
                metrics: m,
                #[cfg(feature = "pangolin")]
                traefik_is_tls,
            })
        } else {
            None
        };

        active_tasks.spawn(async move {
            let _permit = permit;
            let _conn_metric_guard = conn_metric_guard;
            if proxy_protocol {
                let mut conn_shutdown = conn_shutdown;
                if !holder
                    .load()
                    .config
                    .proxy_protocol_trusted_proxies
                    .is_trusted(peer_addr.ip())
                {
                    warn!(
                        peer = %peer_addr,
                        "rejecting PROXY protocol connection from untrusted peer"
                    );
                    return;
                }
                let (hdr, prefixed) = tokio::select! {
                    _ = conn_shutdown.changed() => return,
                    res = tokio::time::timeout(
                        conn_timeouts.header_read,
                        read_proxy_header(stream),
                    ) => match res {
                        Ok(Ok(pair)) => pair,
                        Ok(Err(err)) => {
                            debug!(
                                peer = %peer_addr,
                                error = %err,
                                "failed to parse PROXY protocol header"
                            );
                            return;
                        }
                        Err(_) => {
                            debug!(peer = %peer_addr, "PROXY protocol header timed out");
                            return;
                        }
                    }
                };
                let (effective_peer, allow_l7_proxy_trust) = match hdr {
                    ProxyHeader::Proxied { src } => (src, true),
                    ProxyHeader::Local => (peer_addr, false),
                };
                serve_stream_with_optional_tls(
                    prefixed,
                    TlsStreamServeCtx {
                        #[cfg(feature = "k8s")]
                        separate_routes,
                        holder,
                        peer_addr: effective_peer,
                        local_addr: conn_local_addr,
                        acceptor,
                        #[cfg(feature = "pangolin")]
                        passthrough_routes,
                        tls_handshake_timeout,
                        allow_l7_proxy_trust,
                        mode,
                        conn_timeouts,
                    },
                    conn_shutdown,
                )
                .await;
            } else {
                serve_stream_with_optional_tls(
                    stream,
                    TlsStreamServeCtx {
                        #[cfg(feature = "k8s")]
                        separate_routes,
                        holder,
                        peer_addr,
                        local_addr: conn_local_addr,
                        acceptor,
                        #[cfg(feature = "pangolin")]
                        passthrough_routes,
                        tls_handshake_timeout,
                        allow_l7_proxy_trust: true,
                        mode,
                        conn_timeouts,
                    },
                    conn_shutdown,
                )
                .await;
            }
        });
    }

    let drain = async { while active_tasks.join_next().await.is_some() {} };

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

/// Number of threads that serve requests.
pub(crate) fn worker_count() -> usize {
    let available = std::thread::available_parallelism().map_or(1, usize::from);
    let env_workers = std::env::var("TOKIO_WORKER_THREADS").ok();
    resolve_worker_count(env_workers.as_deref(), available)
}

pub(crate) fn resolve_worker_count(env_val: Option<&str>, available: usize) -> usize {
    const MAX_WORKERS: usize = 1024;
    if let Some(raw) = env_val {
        if let Ok(n) = raw.trim().parse::<usize>() {
            if n > 0 {
                return n.min(MAX_WORKERS);
            }
        }
    }
    available.clamp(1, MAX_WORKERS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reloads_set_the_policy_before_the_acceptor_that_belongs_to_it() {
        let dir = std::env::temp_dir().join(format!("axle_policy_order_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let new_pair = || rcgen::generate_simple_self_signed(vec!["a.example.com".into()]).unwrap();
        let pair = new_pair();
        std::fs::write(path("server.crt"), pair.cert.pem()).unwrap();
        std::fs::write(path("server.key"), pair.signing_key.serialize_pem()).unwrap();
        std::fs::write(path("ca.pem"), pair.cert.pem()).unwrap();
        let config = serde_json::json!({
            "version": 1,
            "server": {
                "listen": "127.0.0.1:0",
                "tls": {
                    "cert_path": path("server.crt"), "key_path": path("server.key"),
                    "client_auth": { "mode": "required", "ca_file": path("ca.pem") }
                }
            },
            "endpoints": [{ "path": "/", "static_status": 404 }]
        });
        let config = crate::config::GatewayConfig::from_yaml_str(&config.to_string()).unwrap();
        let acceptor = build_tls_acceptor(config.server.tls.as_ref().unwrap()).unwrap();
        let hash =
            |tls: &TlsAcceptor| crate::tls::listener_mtls_policy_hash_for_config(tls.config());
        let old = hash(&acceptor);
        let tls = Arc::new(ArcSwap::from_pointee(Some(acceptor)));
        let state = ArcSwap::from_pointee(GatewayState::from_config(&config).unwrap());
        let in_use = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let connections = Arc::clone(&state.load().client_connections);
        *connections.on_set.lock() = Some(Box::new({
            let (tls, in_use) = (Arc::clone(&tls), Arc::clone(&in_use));
            move || {
                in_use
                    .lock()
                    .push(hash((*tls.load_full()).as_ref().unwrap()))
            }
        }));
        std::fs::write(path("ca.pem"), new_pair().cert.pem()).unwrap();
        reload_state_from_config_with_tls(&state, Some(&tls), &config).unwrap();
        assert_eq!(*in_use.lock(), [old]);
        assert_ne!(hash((*tls.load_full()).as_ref().unwrap()), old);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn startup_waits_for_storage_that_is_slow_to_come_up() {
        use crate::core::storage::hold;
        let path = std::env::temp_dir().join(format!("axle_slow_start_{}", std::process::id()));
        std::fs::write(&path, "version: 1\nendpoints: []\n").unwrap();
        let load = || crate::config::GatewayConfig::from_file(&path).map_err(|e| e.to_string());
        let expected = load().err();
        let held = hold::hold(&path);
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        assert_eq!(wait_for_storage(load).err(), expected);
        release.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reloads_fail_if_their_files_do_not_answer() {
        use crate::core::storage::hold;
        let dir = std::env::temp_dir().join(format!("axle_reload_stall_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        std::fs::create_dir_all(path("site")).unwrap();
        std::fs::create_dir_all(path("tls")).unwrap();
        let pair = rcgen::generate_simple_self_signed(vec!["a.example.com".into()]).unwrap();
        std::fs::write(path("tls/server.crt"), pair.cert.pem()).unwrap();
        std::fs::write(path("tls/server.key"), pair.signing_key.serialize_pem()).unwrap();
        std::fs::write(path("tls/ca.pem"), pair.cert.pem()).unwrap();
        let config = serde_json::json!({
            "version": 1,
            "server": {
                "listen": "127.0.0.1:0",
                "tls": {
                    "cert_path": path("tls/server.crt"), "key_path": path("tls/server.key"),
                    "client_auth": { "mode": "required", "ca_file": path("tls/ca.pem") }
                }
            },
            "endpoints": [{
                "path": "/", "path_type": "prefix", "method": "GET",
                "static_files": { "root": path("site") }
            }]
        });
        let config_path = path("axle.yaml");
        std::fs::write(&config_path, config.to_string()).unwrap();
        let initial = crate::config::GatewayConfig::from_file(&config_path).unwrap();
        let acceptor = build_tls_acceptor(initial.server.tls.as_ref().unwrap()).unwrap();
        let tls = ArcSwap::from_pointee(Some(acceptor));
        let state = ArcSwap::from_pointee(GatewayState::from_config(&initial).unwrap());
        let reload =
            || reload_state_from_file_with_tls(&state, Some(&tls), config_path.as_ref()).is_ok();
        assert!(reload());
        for name in [
            "axle.yaml",
            "site",
            "tls/server.crt",
            "tls/server.key",
            "tls/ca.pem",
        ] {
            let running = state.load_full();
            let held = hold::hold(path(name).as_ref());
            assert!(!reload(), "{name}");
            let is_valid = crate::config::GatewayConfig::from_file(&config_path).is_ok();
            assert_eq!(is_valid, name.starts_with("tls/"), "{name}");
            assert!(Arc::ptr_eq(&running, &state.load_full()), "{name}");
            drop(held);
            while hold::blocked_threads(&dir) > 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(reload(), "{name}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn h2_pairing_degrades_permanently_on_leftover_tracker() {
        static TEST_DISABLED_A: AtomicBool = AtomicBool::new(false);
        let activity = Arc::new(ConnActivity::new_with_disable_flag(&TEST_DISABLED_A));

        // First H2 request parks a tracker in PENDING_H2_STREAM
        let g1 = activity.begin_request(true);
        assert!(matches!(g1.tracker, StreamWriteTracker::H2(_)));
        assert!(!TEST_DISABLED_A.load(Ordering::Acquire));

        // Second H2 request arrives without execute() having consumed g1's tracker -> broken pairing
        let g2 = activity.begin_request(true);
        assert!(
            TEST_DISABLED_A.load(Ordering::Acquire),
            "leftover unconsumed tracker must permanently disable H2 per-stream resets"
        );
        assert!(matches!(g2.tracker, StreamWriteTracker::Disabled));

        // Once degraded, marking pending write must NOT touch H1 marker or register H2 streams
        g2.mark_pending_write(1);
        assert_eq!(activity.h1_write_state.load(Ordering::Acquire), 0);
        assert!(!activity.has_h2_streams.load(Ordering::Acquire));

        // Subsequent H2 requests remain degraded and never register trackers
        let g3 = activity.begin_request(true);
        assert!(matches!(g3.tracker, StreamWriteTracker::Disabled));
        assert!(activity.take_pending_h2_stream(true).is_none());

        drop(g3);
        drop(g2);
        drop(g1);
    }

    #[test]
    fn h2_pairing_degrades_permanently_when_executor_misses_tracker() {
        static TEST_DISABLED_B: AtomicBool = AtomicBool::new(false);
        let activity = Arc::new(ConnActivity::new_with_disable_flag(&TEST_DISABLED_B));

        // Non-H2Stream executor call (e.g. HTTP/2 CONNECT upgrade task) must NOT trip safety net
        assert!(activity.take_pending_h2_stream(false).is_none());
        assert!(!TEST_DISABLED_B.load(Ordering::Acquire));

        // Register a healthy stream first to verify degradation clears without aborting
        let g1 = activity.begin_request(true);
        let t1 = activity
            .take_pending_h2_stream(true)
            .expect("normal paired H2 stream must match");
        activity.register_h2_stream(t1, None);
        assert!(activity.has_h2_streams.load(Ordering::Acquire));

        // H2Stream executor runs with no paired tracker in thread-local slot -> broken pairing
        assert!(activity.take_pending_h2_stream(true).is_none());
        assert!(
            TEST_DISABLED_B.load(Ordering::Acquire),
            "missing H2Stream tracker in executor must permanently disable per-stream resets"
        );
        assert!(
            !activity.has_h2_streams.load(Ordering::Acquire),
            "degradation must clear registered H2 streams without resetting them"
        );

        // Subsequent H2 request stays disabled
        let g2 = activity.begin_request(true);
        assert!(matches!(g2.tracker, StreamWriteTracker::Disabled));
        g2.mark_pending_write(1);
        assert_eq!(activity.h1_write_state.load(Ordering::Acquire), 0);

        drop(g2);
        drop(g1);
    }

    #[test]
    fn h1_write_state_is_monotonic_across_requests_and_h2_recycle_resets_state() {
        static TEST_DISABLED_C: AtomicBool = AtomicBool::new(false);
        let activity = Arc::new(ConnActivity::new_with_disable_flag(&TEST_DISABLED_C));

        // Consecutive HTTP/1.1 requests must produce distinct sequences on frame 1 (no ABA).
        let g1 = activity.begin_request(false);
        g1.mark_pending_write(1);
        let ws1 = activity.h1_write_state.load(Ordering::Acquire);
        assert_eq!(ws1 & 1, 1);
        drop(g1);
        let ws1_after = activity.h1_write_state.load(Ordering::Acquire);
        assert_eq!(ws1_after & 1, 0);
        assert_eq!(ws1_after >> 1, ws1 >> 1);

        let g2 = activity.begin_request(false);
        g2.mark_pending_write(1);
        let ws2 = activity.h1_write_state.load(Ordering::Acquire);
        assert_eq!(ws2 & 1, 1);
        assert_ne!(ws2 >> 1, ws1 >> 1);
        drop(g2);

        // Recycling a finished H2StreamTracker via `Arc::get_mut` must zero its state and reuse
        // the exact same allocation; recycling while another clone is held must be a no-op.
        let t = H2StreamTracker::acquire();
        let ptr = Arc::as_ptr(&t);
        t.state.store(H2_FINISHED_BIT | (7 << 2), Ordering::Release);
        H2StreamTracker::recycle(t);
        let reused = H2StreamTracker::acquire();
        assert!(std::ptr::eq(Arc::as_ptr(&reused), ptr));
        assert_eq!(reused.state.load(Ordering::Acquire), 0);

        reused
            .state
            .store(H2_WAITING_BIT | (3 << 2), Ordering::Release);
        H2StreamTracker::recycle(Arc::clone(&reused));
        assert_eq!(
            reused.state.load(Ordering::Acquire),
            H2_WAITING_BIT | (3 << 2)
        );
    }

    #[test]
    fn resolve_worker_count_honors_tokio_worker_threads_override() {
        assert_eq!(resolve_worker_count(None, 8), 8);
        assert_eq!(resolve_worker_count(Some("2"), 8), 2);
        assert_eq!(resolve_worker_count(Some(" 4 "), 8), 4);
        assert_eq!(resolve_worker_count(Some("0"), 8), 8);
        assert_eq!(resolve_worker_count(Some("invalid"), 8), 8);
        assert_eq!(resolve_worker_count(None, 0), 1);
    }
}
