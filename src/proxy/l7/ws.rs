use crate::config::compiled::CompiledBackend;
use crate::proxy::l7::aggregate::BackendCallError;
use base64::Engine as _;
use http::header::{HeaderMap, CONNECTION, UPGRADE};
use http::{Method, StatusCode};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::debug;

/// Default WebSocket tunnel idle timeout when invoked outside the managed server loop.
const DEFAULT_WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

struct WsTunnelInner {
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    idle_timeout: Duration,
    active_tunnels: AtomicUsize,
    tunnels: parking_lot::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    on_touch: Option<Arc<dyn Fn() + Send + Sync>>,
}

struct ActiveTunnelGuard(Arc<WsTunnelInner>);

impl Drop for ActiveTunnelGuard {
    fn drop(&mut self) {
        // Refresh parent connection activity BEFORE decrementing `active_tunnels` so the
        // keep-alive idle checker grants a full `idle_timeout` window after a long-lived
        // HTTP/2 WebSocket stream closes.
        if let Some(ref touch) = self.0.on_touch {
            touch();
        }
        self.0.active_tunnels.fetch_sub(1, Ordering::Release);
    }
}

/// Per-connection lifecycle tracker for upgraded WebSocket tunnels (HTTP/1.1 RFC 6455 and
/// multiplexed HTTP/2 RFC 8441 Extended CONNECT streams).
/// Attaching spawned tunnel handles to the owning connection task ensures WebSockets:
/// 1. Continue holding the `max_connections` semaphore permit and `active_connections` metric.
/// 2. Keep the parent HTTP/2 connection alive while any tunnel stream is active.
/// 3. Participate in graceful shutdown via `shutdown_rx` and `active_tasks` draining.
/// 4. Enforce `idle_timeout` on silent/half-open tunnels so sockets and `HostInFlightGuard` cannot leak.
#[derive(Clone)]
pub struct WsTunnelTracker {
    inner: Arc<WsTunnelInner>,
}

impl WsTunnelTracker {
    pub fn new(shutdown_rx: tokio::sync::watch::Receiver<bool>, idle_timeout: Duration) -> Self {
        Self::new_inner(shutdown_rx, idle_timeout, None)
    }

    pub fn new_with_touch(
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
        idle_timeout: Duration,
        on_touch: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self::new_inner(shutdown_rx, idle_timeout, Some(on_touch))
    }

    fn new_inner(
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
        idle_timeout: Duration,
        on_touch: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        Self {
            inner: Arc::new(WsTunnelInner {
                shutdown_rx,
                idle_timeout,
                active_tunnels: AtomicUsize::new(0),
                tunnels: parking_lot::Mutex::new(Vec::new()),
                on_touch,
            }),
        }
    }

    fn begin_tunnel(&self) -> ActiveTunnelGuard {
        self.inner.active_tunnels.fetch_add(1, Ordering::AcqRel);
        ActiveTunnelGuard(Arc::clone(&self.inner))
    }

    fn attach(&self, handle: tokio::task::JoinHandle<()>) {
        let mut guard = self.inner.tunnels.lock();
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }

    #[inline]
    pub fn has_active_tunnels(&self) -> bool {
        self.inner.active_tunnels.load(Ordering::Acquire) > 0
    }

    pub async fn await_tunnel(&self) {
        let handles: Vec<_> = {
            let mut guard = self.inner.tunnels.lock();
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.await;
        }
    }
}

struct TimestampActivity {
    started: Instant,
    last_activity_ms: Arc<AtomicU64>,
}

impl crate::util::ActivityHook for TimestampActivity {
    #[inline]
    fn touch(&self) {
        let now_ms = self.started.elapsed().as_millis() as u64;
        self.last_activity_ms.store(now_ms, Ordering::Relaxed);
    }
}

type WsActivityTrackedIo<T> = crate::util::ActivityTrackedIo<T, TimestampActivity>;

/// Client-side WebSocket upgrade protocol mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsUpgradeMode {
    None,
    /// HTTP/1.1 `GET` + `Connection: Upgrade` + `Upgrade: websocket` (RFC 6455).
    Http1,
    /// HTTP/2 `CONNECT` + `:protocol = websocket` (RFC 8441 Extended CONNECT).
    Http2Connect,
}

impl WsUpgradeMode {
    /// Whether a request with an upgrade is a WebSocket that `backend` only takes over HTTP/1.1.
    #[inline]
    pub(crate) fn needs_http1(self, backend: &CompiledBackend, headers: &HeaderMap) -> bool {
        !backend.http2_only
            && match self {
                Self::Http2Connect => true,
                Self::Http1 => is_websocket_upgrade(headers),
                Self::None => false,
            }
    }
}

#[inline]
pub fn is_h2_websocket_connect(
    method: &Method,
    version: http::Version,
    extensions: &http::Extensions,
) -> bool {
    *method == Method::CONNECT
        && version == http::Version::HTTP_2
        && extensions
            .get::<hyper::ext::Protocol>()
            .is_some_and(|p| p.as_str().eq_ignore_ascii_case("websocket"))
}

/// The method to find the route with. A WebSocket over HTTP/2 needs a route for `GET`, as over HTTP/1.1.
#[inline]
pub(crate) fn routing_method(method: &Method, is_h2_websocket: bool) -> &Method {
    match is_h2_websocket {
        true => &Method::GET,
        false => method,
    }
}

/// Generate a fresh RFC 6455 16-byte CSPRNG `Sec-WebSocket-Key` (base64-encoded).
pub(crate) fn generate_websocket_key() -> Result<String, BackendCallError> {
    static FALLBACK_RNG: std::sync::OnceLock<&'static dyn rustls::crypto::SecureRandom> =
        std::sync::OnceLock::new();
    let rng: &dyn rustls::crypto::SecureRandom = if let Some(provider) =
        rustls::crypto::CryptoProvider::get_default()
    {
        provider.secure_random
    } else {
        *FALLBACK_RNG.get_or_init(|| rustls::crypto::aws_lc_rs::default_provider().secure_random)
    };
    let mut raw = [0u8; 16];
    rng.fill(&mut raw).map_err(|_| BackendCallError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        message: "CSPRNG failure generating WebSocket handshake key".into(),
    })?;
    Ok(base64::engine::general_purpose::STANDARD.encode(raw))
}

/// Compute RFC 6455 §4.2.2 `Sec-WebSocket-Accept = Base64(SHA-1(key || GUID))` (zero-dependency).
pub(crate) fn compute_websocket_accept(key: &str) -> String {
    const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID);
    let digest = sha1_digest(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Compact pure-Rust RFC 3174 SHA-1 used exclusively for RFC 6455 `Sec-WebSocket-Accept`.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9).next_multiple_of(64));
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[inline]
pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    if !headers.contains_key(UPGRADE) {
        return false;
    }
    let has_upgrade_ws = headers.get_all(UPGRADE).iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|part| part.trim_ascii().eq_ignore_ascii_case(b"websocket"))
    });
    if !has_upgrade_ws {
        return false;
    }
    headers.get_all(CONNECTION).iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|part| part.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
    })
}

/// Spawn a lifecycle-tracked, idle-timeout-enforced full-duplex WebSocket tunnel between
/// upgraded client and upstream streams.
pub(crate) fn spawn_websocket_tunnel(
    client_upg: OnUpgrade,
    upstream_upgrade: OnUpgrade,
    ws_tracker: Option<&WsTunnelTracker>,
    host_in_flight: Option<crate::middleware::health::HostInFlightGuard>,
) {
    let mut shutdown_rx = ws_tracker.map(|t| t.inner.shutdown_rx.clone());
    let idle_timeout = ws_tracker
        .map(|t| t.inner.idle_timeout)
        .unwrap_or(DEFAULT_WS_IDLE_TIMEOUT)
        .min(crate::config::duration::MAX_SAFE_DURATION);
    let active_guard = ws_tracker.map(WsTunnelTracker::begin_tunnel);
    let handle = tokio::spawn(async move {
        let _active_guard = active_guard;
        let _host_in_flight = host_in_flight;
        async fn wait_shutdown(rx: &mut Option<tokio::sync::watch::Receiver<bool>>) {
            match rx.as_mut() {
                Some(rx) => {
                    if !*rx.borrow() {
                        let _ = rx.changed().await;
                    }
                }
                None => std::future::pending::<()>().await,
            }
        }

        let upgrade_res = tokio::select! {
            res = async { tokio::try_join!(client_upg, upstream_upgrade) } => Some(res),
            _ = wait_shutdown(&mut shutdown_rx) => {
                debug!("aborting websocket upgrade due to graceful shutdown");
                None
            }
            _ = tokio::time::sleep(idle_timeout) => {
                debug!("aborting websocket upgrade due to idle timeout");
                None
            }
        };
        let Some(upgrade_res) = upgrade_res else {
            return;
        };

        match upgrade_res {
            Ok((client_upgraded, upstream_upgraded)) => {
                let started = Instant::now();
                let last_activity_ms = Arc::new(AtomicU64::new(0));
                let mut client_io = WsActivityTrackedIo::new(
                    TokioIo::new(client_upgraded),
                    TimestampActivity {
                        started,
                        last_activity_ms: Arc::clone(&last_activity_ms),
                    },
                );
                let mut upstream_io = WsActivityTrackedIo::new(
                    TokioIo::new(upstream_upgraded),
                    TimestampActivity {
                        started,
                        last_activity_ms: Arc::clone(&last_activity_ms),
                    },
                );
                let idle_ms = u64::try_from(idle_timeout.as_millis())
                    .unwrap_or(u64::MAX)
                    .max(1);
                let check_interval =
                    (idle_timeout / 4).clamp(Duration::from_millis(50), Duration::from_secs(5));
                let idle_watch = async {
                    let mut interval = tokio::time::interval(check_interval);
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let now_ms = started.elapsed().as_millis() as u64;
                        let last = last_activity_ms.load(Ordering::Relaxed);
                        if now_ms.saturating_sub(last) >= idle_ms {
                            break;
                        }
                    }
                };
                tokio::select! {
                    res = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io) => {
                        if let Err(err) = res {
                            debug!(error = %err, "websocket tunnel closed");
                        }
                    }
                    _ = idle_watch => {
                        debug!(idle_ms, "closing idle websocket tunnel");
                    }
                    _ = wait_shutdown(&mut shutdown_rx) => {
                        debug!("closing websocket tunnel due to graceful shutdown");
                    }
                }
            }
            Err(err) => {
                debug!(error = %err, "websocket upgrade handshake failed");
            }
        }
    });
    if let Some(tracker) = ws_tracker {
        tracker.attach(handle);
    }
}
