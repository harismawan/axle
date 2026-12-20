use crate::config::compiled::{CompiledBackend, CompiledEndpoint};
use crate::metrics::Metrics;
use crate::middleware::circuit_breaker::CircuitPermit;
use crate::proxy::l7::aggregate::{read_limited_body, BackendCallError};
use crate::proxy::l7::client::{
    parse_connection_headers, UpstreamBody, UpstreamClient, BODY_ERR_CLIENT_ABORT, BODY_ERR_NONE,
    BODY_ERR_TOO_LARGE,
};
use crate::proxy::l7::fast_http1::{execute_fast_http1_attempt, FastH1Body, FastPoolHandle};
use crate::proxy::l7::upstream::{self, UpstreamHeaderCtx};
use crate::proxy::l7::{full_body, ProxyBody};
use base64::Engine as _;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, HOST, TE, UPGRADE};
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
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

struct ActivityTrackedIo<T> {
    inner: T,
    started: Instant,
    last_activity_ms: Arc<AtomicU64>,
}

impl<T> ActivityTrackedIo<T> {
    #[inline]
    fn touch(&self) {
        let now_ms = self.started.elapsed().as_millis() as u64;
        self.last_activity_ms.store(now_ms, Ordering::Relaxed);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityTrackedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.touch();
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityTrackedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.touch();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub type BodyFrameRx = tokio::sync::mpsc::Receiver<Result<hyper::body::Frame<Bytes>, String>>;

pub enum PassthroughReqBody {
    Empty,
    Buffered(Bytes),
    Stream(Incoming),
    Channel(BodyFrameRx),
    PrefixedStream(Box<(Bytes, Incoming)>),
    PrefixedChannel(Box<(Bytes, BodyFrameRx)>),
}

pub enum PassthroughBody {
    /// Zero-copy streaming body directly from upstream (preserves HTTP/2 trailers for gRPC & SSE)
    Stream(ProxyBody),
    /// Buffered bytes (used when endpoint response caching is enabled)
    Buffered(Bytes),
}

pub struct PassthroughResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: PassthroughBody,
}

/// Client-side WebSocket upgrade protocol mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsUpgradeMode {
    None,
    /// HTTP/1.1 `GET` + `Connection: Upgrade` + `Upgrade: websocket` (RFC 6455).
    Http1,
    /// HTTP/2 `CONNECT` + `:protocol = websocket` (RFC 8441 Extended CONNECT).
    Http2Connect,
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

/// Generate a fresh RFC 6455 16-byte CSPRNG `Sec-WebSocket-Key` (base64-encoded).
fn generate_websocket_key() -> Result<String, BackendCallError> {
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
fn compute_websocket_accept(key: &str) -> String {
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

#[inline]
fn strip_hop_by_hop_in_place(
    headers: &mut HeaderMap,
    preserve_ws: bool,
    preserve_content_length: bool,
) {
    // Strip headers dynamically nominated in `Connection` before removing `Connection` itself
    if headers.contains_key(CONNECTION) {
        let nominated = parse_connection_headers(headers);
        for hn in &nominated {
            headers.remove(hn);
        }
    }

    // Fast fixed-list removal using pre-validated static `HeaderName` constants
    const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
    const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
    const TRAILERS: HeaderName = HeaderName::from_static("trailers");
    headers.remove(KEEP_ALIVE);
    headers.remove(PROXY_CONNECTION);
    headers.remove(http::header::PROXY_AUTHENTICATE);
    headers.remove(http::header::PROXY_AUTHORIZATION);
    headers.remove(TE);
    headers.remove(TRAILERS);
    headers.remove(http::header::TRANSFER_ENCODING);
    headers.remove(HOST);
    if !preserve_content_length {
        headers.remove(http::header::CONTENT_LENGTH);
    }
    if !preserve_ws {
        headers.remove(CONNECTION);
        headers.remove(UPGRADE);
    }
}

#[inline]
fn check_client_body_error(
    body_err_kind: Option<&Arc<AtomicU8>>,
    attempt_span: Option<&tracing::Span>,
    cb_permit: &mut Option<CircuitPermit<'_>>,
) -> Option<BackendCallError> {
    let client_err = body_err_kind
        .map(|flag| flag.load(Ordering::Acquire))
        .unwrap_or(BODY_ERR_NONE);
    let err = match client_err {
        BODY_ERR_TOO_LARGE => BackendCallError {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            message: "request body exceeded max_body_bytes".into(),
        },
        BODY_ERR_CLIENT_ABORT => BackendCallError {
            status: StatusCode::BAD_REQUEST,
            message: "client request body aborted or unreadable".into(),
        },
        _ => return None,
    };
    if let Some(span) = attempt_span {
        span.record("outcome", "client_body_error");
    }
    drop(cb_permit.take());
    Some(err)
}

/// Zero-copy `no-op` proxy fast path:
/// - Streams upstream frames (including HTTP/2 trailers for gRPC and chunked SSE) without buffering.
/// - Mutates upstream `HeaderMap` in-place (zero header table clones).
/// - Uses pre-parsed `Uri` when `url_pattern` has no path params.
/// - Supports full-duplex WebSocket upgrades via `hyper::upgrade`.
/// - Supports multi-host retry & failover.
#[allow(clippy::too_many_arguments)]
pub async fn execute_passthrough(
    client: &UpstreamClient,
    fast_pool: Option<&FastPoolHandle>,
    metrics: &Metrics,
    metrics_enabled: bool,
    endpoint: &CompiledEndpoint,
    req_method: &Method,
    req_path: &str,
    req_headers: &HeaderMap,
    req_authority: Option<&http::uri::Authority>,
    forwarding_headers: &[(HeaderName, HeaderValue)],
    propagated_headers: &[(HeaderName, HeaderValue)],
    params: &[(&str, &str)],
    filtered_query: Option<&str>,
    req_body: PassthroughReqBody,
    client_upgrade: Option<OnUpgrade>,
    ws_mode: WsUpgradeMode,
    ws_tracker: Option<&WsTunnelTracker>,
    buffer_for_cache: bool,
    preserve_content_length: bool,
    max_body_bytes: usize,
    endpoint_deadline: tokio::time::Instant,
    tracing_enabled: bool,
) -> Result<PassthroughResponse, BackendCallError> {
    let Some(backend) = endpoint.backends.first() else {
        return Err(BackendCallError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "no upstream backends configured".into(),
        });
    };
    execute_passthrough_backend(
        client,
        fast_pool,
        metrics,
        metrics_enabled,
        endpoint,
        backend,
        true,
        req_method,
        req_path,
        req_headers,
        req_authority,
        forwarding_headers,
        propagated_headers,
        params,
        filtered_query,
        req_body,
        client_upgrade,
        ws_mode,
        ws_tracker,
        buffer_for_cache,
        preserve_content_length,
        max_body_bytes,
        endpoint_deadline,
        tracing_enabled,
    )
    .await
}

/// Same as `execute_passthrough`, targeting a specific `CompiledBackend` (used by both primary
/// passthrough and Traefik `failover` fallback execution).
#[allow(clippy::too_many_arguments)]
pub async fn execute_passthrough_backend(
    client: &UpstreamClient,
    fast_pool: Option<&FastPoolHandle>,
    metrics: &Metrics,
    metrics_enabled: bool,
    endpoint: &CompiledEndpoint,
    backend: &CompiledBackend,
    apply_sticky: bool,
    req_method: &Method,
    req_path: &str,
    req_headers: &HeaderMap,
    req_authority: Option<&http::uri::Authority>,
    forwarding_headers: &[(HeaderName, HeaderValue)],
    propagated_headers: &[(HeaderName, HeaderValue)],
    params: &[(&str, &str)],
    filtered_query: Option<&str>,
    req_body: PassthroughReqBody,
    client_upgrade: Option<OnUpgrade>,
    ws_mode: WsUpgradeMode,
    ws_tracker: Option<&WsTunnelTracker>,
    buffer_for_cache: bool,
    preserve_content_length: bool,
    max_body_bytes: usize,
    endpoint_deadline: tokio::time::Instant,
    tracing_enabled: bool,
) -> Result<PassthroughResponse, BackendCallError> {
    #[cfg(not(feature = "pangolin"))]
    let _ = apply_sticky;
    let mut cb_permit = upstream::acquire_backend_permit(backend, metrics, endpoint_deadline)?;

    let is_ws = client_upgrade.is_some()
        && match ws_mode {
            WsUpgradeMode::Http1 => !backend.http2_only && is_websocket_upgrade(req_headers),
            WsUpgradeMode::Http2Connect => true,
            WsUpgradeMode::None => false,
        };
    let upstream_ws_h2 = is_ws && ws_mode == WsUpgradeMode::Http2Connect && backend.http2_only;
    let translate_h2_to_h1_ws =
        is_ws && ws_mode == WsUpgradeMode::Http2Connect && !backend.http2_only;
    let method = if translate_h2_to_h1_ws {
        &Method::GET
    } else if upstream_ws_h2 {
        &Method::CONNECT
    } else {
        backend.method_override.as_ref().unwrap_or(req_method)
    };

    let (mut streamed_body, mut channel_body, mut stream_prefix, buffered_body) = match req_body {
        PassthroughReqBody::Empty => (None, None, None, None),
        PassthroughReqBody::Buffered(b) => {
            if b.len() > max_body_bytes {
                return Err(BackendCallError {
                    status: StatusCode::PAYLOAD_TOO_LARGE,
                    message: "request body too large or unreadable".into(),
                });
            }
            (None, None, None, Some(b))
        }
        PassthroughReqBody::Stream(incoming) => (Some(incoming), None, None, None),
        PassthroughReqBody::Channel(rx) => (None, Some(rx), None, None),
        PassthroughReqBody::PrefixedStream(boxed) => {
            let (prefix, incoming) = *boxed;
            (Some(incoming), None, Some(prefix), None)
        }
        PassthroughReqBody::PrefixedChannel(boxed) => {
            let (prefix, rx) = *boxed;
            (None, Some(rx), Some(prefix), None)
        }
    };
    let is_streamed = streamed_body.is_some() || channel_body.is_some();
    let has_body = is_streamed || buffered_body.as_ref().is_some_and(|b| !b.is_empty());
    let body_err_kind = if is_streamed {
        Some(Arc::new(AtomicU8::new(BODY_ERR_NONE)))
    } else {
        None
    };

    #[cfg(feature = "pangolin")]
    let sticky_cookie = if apply_sticky {
        endpoint
            .pangolin
            .as_ref()
            .and_then(|p| p.sticky_cookie.as_ref())
            .filter(|_| backend.hosts.len() > 1)
    } else {
        None
    };

    #[cfg(feature = "pangolin")]
    let sticky_matched_idx: Option<usize> = sticky_cookie.and_then(|sc| {
        extract_cookie_value(req_headers, &sc.name)
            .and_then(|val| sc.find_host_index_by_cookie(val))
    });

    #[cfg(feature = "pangolin")]
    let max_resp_body_bytes: Option<usize> = endpoint
        .pangolin
        .as_ref()
        .and_then(|p| p.max_response_body_bytes);
    #[cfg(not(feature = "pangolin"))]
    let max_resp_body_bytes: Option<usize> = None;

    #[cfg(feature = "pangolin")]
    let effective_resp_max_bytes = max_resp_body_bytes.unwrap_or(max_body_bytes);
    #[cfg(not(feature = "pangolin"))]
    let effective_resp_max_bytes = max_body_bytes;
    let must_buffer_resp = buffer_for_cache || max_resp_body_bytes.is_some();

    #[cfg(feature = "pangolin")]
    let content_type_auto_detect = endpoint
        .pangolin
        .as_ref()
        .is_some_and(|p| p.content_type_auto_detect == Some(true));
    #[cfg(not(feature = "pangolin"))]
    let content_type_auto_detect = false;

    let start_host_idx = backend.next_host_index();
    // Retries are only possible when the request body is not streamed (e.g., empty body or GET/HEAD)
    let max_attempts = if !is_ws && !is_streamed && backend.can_retry_method(method) {
        backend.retries + 1
    } else {
        1
    };
    let need_inner_timeout = backend.circuit_breaker.is_some()
        || backend.health_pool.is_some()
        || max_attempts > 1
        || backend.timeout < endpoint.timeout;
    let scan_req_headers = is_ws || !endpoint.input_headers.is_none();
    let conn_nominated = if scan_req_headers {
        parse_connection_headers(req_headers)
    } else {
        smallvec::SmallVec::new()
    };
    let claim_headers = endpoint.claim_header_names();

    let mut last_err = None;
    let mut prev_host_slot = None;
    if backend.retries > 0 {
        if let Some(rb) = &backend.retry_budget {
            rb.record_request();
        }
    }

    for attempt in 0..max_attempts {
        let Some(attempt_deadline) = upstream::compute_attempt_deadline(
            need_inner_timeout,
            backend.timeout,
            endpoint_deadline,
        ) else {
            if last_err.is_none() {
                last_err = Some(BackendCallError {
                    status: StatusCode::GATEWAY_TIMEOUT,
                    message: "upstream request timed out".into(),
                });
            }
            break;
        };

        #[cfg(feature = "pangolin")]
        let ((target_uri, host_slot, host_in_flight), sticky_selected_idx) = if sticky_cookie
            .is_some()
        {
            backend
                .resolve_uri_for_sticky(
                    sticky_matched_idx,
                    start_host_idx,
                    attempt,
                    req_path,
                    params,
                    filtered_query,
                    prev_host_slot.as_deref(),
                )
                .map_err(|e| match e {
                    crate::config::compiled::ResolveUriError::NoAvailableHosts => {
                        BackendCallError {
                            status: StatusCode::SERVICE_UNAVAILABLE,
                            message: "no upstream hosts available from discovery".into(),
                        }
                    }
                    crate::config::compiled::ResolveUriError::InvalidUri(err) => BackendCallError {
                        status: StatusCode::BAD_GATEWAY,
                        message: format!("invalid upstream URI: {err}"),
                    },
                })?
        } else {
            (
                upstream::resolve_attempt_uri(
                    backend,
                    start_host_idx,
                    attempt,
                    req_path,
                    params,
                    filtered_query,
                    prev_host_slot.as_deref(),
                )?,
                None,
            )
        };
        #[cfg(not(feature = "pangolin"))]
        let (target_uri, host_slot, host_in_flight) = upstream::resolve_attempt_uri(
            backend,
            start_host_idx,
            attempt,
            req_path,
            params,
            filtered_query,
            prev_host_slot.as_deref(),
        )?;

        #[cfg(feature = "pangolin")]
        let sticky_set_cookie: Option<HeaderValue> = sticky_cookie.and_then(|sc| {
            let selected_idx = sticky_selected_idx?;
            if sticky_matched_idx == Some(selected_idx) {
                None
            } else {
                sc.build_set_cookie_for_index(selected_idx)
            }
        });

        // Fast-path direct thread-local HTTP/1.1 keep-alive transport (zero Mutex, zero spawn,
        // zero mpsc/oneshot channel hop, zero HeaderMap alloc on common passthrough routes —
        // including when OpenTelemetry tracing is enabled).
        if let Some(pool) = fast_pool.filter(|_| {
            backend.client.is_none()
                && !backend.http2_only
                && !is_ws
                && !is_streamed
                && target_uri.scheme_str() == Some("http")
        }) {
            if let Some(authority) = target_uri.authority().map(|a| a.as_str()) {
                let header_ctx = UpstreamHeaderCtx {
                    endpoint,
                    backend,
                    req_headers,
                    req_authority,
                    conn_nominated: &conn_nominated,
                    forwarding_headers,
                    propagated_headers,
                    claim_headers,
                    forward_ws_headers: false,
                    emit_h1_upgrade: false,
                    has_body,
                };
                if metrics_enabled {
                    metrics.inc_backend_request();
                }
                let span_and_trace =
                    upstream::start_fast_upstream_span(tracing_enabled, method, authority, attempt);
                let (attempt_span, trace_headers) = match span_and_trace {
                    Some((s, th)) => (Some(s), Some(th)),
                    None => (None, None),
                };
                let call_start = metrics_enabled.then(std::time::Instant::now);

                let fast_res = execute_fast_http1_attempt(
                    authority,
                    method,
                    &target_uri,
                    &header_ctx,
                    buffered_body.as_ref(),
                    trace_headers.as_ref(),
                    pool,
                    must_buffer_resp,
                    preserve_content_length,
                    false,
                    effective_resp_max_bytes,
                    host_in_flight,
                    need_inner_timeout,
                    attempt_deadline,
                )
                .await;

                match fast_res {
                    Ok(fresp) => {
                        let status = fresp.status;
                        if let Some(span) = &attempt_span {
                            span.record("http.response.status_code", status.as_u16() as i64);
                            let outcome = if status.is_server_error() {
                                "server_error"
                            } else if status.is_client_error() {
                                "client_error"
                            } else {
                                "ok"
                            };
                            span.record("outcome", outcome);
                        }
                        if let Some(cs) = call_start {
                            backend.metrics.record(cs.elapsed().as_micros() as u64);
                        }
                        if backend.should_retry_status(status) {
                            if let Some(delay) = upstream::try_acquire_retry_delay(
                                backend,
                                metrics,
                                attempt,
                                max_attempts,
                                endpoint_deadline,
                            ) {
                                if status.is_server_error() {
                                    metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                                    backend.record_passive_outcome(host_slot.as_deref(), true);
                                } else {
                                    backend.record_passive_outcome(host_slot.as_deref(), false);
                                }
                                last_err = Some(BackendCallError {
                                    status,
                                    message: format!(
                                        "upstream returned status {}",
                                        status.as_u16()
                                    ),
                                });
                                drop(fresp);
                                drop(attempt_span);
                                prev_host_slot = host_slot;
                                if !delay.is_zero() {
                                    tokio::time::sleep(delay).await;
                                }
                                continue;
                            }
                        }

                        upstream::record_backend_status_outcome(
                            backend,
                            metrics,
                            host_slot.as_deref(),
                            &mut cb_permit,
                            status.is_server_error(),
                        );

                        #[cfg(feature = "pangolin")]
                        let pangolin_compress = !is_ws
                            && status != StatusCode::PARTIAL_CONTENT
                            && status != StatusCode::RANGE_NOT_SATISFIABLE
                            && endpoint.pangolin.is_some()
                            && endpoint.compression.as_ref().is_some_and(|c| {
                                c.enabled && c.could_compress_headers(&fresp.headers)
                            });
                        #[cfg(not(feature = "pangolin"))]
                        let pangolin_compress = false;
                        let want_buffered = must_buffer_resp
                            || pangolin_compress
                            || (content_type_auto_detect
                                && !fresp.headers.contains_key(http::header::CONTENT_TYPE));
                        let body = match fresp.body {
                            FastH1Body::Buffered(b) => {
                                if let Some(lim) = max_resp_body_bytes {
                                    if b.len() > lim {
                                        return Err(BackendCallError {
                                            status: StatusCode::BAD_GATEWAY,
                                            message:
                                                "upstream response exceeded max_response_body_bytes"
                                                    .into(),
                                        });
                                    }
                                }
                                if want_buffered {
                                    PassthroughBody::Buffered(b)
                                } else {
                                    PassthroughBody::Stream(full_body(b))
                                }
                            }
                            FastH1Body::Stream(s) => {
                                PassthroughBody::Stream(ProxyBody::FastStream(s))
                            }
                        };
                        #[cfg(feature = "pangolin")]
                        let mut out_headers = fresp.headers;
                        #[cfg(feature = "pangolin")]
                        if let Some(sc_hv) = sticky_set_cookie {
                            let _ = out_headers.try_append(http::header::SET_COOKIE, sc_hv);
                        }
                        #[cfg(not(feature = "pangolin"))]
                        let out_headers = fresp.headers;
                        return Ok(PassthroughResponse {
                            status,
                            headers: out_headers,
                            body,
                        });
                    }
                    Err((status, message, is_backend_fault)) => {
                        if let Some(span) = &attempt_span {
                            span.record(
                                "outcome",
                                if status == StatusCode::GATEWAY_TIMEOUT {
                                    "timeout"
                                } else if !is_backend_fault {
                                    "response_too_large"
                                } else {
                                    "error"
                                },
                            );
                        }
                        if let Some(cs) = call_start {
                            backend.metrics.record(cs.elapsed().as_micros() as u64);
                        }
                        if is_backend_fault {
                            metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                            backend.record_passive_outcome(host_slot.as_deref(), true);
                            last_err = Some(BackendCallError { status, message });
                            drop(attempt_span);
                            if let Some(delay) = upstream::try_acquire_retry_delay(
                                backend,
                                metrics,
                                attempt,
                                max_attempts,
                                endpoint_deadline,
                            ) {
                                prev_host_slot = host_slot;
                                if !delay.is_zero() {
                                    tokio::time::sleep(delay).await;
                                }
                                continue;
                            }
                            break;
                        } else {
                            backend.record_passive_outcome(host_slot.as_deref(), false);
                            if let Some(permit) = cb_permit.take() {
                                permit.disarm_non_failure();
                            }
                            return Err(BackendCallError { status, message });
                        }
                    }
                }
            }
        }

        let out_body = match (streamed_body.take(), channel_body.take()) {
            (Some(incoming), _) => UpstreamBody::stream_with_prefix(
                stream_prefix.take(),
                incoming,
                max_body_bytes,
                Arc::clone(body_err_kind.as_ref().unwrap()),
            ),
            (None, Some(rx)) => UpstreamBody::channel_with_prefix(
                stream_prefix.take(),
                rx,
                max_body_bytes,
                Arc::clone(body_err_kind.as_ref().unwrap()),
            ),
            (None, None) => match &buffered_body {
                Some(b) if !b.is_empty() => UpstreamBody::full(b.clone()),
                _ => UpstreamBody::empty(),
            },
        };
        let mut upstream_req = Request::new(out_body);
        *upstream_req.method_mut() = method.clone();
        *upstream_req.uri_mut() = target_uri;
        upstream::populate_upstream_headers::<true, false, true>(
            upstream_req.headers_mut(),
            &UpstreamHeaderCtx {
                endpoint,
                backend,
                req_headers,
                req_authority,
                conn_nominated: &conn_nominated,
                forwarding_headers,
                propagated_headers,
                claim_headers,
                forward_ws_headers: is_ws,
                emit_h1_upgrade: is_ws && !upstream_ws_h2,
                has_body,
            },
        );
        let expected_ws_accept = if translate_h2_to_h1_ws {
            let ws_key = generate_websocket_key()?;
            let expected = compute_websocket_accept(&ws_key);
            let hdrs = upstream_req.headers_mut();
            hdrs.remove(CONNECTION);
            hdrs.remove(UPGRADE);
            let _ = hdrs.try_insert(CONNECTION, HeaderValue::from_static("Upgrade"));
            let _ = hdrs.try_insert(UPGRADE, HeaderValue::from_static("websocket"));
            if let Ok(key_hv) = HeaderValue::from_str(&ws_key) {
                hdrs.remove("sec-websocket-key");
                let _ = hdrs.try_insert(HeaderName::from_static("sec-websocket-key"), key_hv);
            }
            if !hdrs.contains_key("sec-websocket-version") {
                let _ = hdrs.try_insert(
                    HeaderName::from_static("sec-websocket-version"),
                    HeaderValue::from_static("13"),
                );
            }
            Some(expected)
        } else if upstream_ws_h2 {
            upstream_req
                .extensions_mut()
                .insert(hyper::ext::Protocol::from_static("websocket"));
            None
        } else if is_ws {
            // HTTP/1.1 -> HTTP/1.1 WebSocket upgrade: require a single non-empty Sec-WebSocket-Key
            // and verify the upstream's 101 Sec-WebSocket-Accept matches RFC 6455 §4.2.2.
            let mut key_iter = req_headers.get_all("sec-websocket-key").iter();
            let first_key = key_iter
                .next()
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if key_iter.next().is_some() {
                return Err(BackendCallError {
                    status: StatusCode::BAD_REQUEST,
                    message: "duplicate Sec-WebSocket-Key header".into(),
                });
            }
            let Some(ws_key) = first_key else {
                return Err(BackendCallError {
                    status: StatusCode::BAD_REQUEST,
                    message: "WebSocket upgrade missing valid Sec-WebSocket-Key header".into(),
                });
            };
            Some(compute_websocket_accept(ws_key))
        } else {
            None
        };

        if metrics_enabled {
            metrics.inc_backend_request();
        }
        let attempt_span =
            upstream::start_upstream_span(tracing_enabled, method, &mut upstream_req, attempt);
        let call_start = metrics_enabled.then(std::time::Instant::now);

        let resp_res = upstream::send_upstream_request(
            client,
            upstream_req,
            need_inner_timeout,
            attempt_deadline,
        )
        .await;

        let mut resp = match resp_res {
            Ok(r) => r,
            Err((status, message)) => {
                // Client-side body limit or abort errors must never blame the upstream backend,
                // circuit breaker, or passive outlier detector (drop permit with no outcome so a
                // half-open probe reopens via Drop without incrementing consecutive_errors).
                if let Some(err) = check_client_body_error(
                    body_err_kind.as_ref(),
                    attempt_span.as_ref(),
                    &mut cb_permit,
                ) {
                    return Err(err);
                }
                if let Some(span) = &attempt_span {
                    span.record(
                        "outcome",
                        if status == StatusCode::GATEWAY_TIMEOUT {
                            "timeout"
                        } else {
                            "error"
                        },
                    );
                }
                metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                if let Some(cs) = call_start {
                    backend.metrics.record(cs.elapsed().as_micros() as u64);
                }
                backend.record_passive_outcome(host_slot.as_deref(), true);
                last_err = Some(BackendCallError { status, message });
                drop(host_in_flight);
                drop(attempt_span);
                if let Some(delay) = upstream::try_acquire_retry_delay(
                    backend,
                    metrics,
                    attempt,
                    max_attempts,
                    endpoint_deadline,
                ) {
                    prev_host_slot = host_slot;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                }
                break;
            }
        };

        let status = resp.status();

        if status.is_server_error() {
            if let Some(err) = check_client_body_error(
                body_err_kind.as_ref(),
                attempt_span.as_ref(),
                &mut cb_permit,
            ) {
                return Err(err);
            }
        }

        if let Some(span) = &attempt_span {
            span.record("http.response.status_code", status.as_u16() as i64);
            let outcome = if status.is_server_error() {
                "server_error"
            } else if status.is_client_error() {
                "client_error"
            } else {
                "ok"
            };
            span.record("outcome", outcome);
        }

        if let Some(cs) = call_start {
            backend.metrics.record(cs.elapsed().as_micros() as u64);
        }

        if backend.should_retry_status(status) {
            if let Some(delay) = upstream::try_acquire_retry_delay(
                backend,
                metrics,
                attempt,
                max_attempts,
                endpoint_deadline,
            ) {
                if status.is_server_error() {
                    metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                    backend.record_passive_outcome(host_slot.as_deref(), true);
                } else {
                    backend.record_passive_outcome(host_slot.as_deref(), false);
                }
                last_err = Some(BackendCallError {
                    status,
                    message: format!("upstream returned status {}", status.as_u16()),
                });
                drop(host_in_flight);
                drop(resp);
                drop(attempt_span);
                prev_host_slot = host_slot;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                continue;
            }
        }

        // Full-duplex WebSocket tunnel:
        // - HTTP/1.1 upstream: `101 Switching Protocols` (translated back to `200 OK` for RFC 8441 H2 clients)
        // - HTTP/2 Extended CONNECT upstream: `200 OK`
        let ws_handshake_ok = is_ws
            && ((upstream_ws_h2 && status.is_success())
                || (!upstream_ws_h2 && status == StatusCode::SWITCHING_PROTOCOLS));
        if ws_handshake_ok {
            if !upstream_ws_h2 {
                let has_ws_upgrade =
                    resp.headers()
                        .get_all(http::header::UPGRADE)
                        .iter()
                        .any(|v| {
                            v.as_bytes()
                                .split(|&b| b == b',')
                                .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"websocket"))
                        });
                let has_conn_upgrade =
                    resp.headers()
                        .get_all(http::header::CONNECTION)
                        .iter()
                        .any(|v| {
                            v.as_bytes()
                                .split(|&b| b == b',')
                                .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
                        });
                if !has_ws_upgrade || !has_conn_upgrade {
                    metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                    backend.record_passive_outcome(host_slot.as_deref(), true);
                    if let Some(permit) = cb_permit.take() {
                        permit.record_failure();
                    }
                    return Err(BackendCallError {
                        status: StatusCode::BAD_GATEWAY,
                        message: "upstream 101 response missing Connection: Upgrade / Upgrade: websocket header".into(),
                    });
                }
            }
            if let Some(expected_accept) = expected_ws_accept.as_deref() {
                let mut accept_iter = resp.headers().get_all("sec-websocket-accept").iter();
                let first_accept = accept_iter
                    .next()
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim);
                let has_duplicate = accept_iter.next().is_some();
                if has_duplicate || first_accept != Some(expected_accept) {
                    metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                    backend.record_passive_outcome(host_slot.as_deref(), true);
                    if let Some(permit) = cb_permit.take() {
                        permit.record_failure();
                    }
                    return Err(BackendCallError {
                        status: StatusCode::BAD_GATEWAY,
                        message: "upstream returned invalid Sec-WebSocket-Accept header".into(),
                    });
                }
            }
            backend.record_passive_outcome(host_slot.as_deref(), false);
            if let Some(permit) = cb_permit.take() {
                permit.record_success();
            }
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            let (mut resp_parts, _) = resp.into_parts();
            // Always strip raw hop-by-hop headers (including raw Connection/Upgrade), then
            // re-emit canonical Upgrade headers only for HTTP/1.1 WebSocket upgrades.
            strip_hop_by_hop_in_place(&mut resp_parts.headers, false, false);
            if ws_mode == WsUpgradeMode::Http1 {
                let _ = resp_parts.headers.try_insert(
                    http::header::CONNECTION,
                    HeaderValue::from_static("Upgrade"),
                );
                let _ = resp_parts
                    .headers
                    .try_insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
            } else {
                resp_parts.headers.remove("sec-websocket-accept");
            }
            let client_status = if ws_mode == WsUpgradeMode::Http2Connect {
                StatusCode::OK
            } else {
                status
            };

            if let Some(client_upg) = client_upgrade {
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
                            let mut client_io = ActivityTrackedIo {
                                inner: TokioIo::new(client_upgraded),
                                started,
                                last_activity_ms: Arc::clone(&last_activity_ms),
                            };
                            let mut upstream_io = ActivityTrackedIo {
                                inner: TokioIo::new(upstream_upgraded),
                                started,
                                last_activity_ms: Arc::clone(&last_activity_ms),
                            };
                            let idle_ms = u64::try_from(idle_timeout.as_millis())
                                .unwrap_or(u64::MAX)
                                .max(1);
                            let check_interval = (idle_timeout / 4)
                                .clamp(Duration::from_millis(50), Duration::from_secs(5));
                            let idle_watch = async {
                                let mut interval = tokio::time::interval(check_interval);
                                interval.set_missed_tick_behavior(
                                    tokio::time::MissedTickBehavior::Delay,
                                );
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

            #[cfg(feature = "pangolin")]
            if let Some(sc_hv) = sticky_set_cookie {
                let _ = resp_parts
                    .headers
                    .try_append(http::header::SET_COOKIE, sc_hv);
            }

            return Ok(PassthroughResponse {
                status: client_status,
                headers: resp_parts.headers,
                body: PassthroughBody::Stream(full_body(Bytes::new())),
            });
        }

        if !is_ws && status == StatusCode::SWITCHING_PROTOCOLS {
            metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
            backend.record_passive_outcome(host_slot.as_deref(), true);
            if let Some(permit) = cb_permit.take() {
                permit.record_failure();
            }
            return Err(BackendCallError {
                status: StatusCode::BAD_GATEWAY,
                message: "unexpected 101 Switching Protocols response from upstream".into(),
            });
        }

        if translate_h2_to_h1_ws && status.is_success() {
            // Never return an ordinary HTTP/1.1 2xx response to an RFC 8441 H2 CONNECT client:
            // hyper treats any 2xx response to CONNECT as an accepted tunnel upgrade and drops the
            // HTTP body. Disarm the circuit breaker so probing non-WS GET routes cannot trip it.
            backend.record_passive_outcome(host_slot.as_deref(), false);
            if let Some(permit) = cb_permit.take() {
                permit.disarm_non_failure();
            }
            return Err(BackendCallError {
                status: StatusCode::BAD_GATEWAY,
                message: "upstream did not upgrade to WebSocket (expected 101 Switching Protocols)"
                    .into(),
            });
        }

        let (mut resp_parts, resp_body) = resp.into_parts();
        // Read Content-Length BEFORE `strip_hop_by_hop_in_place` removes it on non-HEAD requests
        // so large known-size downloads bypass optional compression/autoDetect inspection buffering
        // and stream directly with preserved downstream framing.
        let known_cl = resp_parts
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            .or_else(|| {
                use hyper::body::Body as _;
                resp_body
                    .size_hint()
                    .exact()
                    .and_then(|n| usize::try_from(n).ok())
            });
        strip_hop_by_hop_in_place(&mut resp_parts.headers, false, preserve_content_length);
        #[cfg(feature = "pangolin")]
        let compress_buffer = !is_ws
            && status != StatusCode::PARTIAL_CONTENT
            && status != StatusCode::RANGE_NOT_SATISFIABLE
            && endpoint.pangolin.is_some()
            && endpoint.compression.as_ref().is_some_and(|c| {
                c.enabled
                    && c.could_compress_headers(&resp_parts.headers)
                    && known_cl.is_none_or(|cl| cl <= effective_resp_max_bytes)
            });
        #[cfg(not(feature = "pangolin"))]
        let compress_buffer = false;
        let auto_detect_buffer = content_type_auto_detect
            && !resp_parts.headers.contains_key(http::header::CONTENT_TYPE)
            && known_cl.is_none_or(|cl| cl <= effective_resp_max_bytes);

        // Optional inspection path (compression or contentType.autoDetect without cache/max_response_body):
        // buffer up to `effective_resp_max_bytes`, and if a chunked/H2 response exceeds the cap,
        // spill gracefully to `ProxyBody::PrefixedStream` instead of breaking large downloads with 502.
        if !must_buffer_resp && (compress_buffer || auto_detect_buffer) {
            use http_body_util::BodyExt as _;
            let mut body_in = resp_body;
            let mut buf = bytes::BytesMut::new();
            let mut spilled_tail: Option<Bytes> = None;
            let mut read_err: Option<(BackendCallError, bool)> = None;
            loop {
                let frame_res = if need_inner_timeout {
                    match tokio::time::timeout_at(attempt_deadline, body_in.frame()).await {
                        Ok(f) => f,
                        Err(_) => {
                            read_err = Some((
                                BackendCallError {
                                    status: StatusCode::GATEWAY_TIMEOUT,
                                    message: "upstream body read timed out".into(),
                                },
                                true,
                            ));
                            break;
                        }
                    }
                } else {
                    body_in.frame().await
                };
                match frame_res {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            if buf.len().saturating_add(data.len()) > effective_resp_max_bytes {
                                // Keep the spilling frame separate instead of extending the full
                                // `BytesMut`, avoiding a ~2x peak reallocation on spill.
                                spilled_tail = Some(data);
                                break;
                            }
                            buf.extend_from_slice(&data);
                        }
                    }
                    Some(Err(e)) => {
                        read_err = Some((
                            BackendCallError {
                                status: StatusCode::BAD_GATEWAY,
                                message: format!("upstream body read failed: {e}"),
                            },
                            true,
                        ));
                        break;
                    }
                    None => break,
                }
            }
            if let Some((err, is_backend_fault)) = read_err {
                if is_backend_fault {
                    metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                    backend.record_passive_outcome(host_slot.as_deref(), true);
                    if let Some(delay) = upstream::try_acquire_retry_delay(
                        backend,
                        metrics,
                        attempt,
                        max_attempts,
                        endpoint_deadline,
                    ) {
                        prev_host_slot = host_slot;
                        last_err = Some(err);
                        drop(body_in);
                        drop(host_in_flight);
                        drop(attempt_span);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                }
                last_err = Some(err);
                break;
            }
            upstream::record_backend_status_outcome(
                backend,
                metrics,
                host_slot.as_deref(),
                &mut cb_permit,
                status.is_server_error(),
            );
            #[cfg(feature = "pangolin")]
            if let Some(sc_hv) = sticky_set_cookie {
                let _ = resp_parts
                    .headers
                    .try_append(http::header::SET_COOKIE, sc_hv);
            }
            if let Some(tail) = spilled_tail {
                let prefix0 = buf.freeze();
                #[cfg(feature = "pangolin")]
                if auto_detect_buffer {
                    let sample = if !prefix0.is_empty() {
                        &prefix0[..]
                    } else {
                        &tail[..]
                    };
                    let sniffed = crate::proxy::l7::detect_basic_content_type(sample);
                    resp_parts.headers.insert(
                        http::header::CONTENT_TYPE,
                        HeaderValue::from_static(sniffed),
                    );
                }
                return Ok(PassthroughResponse {
                    status,
                    headers: resp_parts.headers,
                    body: PassthroughBody::Stream(ProxyBody::PrefixedStream(Box::new(
                        crate::proxy::l7::PrefixedIncomingStream {
                            prefix: [
                                (!prefix0.is_empty()).then_some(prefix0),
                                (!tail.is_empty()).then_some(tail),
                            ],
                            incoming: body_in,
                            _host_in_flight: host_in_flight,
                        },
                    ))),
                });
            }
            return Ok(PassthroughResponse {
                status,
                headers: resp_parts.headers,
                body: PassthroughBody::Buffered(buf.freeze()),
            });
        }

        if must_buffer_resp {
            let body_res = if need_inner_timeout {
                match tokio::time::timeout_at(
                    attempt_deadline,
                    read_limited_body(resp_body, effective_resp_max_bytes),
                )
                .await
                {
                    Ok(Ok(b)) => Ok(b),
                    Ok(Err(e)) => {
                        let is_io = matches!(e, crate::proxy::l7::aggregate::BodyReadError::Io(_));
                        Err((e.into_call_error(), is_io))
                    }
                    Err(_) => Err((
                        BackendCallError {
                            status: StatusCode::GATEWAY_TIMEOUT,
                            message: "upstream body read timed out".into(),
                        },
                        true,
                    )),
                }
            } else {
                read_limited_body(resp_body, effective_resp_max_bytes)
                    .await
                    .map_err(|e| {
                        let is_io = matches!(e, crate::proxy::l7::aggregate::BodyReadError::Io(_));
                        (e.into_call_error(), is_io)
                    })
            };
            match body_res {
                Ok(body) => {
                    upstream::record_backend_status_outcome(
                        backend,
                        metrics,
                        host_slot.as_deref(),
                        &mut cb_permit,
                        status.is_server_error(),
                    );
                    #[cfg(feature = "pangolin")]
                    if let Some(sc_hv) = sticky_set_cookie {
                        let _ = resp_parts
                            .headers
                            .try_append(http::header::SET_COOKIE, sc_hv);
                    }
                    return Ok(PassthroughResponse {
                        status,
                        headers: resp_parts.headers,
                        body: PassthroughBody::Buffered(body),
                    });
                }
                Err((err, is_backend_fault)) => {
                    if is_backend_fault {
                        metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                        backend.record_passive_outcome(host_slot.as_deref(), true);
                        if let Some(delay) = upstream::try_acquire_retry_delay(
                            backend,
                            metrics,
                            attempt,
                            max_attempts,
                            endpoint_deadline,
                        ) {
                            prev_host_slot = host_slot;
                            last_err = Some(err);
                            drop(host_in_flight);
                            drop(attempt_span);
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        if let Some(permit) = cb_permit.take() {
                            permit.record_failure();
                        }
                    } else if status.is_server_error() {
                        upstream::record_backend_status_outcome(
                            backend,
                            metrics,
                            host_slot.as_deref(),
                            &mut cb_permit,
                            true,
                        );
                    } else {
                        // Local max_body_bytes limit is not an upstream outage: do not retry or
                        // trip breaker; close any half-open probe while leaving CLOSED error count unchanged.
                        backend.record_passive_outcome(host_slot.as_deref(), false);
                        if let Some(permit) = cb_permit.take() {
                            permit.disarm_non_failure();
                        }
                    }
                    return Err(err);
                }
            }
        }

        upstream::record_backend_status_outcome(
            backend,
            metrics,
            host_slot.as_deref(),
            &mut cb_permit,
            status.is_server_error(),
        );

        // True zero-copy, zero-Box streaming (DATA + HTTP/2 TRAILERS passed straight through).
        // When `least_connections` is enabled, keep `host_in_flight` alive until the stream ends.
        let stream_body = match host_in_flight {
            Some(guard) => ProxyBody::StreamTracked(Box::new((resp_body, guard))),
            None => ProxyBody::Stream(resp_body),
        };
        #[cfg(feature = "pangolin")]
        if let Some(sc_hv) = sticky_set_cookie {
            let _ = resp_parts
                .headers
                .try_append(http::header::SET_COOKIE, sc_hv);
        }

        return Ok(PassthroughResponse {
            status,
            headers: resp_parts.headers,
            body: PassthroughBody::Stream(stream_body),
        });
    }

    Err(upstream::settle_cb_on_exhaustion(cb_permit, last_err))
}

#[cfg(feature = "pangolin")]
fn extract_cookie_value<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    for hv in headers.get_all(http::header::COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == cookie_name {
                    return Some(v.trim().trim_matches('"'));
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_websocket_accept_vector() {
        assert_eq!(
            compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let key = generate_websocket_key().unwrap();
        assert_eq!(key.len(), 24);
        assert_eq!(compute_websocket_accept(&key).len(), 28);
    }
}
