use crate::config::compiled::CompiledEndpoint;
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
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, HOST, TE, UPGRADE};
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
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
    tunnel_handle: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// Per-connection lifecycle tracker for upgraded WebSocket tunnels.
/// Attaching the spawned tunnel handle to the owning connection task ensures WebSockets:
/// 1. Continue holding the `max_connections` semaphore permit and `active_connections` metric.
/// 2. Participate in graceful shutdown via `shutdown_rx` and `active_tasks` draining.
/// 3. Enforce `idle_timeout` on silent/half-open tunnels so sockets and `HostInFlightGuard` cannot leak.
#[derive(Clone)]
pub struct WsTunnelTracker {
    inner: Arc<WsTunnelInner>,
}

impl WsTunnelTracker {
    pub fn new(shutdown_rx: tokio::sync::watch::Receiver<bool>, idle_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(WsTunnelInner {
                shutdown_rx,
                idle_timeout,
                tunnel_handle: parking_lot::Mutex::new(None),
            }),
        }
    }

    fn attach(&self, handle: tokio::task::JoinHandle<()>) {
        if let Some(prev) = self.inner.tunnel_handle.lock().replace(handle) {
            prev.abort();
        }
    }

    pub async fn await_tunnel(&self) {
        let handle = self.inner.tunnel_handle.lock().take();
        if let Some(h) = handle {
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

pub enum PassthroughReqBody {
    Empty,
    Buffered(Bytes),
    Stream(Incoming),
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

#[inline]
pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    if !headers.contains_key(UPGRADE) {
        return false;
    }
    let has_upgrade_ws = headers
        .get_all(UPGRADE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("websocket"))
        });
    if !has_upgrade_ws {
        return false;
    }
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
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
    const TRAILERS: HeaderName = HeaderName::from_static("trailers");
    headers.remove(KEEP_ALIVE);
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
    ws_tracker: Option<&WsTunnelTracker>,
    buffer_for_cache: bool,
    preserve_content_length: bool,
    max_body_bytes: usize,
    endpoint_deadline: tokio::time::Instant,
    tracing_enabled: bool,
) -> Result<PassthroughResponse, BackendCallError> {
    let backend = &endpoint.backends[0];
    let mut cb_permit = upstream::acquire_backend_permit(backend, metrics, endpoint_deadline)?;

    let is_ws =
        client_upgrade.is_some() && !backend.http2_only && is_websocket_upgrade(req_headers);
    let method = backend.method_override.as_ref().unwrap_or(req_method);

    let (mut streamed_body, buffered_body) = match req_body {
        PassthroughReqBody::Empty => (None, None),
        PassthroughReqBody::Buffered(b) => (None, Some(b)),
        PassthroughReqBody::Stream(incoming) => (Some(incoming), None),
    };
    let is_streamed = streamed_body.is_some();
    let has_body = is_streamed || buffered_body.as_ref().is_some_and(|b| !b.is_empty());
    let body_err_kind = if is_streamed {
        Some(Arc::new(AtomicU8::new(BODY_ERR_NONE)))
    } else {
        None
    };

    #[cfg(feature = "pangolin")]
    let sticky_cookie = endpoint
        .pangolin
        .as_ref()
        .and_then(|p| p.sticky_cookie.as_ref())
        .filter(|_| backend.hosts.len() > 1);

    #[cfg(feature = "pangolin")]
    let sticky_matched_idx: Option<usize> = sticky_cookie.and_then(|sc| {
        extract_cookie_value(req_headers, &sc.name)
            .and_then(|val| sc.find_host_index_by_cookie(val))
    });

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
        // zero mpsc/oneshot channel hop, zero HeaderMap alloc on common passthrough routes).
        if let Some(pool) = fast_pool.filter(|_| {
            backend.client.is_none()
                && !backend.http2_only
                && !is_ws
                && !is_streamed
                && !tracing_enabled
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
                    is_ws: false,
                    has_body,
                };
                if metrics_enabled {
                    metrics.inc_backend_request();
                }
                let call_start = metrics_enabled.then(std::time::Instant::now);

                let fast_res = execute_fast_http1_attempt(
                    authority,
                    method,
                    &target_uri,
                    &header_ctx,
                    buffered_body.as_ref(),
                    pool,
                    buffer_for_cache,
                    preserve_content_length,
                    false,
                    max_body_bytes,
                    host_in_flight,
                    need_inner_timeout,
                    attempt_deadline,
                )
                .await;

                match fast_res {
                    Ok(fresp) => {
                        if let Some(cs) = call_start {
                            backend.metrics.record(cs.elapsed().as_micros() as u64);
                        }
                        let status = fresp.status;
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

                        let body = match fresp.body {
                            FastH1Body::Buffered(b) => {
                                if buffer_for_cache {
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
                            out_headers.append(http::header::SET_COOKIE, sc_hv);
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
                        if let Some(cs) = call_start {
                            backend.metrics.record(cs.elapsed().as_micros() as u64);
                        }
                        if is_backend_fault {
                            metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                            backend.record_passive_outcome(host_slot.as_deref(), true);
                            last_err = Some(BackendCallError { status, message });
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

        let out_body = match streamed_body.take() {
            Some(incoming) => UpstreamBody::stream(
                incoming,
                max_body_bytes,
                Arc::clone(body_err_kind.as_ref().unwrap()),
            ),
            None => match &buffered_body {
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
                is_ws,
                has_body,
            },
        );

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
                prev_host_slot = host_slot;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                continue;
            }
        }

        // Full-duplex WebSocket tunnel on 101 Switching Protocols
        if is_ws && status == StatusCode::SWITCHING_PROTOCOLS {
            backend.record_passive_outcome(host_slot.as_deref(), false);
            if let Some(permit) = cb_permit.take() {
                permit.record_success();
            }
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            let (mut resp_parts, _) = resp.into_parts();
            strip_hop_by_hop_in_place(&mut resp_parts.headers, true, false);

            if let Some(client_upg) = client_upgrade {
                let mut shutdown_rx = ws_tracker.map(|t| t.inner.shutdown_rx.clone());
                let idle_timeout = ws_tracker
                    .map(|t| t.inner.idle_timeout)
                    .unwrap_or(DEFAULT_WS_IDLE_TIMEOUT);
                let handle = tokio::spawn(async move {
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
                resp_parts.headers.append(http::header::SET_COOKIE, sc_hv);
            }

            return Ok(PassthroughResponse {
                status,
                headers: resp_parts.headers,
                body: PassthroughBody::Stream(full_body(Bytes::new())),
            });
        }

        let (mut resp_parts, resp_body) = resp.into_parts();
        strip_hop_by_hop_in_place(&mut resp_parts.headers, false, preserve_content_length);

        if buffer_for_cache {
            let body_res = if need_inner_timeout {
                match tokio::time::timeout_at(
                    attempt_deadline,
                    read_limited_body(resp_body, max_body_bytes),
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
                read_limited_body(resp_body, max_body_bytes)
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
                        resp_parts.headers.append(http::header::SET_COOKIE, sc_hv);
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
            resp_parts.headers.append(http::header::SET_COOKIE, sc_hv);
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
