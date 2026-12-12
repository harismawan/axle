use crate::config::compiled::{CompiledEndpoint, HostOverride, ResolveUriError};
use crate::metrics::Metrics;
use crate::proxy::aggregate::{read_limited_body, BackendCallError};
use crate::proxy::client::{
    is_forwarding_header, is_hop_by_hop_header, parse_connection_headers, UpstreamBody,
    UpstreamClient, BODY_ERR_CLIENT_ABORT, BODY_ERR_NONE, BODY_ERR_TOO_LARGE,
};
use crate::proxy::{full_body, ProxyBody};
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, CONNECTION, CONTENT_TYPE, HOST, TE, UPGRADE,
};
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

/// Zero-copy `no-op` proxy fast path:
/// - Streams upstream frames (including HTTP/2 trailers for gRPC and chunked SSE) without buffering.
/// - Mutates upstream `HeaderMap` in-place (zero header table clones).
/// - Uses pre-parsed `Uri` when `url_pattern` has no path params.
/// - Supports full-duplex WebSocket upgrades via `hyper::upgrade`.
/// - Supports multi-host retry & failover.
#[allow(clippy::too_many_arguments)]
pub async fn execute_passthrough(
    client: &UpstreamClient,
    metrics: &Metrics,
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

    // If pre-upstream work (auth/body read) already exhausted the endpoint budget,
    // fail without acquiring or blaming the backend's circuit breaker / outlier detector.
    if (backend.circuit_breaker.is_some() || backend.health_pool.is_some())
        && tokio::time::Instant::now() >= endpoint_deadline
    {
        return Err(BackendCallError {
            status: StatusCode::GATEWAY_TIMEOUT,
            message: "endpoint timeout exceeded".into(),
        });
    }

    let mut cb_permit = if let Some(cb) = &backend.circuit_breaker {
        match cb.acquire() {
            Some(p) => Some(p),
            None => {
                metrics
                    .circuit_open_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err(BackendCallError {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    message: "upstream circuit breaker is open".into(),
                });
            }
        }
    } else {
        None
    };

    let is_ws =
        client_upgrade.is_some() && !backend.http2_only && is_websocket_upgrade(req_headers);
    let method = backend.method_override.as_ref().unwrap_or(req_method);

    let (mut streamed_body, buffered_body) = match req_body {
        PassthroughReqBody::Empty => (None, None),
        PassthroughReqBody::Buffered(b) => (None, Some(b)),
        PassthroughReqBody::Stream(incoming) => (Some(incoming), None),
    };
    let is_streamed = streamed_body.is_some();
    let body_err_kind = if is_streamed {
        Some(Arc::new(AtomicU8::new(BODY_ERR_NONE)))
    } else {
        None
    };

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
        let attempt_deadline = if need_inner_timeout {
            let attempt_start = tokio::time::Instant::now();
            if attempt_start >= endpoint_deadline {
                if last_err.is_none() {
                    last_err = Some(BackendCallError {
                        status: StatusCode::GATEWAY_TIMEOUT,
                        message: "upstream request timed out".into(),
                    });
                }
                break;
            }
            (attempt_start + backend.timeout).min(endpoint_deadline)
        } else {
            endpoint_deadline
        };

        let (target_uri, host_slot, host_in_flight) = backend
            .resolve_uri_with_slot(
                start_host_idx,
                attempt,
                req_path,
                params,
                filtered_query,
                prev_host_slot.as_deref(),
            )
            .map_err(|e| match e {
                ResolveUriError::NoAvailableHosts => BackendCallError {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    message: "no upstream hosts available from discovery".into(),
                },
                ResolveUriError::InvalidUri(err) => BackendCallError {
                    status: StatusCode::BAD_GATEWAY,
                    message: format!("invalid upstream URI: {err}"),
                },
            })?;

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
        let out_hdrs = upstream_req.headers_mut();
        out_hdrs.reserve(
            (if scan_req_headers {
                req_headers.len()
            } else {
                0
            }) + forwarding_headers.len()
                + propagated_headers.len()
                + backend.extra_headers.len()
                + 2,
        );

        if scan_req_headers {
            for (name, value) in req_headers {
                let lower = name.as_str();
                if is_ws {
                    if lower == "connection" || lower == "upgrade" {
                        continue;
                    }
                    if lower.starts_with("sec-websocket-") {
                        if !backend.removes_request_header(name) {
                            out_hdrs.append(name.clone(), value.clone());
                        }
                        continue;
                    }
                }
                if !is_hop_by_hop_header(lower)
                    && !is_forwarding_header(lower)
                    && !conn_nominated.iter().any(|h| h == name)
                    && endpoint.input_headers.allows(name)
                    && !backend.removes_request_header(name)
                {
                    out_hdrs.append(name.clone(), value.clone());
                }
            }
            if is_ws {
                // Emit canonical upgrade headers only (never forward arbitrary client Connection tokens).
                out_hdrs.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
                out_hdrs.insert(UPGRADE, HeaderValue::from_static("websocket"));
            }
        }

        if (is_streamed || buffered_body.as_ref().is_some_and(|b| !b.is_empty()))
            && !backend.removes_request_header(&CONTENT_TYPE)
        {
            if let Some(ct) = req_headers.get(CONTENT_TYPE) {
                out_hdrs.insert(CONTENT_TYPE, ct.clone());
            }
        }

        // RFC 9113 §8.2.2 / gRPC: forward `TE: trailers` ONLY when every TE value is exactly
        // "trailers" (strip all other TE values as hop-by-hop) and not explicitly removed.
        if (backend.http2_only || endpoint.input_headers.allows(&TE))
            && !backend.removes_request_header(&TE)
            && req_headers.contains_key(TE)
        {
            let only_trailers = req_headers.get_all(TE).iter().all(|v| {
                v.to_str()
                    .is_ok_and(|s| s.trim().eq_ignore_ascii_case("trailers"))
            });
            if only_trailers {
                out_hdrs.insert(TE, HeaderValue::from_static("trailers"));
            }
        }

        // Always strip every configured JWT claim target header even if absent from the token
        if !out_hdrs.is_empty() {
            for hdr_name in claim_headers {
                out_hdrs.remove(hdr_name);
            }
        }

        // Gateway-controlled proxy forwarding headers (never client-supplied)
        for (name, value) in forwarding_headers {
            out_hdrs.insert(name.clone(), value.clone());
        }

        // Gateway-controlled propagated JWT claims and correlation ID
        for (name, value) in propagated_headers {
            out_hdrs.insert(name.clone(), value.clone());
        }

        // Gateway-controlled backend static extra headers override any client values
        for (name, value) in &backend.extra_headers {
            out_hdrs.insert(name.clone(), value.clone());
        }
        // Gateway API RequestHeaderModifier.add headers append to existing client values
        for (name, value) in &backend.add_headers {
            out_hdrs.append(name.clone(), value.clone());
        }

        // Per-backend Host override (default leaves Host unset so hyper derives it from upstream URI)
        match &backend.host_override {
            HostOverride::Default => {}
            HostOverride::Fixed(hv) => {
                out_hdrs.insert(HOST, hv.clone());
            }
            HostOverride::Preserve => {
                if let Some(hv) = req_headers.get(HOST) {
                    out_hdrs.insert(HOST, hv.clone());
                } else if let Some(auth) = req_authority {
                    if let Ok(hv) = HeaderValue::from_str(auth.as_str()) {
                        out_hdrs.insert(HOST, hv);
                    }
                }
            }
        }

        metrics.inc_backend_request();
        let attempt_span = if tracing_enabled {
            let server_addr = upstream_req
                .uri()
                .authority()
                .map(|a| a.as_str())
                .unwrap_or("");
            let span_name = format!("upstream {method}");
            let span = tracing::info_span!(
                "upstream_attempt",
                otel.name = %span_name,
                otel.kind = "client",
                server.address = server_addr,
                retry.attempt = attempt as i64,
                outcome = tracing::field::Empty,
                http.response.status_code = tracing::field::Empty,
            );
            crate::telemetry::inject_span_context(&span, upstream_req.headers_mut());
            Some(span)
        } else {
            None
        };
        let call_start = std::time::Instant::now();

        let resp_res = if need_inner_timeout {
            match tokio::time::timeout_at(attempt_deadline, client.request(upstream_req)).await {
                Ok(r) => r.map_err(|e| {
                    (
                        StatusCode::BAD_GATEWAY,
                        format!("upstream request failed: {e}"),
                    )
                }),
                Err(_) => Err((
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream request timed out".into(),
                )),
            }
        } else {
            client.request(upstream_req).await.map_err(|e| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("upstream request failed: {e}"),
                )
            })
        };

        let mut resp = match resp_res {
            Ok(r) => r,
            Err((status, message)) => {
                // Client-side body limit or abort errors must never blame the upstream backend,
                // circuit breaker, or passive outlier detector (drop permit with no outcome so a
                // half-open probe reopens via Drop without incrementing consecutive_errors).
                let client_err = body_err_kind
                    .as_ref()
                    .map(|flag| flag.load(Ordering::Acquire))
                    .unwrap_or(BODY_ERR_NONE);
                if client_err == BODY_ERR_TOO_LARGE {
                    if let Some(span) = &attempt_span {
                        span.record("outcome", "client_body_error");
                    }
                    drop(cb_permit.take());
                    return Err(BackendCallError {
                        status: StatusCode::PAYLOAD_TOO_LARGE,
                        message: "request body exceeded max_body_bytes".into(),
                    });
                }
                if client_err == BODY_ERR_CLIENT_ABORT {
                    if let Some(span) = &attempt_span {
                        span.record("outcome", "client_body_error");
                    }
                    drop(cb_permit.take());
                    return Err(BackendCallError {
                        status: StatusCode::BAD_REQUEST,
                        message: "client request body aborted or unreadable".into(),
                    });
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
                backend
                    .metrics
                    .record(call_start.elapsed().as_micros() as u64);
                backend.record_passive_outcome(host_slot.as_deref(), true);
                last_err = Some(BackendCallError { status, message });
                drop(host_in_flight);
                if attempt + 1 < max_attempts {
                    if let Some(delay) = crate::proxy::retry_delay_within_deadline(
                        backend.retry_backoff,
                        attempt + 1,
                        endpoint_deadline,
                    ) {
                        if backend
                            .retry_budget
                            .as_ref()
                            .is_none_or(|rb| rb.try_acquire_retry())
                        {
                            prev_host_slot = host_slot;
                            metrics.backend_retries.fetch_add(1, Ordering::Relaxed);
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        metrics
                            .retry_budget_exhausted
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                break;
            }
        };

        let status = resp.status();

        if status.is_server_error() {
            let client_err = body_err_kind
                .as_ref()
                .map(|flag| flag.load(Ordering::Acquire))
                .unwrap_or(BODY_ERR_NONE);
            if client_err == BODY_ERR_TOO_LARGE {
                if let Some(span) = &attempt_span {
                    span.record("outcome", "client_body_error");
                }
                drop(cb_permit.take());
                return Err(BackendCallError {
                    status: StatusCode::PAYLOAD_TOO_LARGE,
                    message: "request body exceeded max_body_bytes".into(),
                });
            }
            if client_err == BODY_ERR_CLIENT_ABORT {
                if let Some(span) = &attempt_span {
                    span.record("outcome", "client_body_error");
                }
                drop(cb_permit.take());
                return Err(BackendCallError {
                    status: StatusCode::BAD_REQUEST,
                    message: "client request body aborted or unreadable".into(),
                });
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

        backend
            .metrics
            .record(call_start.elapsed().as_micros() as u64);

        if backend.should_retry_status(status) && attempt + 1 < max_attempts {
            if let Some(delay) = crate::proxy::retry_delay_within_deadline(
                backend.retry_backoff,
                attempt + 1,
                endpoint_deadline,
            ) {
                if backend
                    .retry_budget
                    .as_ref()
                    .is_none_or(|rb| rb.try_acquire_retry())
                {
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
                    metrics.backend_retries.fetch_add(1, Ordering::Relaxed);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                }
                metrics
                    .retry_budget_exhausted
                    .fetch_add(1, Ordering::Relaxed);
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
                        let is_io = matches!(e, crate::proxy::aggregate::BodyReadError::Io(_));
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
                        let is_io = matches!(e, crate::proxy::aggregate::BodyReadError::Io(_));
                        (e.into_call_error(), is_io)
                    })
            };
            match body_res {
                Ok(body) => {
                    if status.is_server_error() {
                        metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                        backend.record_passive_outcome(host_slot.as_deref(), true);
                        if let Some(permit) = cb_permit.take() {
                            permit.record_failure();
                        }
                    } else {
                        backend.record_passive_outcome(host_slot.as_deref(), false);
                        if let Some(permit) = cb_permit.take() {
                            permit.record_success();
                        }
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
                        if attempt + 1 < max_attempts {
                            if let Some(delay) = crate::proxy::retry_delay_within_deadline(
                                backend.retry_backoff,
                                attempt + 1,
                                endpoint_deadline,
                            ) {
                                if backend
                                    .retry_budget
                                    .as_ref()
                                    .is_none_or(|rb| rb.try_acquire_retry())
                                {
                                    prev_host_slot = host_slot;
                                    last_err = Some(err);
                                    metrics.backend_retries.fetch_add(1, Ordering::Relaxed);
                                    drop(host_in_flight);
                                    if !delay.is_zero() {
                                        tokio::time::sleep(delay).await;
                                    }
                                    continue;
                                }
                                metrics
                                    .retry_budget_exhausted
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        if let Some(permit) = cb_permit.take() {
                            permit.record_failure();
                        }
                    } else if status.is_server_error() {
                        metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                        backend.record_passive_outcome(host_slot.as_deref(), true);
                        if let Some(permit) = cb_permit.take() {
                            permit.record_failure();
                        }
                    } else if let Some(permit) = cb_permit.take() {
                        permit.record_success();
                    }
                    return Err(err);
                }
            }
        }

        if status.is_server_error() {
            metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
            backend.record_passive_outcome(host_slot.as_deref(), true);
            if let Some(permit) = cb_permit.take() {
                permit.record_failure();
            }
        } else {
            backend.record_passive_outcome(host_slot.as_deref(), false);
            if let Some(permit) = cb_permit.take() {
                permit.record_success();
            }
        }

        // True zero-copy, zero-Box streaming (DATA + HTTP/2 TRAILERS passed straight through).
        // When `least_connections` is enabled, keep `host_in_flight` alive until the stream ends.
        let stream_body = match host_in_flight {
            Some(guard) => ProxyBody::StreamTracked(Box::new((resp_body, guard))),
            None => ProxyBody::Stream(resp_body),
        };
        return Ok(PassthroughResponse {
            status,
            headers: resp_parts.headers,
            body: PassthroughBody::Stream(stream_body),
        });
    }

    if let Some(permit) = cb_permit.take() {
        if last_err
            .as_ref()
            .is_some_and(|e| !e.status.is_server_error())
        {
            permit.record_success();
        } else {
            permit.record_failure();
        }
    }

    Err(last_err.unwrap_or_else(|| BackendCallError {
        status: StatusCode::BAD_GATEWAY,
        message: "upstream request failed".into(),
    }))
}
