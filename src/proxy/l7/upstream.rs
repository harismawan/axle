use crate::config::compiled::{
    CompiledBackend, CompiledEndpoint, HostOverride, ResolveUriError, ResolvedTarget,
};
use crate::metrics::Metrics;
use crate::middleware::circuit_breaker::CircuitPermit;
use crate::middleware::health::HostSlot;
use crate::proxy::l7::aggregate::BackendCallError;
use crate::proxy::l7::client::{
    is_forwarding_header, is_hop_by_hop_header, ShardedUpstreamClient, UpstreamBody, UpstreamClient,
};
use crate::proxy::l7::fast_http1::FastPoolHandle;
use crate::proxy::l7::fast_http2::FastHttp2PoolHandle;
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, CONNECTION, CONTENT_TYPE, HOST, TE, UPGRADE,
};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Borrowed upstream client pools and metrics handles shared by passthrough and aggregate flows.
#[derive(Clone, Copy)]
pub struct UpstreamRuntime<'a> {
    pub client: &'a UpstreamClient,
    pub h2_client: &'a ShardedUpstreamClient,
    pub fast_pool: Option<&'a FastPoolHandle>,
    pub fast_http2_pool: Option<&'a FastHttp2PoolHandle>,
    pub metrics: &'a Metrics,
    pub metrics_enabled: bool,
}

/// Borrowed per-request metadata passed across passthrough, aggregation, and mirroring calls.
/// Passed by `&` so async state machines store a single pointer instead of 12 fields.
#[derive(Clone, Copy)]
pub struct UpstreamRequestCtx<'a> {
    pub endpoint: &'a CompiledEndpoint,
    pub method: &'a Method,
    pub path: &'a str,
    pub headers: &'a HeaderMap,
    pub authority: Option<&'a http::uri::Authority>,
    pub forwarding_headers: &'a [(HeaderName, HeaderValue)],
    pub propagated_headers: &'a [(HeaderName, HeaderValue)],
    pub params: &'a [(&'a str, &'a str)],
    pub filtered_query: Option<&'a str>,
    pub max_body_bytes: usize,
    pub endpoint_deadline: tokio::time::Instant,
    pub tracing_enabled: bool,
    /// Resolved client IP (keys `hrw` host selection).
    pub client_ip: std::net::IpAddr,
    pub retry_counter: Option<&'a std::sync::atomic::AtomicU32>,
}

/// Borrowed request/endpoint context passed to [`populate_upstream_headers`].
pub(crate) struct UpstreamHeaderCtx<'a> {
    pub endpoint: &'a CompiledEndpoint,
    pub backend: &'a CompiledBackend,
    pub req_headers: &'a HeaderMap,
    pub req_authority: Option<&'a http::uri::Authority>,
    pub conn_nominated: &'a [HeaderName],
    pub forwarding_headers: &'a [(HeaderName, HeaderValue)],
    pub propagated_headers: &'a [(HeaderName, HeaderValue)],
    pub claim_headers: &'a [HeaderName],
    /// Forward `sec-websocket-*` headers (for both H1 and H2 RFC 8441 WebSocket upstreams).
    pub forward_ws_headers: bool,
    /// Emit HTTP/1.1 `Connection: Upgrade` / `Upgrade: websocket` headers (H1 WS upstreams only).
    pub emit_h1_upgrade: bool,
    pub has_body: bool,
}

/// Populate outbound upstream request headers with compile-time specialization for passthrough,
/// JSON aggregation, and traffic mirroring (zero dynamic dispatch, exact header-strip invariants).
#[inline]
pub(crate) fn populate_upstream_headers<
    const ALLOW_WS: bool,
    const STRIP_ACCEPT_ENCODING: bool,
    const ALLOW_TE_TRAILERS: bool,
>(
    out_hdrs: &mut HeaderMap,
    ctx: &UpstreamHeaderCtx<'_>,
) {
    let forward_ws = ALLOW_WS && ctx.forward_ws_headers;
    let emit_h1_upgrade = ALLOW_WS && ctx.emit_h1_upgrade;
    let scan_req_headers = forward_ws || !ctx.endpoint.input_headers.is_none();

    let desired = (if scan_req_headers {
        ctx.req_headers.len()
    } else {
        0
    })
    .saturating_add(ctx.forwarding_headers.len())
    .saturating_add(ctx.propagated_headers.len())
    .saturating_add(ctx.backend.extra_headers.len())
    .saturating_add(ctx.backend.add_headers.len())
    .saturating_add(2);
    let _ = out_hdrs.try_reserve(desired.min(16_384));

    if scan_req_headers {
        for (name, value) in ctx.req_headers {
            let lower = name.as_str();
            if forward_ws {
                if lower == "connection" || lower == "upgrade" {
                    continue;
                }
                if lower.starts_with("sec-websocket-") {
                    // RFC 8441 §4 omits Sec-WebSocket-Key on HTTP/2 Extended CONNECT.
                    if !emit_h1_upgrade && lower == "sec-websocket-key" {
                        continue;
                    }
                    if !ctx.backend.removes_request_header(name) {
                        let _ = out_hdrs.try_append(name.clone(), value.clone());
                    }
                    continue;
                }
            }
            if STRIP_ACCEPT_ENCODING && lower == "accept-encoding" {
                continue;
            }
            if !is_hop_by_hop_header(lower)
                && !is_forwarding_header(lower)
                && !ctx.conn_nominated.iter().any(|h| h == name)
                && ctx.endpoint.input_headers.allows(name)
                && !ctx.backend.removes_request_header(name)
            {
                let _ = out_hdrs.try_append(name.clone(), value.clone());
            }
        }
        if emit_h1_upgrade {
            // Emit canonical upgrade headers only (never forward arbitrary client Connection tokens).
            let _ = out_hdrs.try_insert(CONNECTION, HeaderValue::from_static("Upgrade"));
            let _ = out_hdrs.try_insert(UPGRADE, HeaderValue::from_static("websocket"));
        }
    }

    if ctx.has_body && !ctx.backend.removes_request_header(&CONTENT_TYPE) {
        if let Some(ct) = ctx.req_headers.get(CONTENT_TYPE) {
            let _ = out_hdrs.try_insert(CONTENT_TYPE, ct.clone());
        }
    }

    // RFC 9113 §8.2.2 / gRPC: forward `TE: trailers` ONLY when every TE value is exactly
    // "trailers" (strip all other TE values as hop-by-hop) and not explicitly removed.
    if ALLOW_TE_TRAILERS
        && (ctx.backend.http2_only || ctx.endpoint.input_headers.allows(&TE))
        && !ctx.backend.removes_request_header(&TE)
        && ctx.req_headers.contains_key(TE)
    {
        let only_trailers = ctx.req_headers.get_all(TE).iter().all(|v| {
            v.to_str()
                .is_ok_and(|s| s.trim().eq_ignore_ascii_case("trailers"))
        });
        if only_trailers {
            let _ = out_hdrs.try_insert(TE, HeaderValue::from_static("trailers"));
        }
    }

    // Always strip every configured JWT/introspection claim target header even if absent from the token.
    if !out_hdrs.is_empty() {
        for hdr_name in ctx.claim_headers {
            out_hdrs.remove(hdr_name);
        }
    }

    // Gateway-controlled proxy forwarding headers (never client-supplied).
    // `try_insert` atomically replaces any existing values for `name`.
    for (name, value) in ctx.forwarding_headers {
        let _ = out_hdrs.try_insert(name.clone(), value.clone());
    }

    // Gateway-controlled propagated JWT claims, mTLS identity, auth headers, and correlation ID.
    // Never allow propagated/extra/add headers to inject hop-by-hop or framing headers.
    // Remove every distinct propagated header name first so `try_append` capacity failures fail
    // closed without leaving untrusted client copies intact AND multi-value propagated headers
    // (e.g. forwardAuth authResponseHeaders) are all preserved.
    for (name, _) in ctx.propagated_headers {
        if is_hop_by_hop_header(name.as_str()) {
            continue;
        }
        out_hdrs.remove(name);
    }
    for (name, value) in ctx.propagated_headers {
        if is_hop_by_hop_header(name.as_str()) {
            continue;
        }
        let _ = out_hdrs.try_append(name.clone(), value.clone());
    }

    // Gateway-controlled backend static extra headers override any client values.
    for (name, value) in ctx.backend.extra_headers.iter() {
        if is_hop_by_hop_header(name.as_str()) {
            continue;
        }
        let _ = out_hdrs.try_insert(name.clone(), value.clone());
    }
    // Gateway API RequestHeaderModifier.add headers append to existing client values.
    for (name, value) in ctx.backend.add_headers.iter() {
        if is_hop_by_hop_header(name.as_str()) {
            continue;
        }
        let _ = out_hdrs.try_append(name.clone(), value.clone());
    }

    // Per-backend Host override (default leaves Host unset so hyper derives it from upstream URI).
    match &ctx.backend.host_override {
        HostOverride::Default => {}
        HostOverride::Fixed(hv) => {
            let _ = out_hdrs.try_insert(HOST, hv.clone());
        }
        HostOverride::Preserve => {
            if let Some(hv) = ctx.req_headers.get(HOST) {
                let _ = out_hdrs.try_insert(HOST, hv.clone());
            } else if let Some(auth) = ctx.req_authority {
                if let Ok(hv) = HeaderValue::from_str(auth.as_str()) {
                    let _ = out_hdrs.try_insert(HOST, hv);
                } else {
                    out_hdrs.remove(HOST);
                }
            } else {
                out_hdrs.remove(HOST);
            }
        }
    }
}

/// Fail fast if pre-upstream work already exhausted `endpoint_deadline`, then acquire a
/// circuit breaker permit if configured on `backend`.
#[inline]
pub(crate) fn acquire_backend_permit<'a>(
    backend: &'a CompiledBackend,
    metrics: &Metrics,
    endpoint_deadline: tokio::time::Instant,
) -> Result<Option<CircuitPermit<'a>>, BackendCallError> {
    if (backend.circuit_breaker.is_some() || backend.health_pool.is_some())
        && tokio::time::Instant::now() >= endpoint_deadline
    {
        return Err(BackendCallError {
            status: StatusCode::GATEWAY_TIMEOUT,
            message: "endpoint timeout exceeded".into(),
        });
    }

    if let Some(cb) = &backend.circuit_breaker {
        match cb.acquire() {
            Some(p) => Ok(Some(p)),
            None => {
                metrics
                    .circuit_open_rejections
                    .fetch_add(1, Ordering::Relaxed);
                Err(BackendCallError {
                    status: cb.response_code(),
                    message: "upstream circuit breaker is open".into(),
                })
            }
        }
    } else {
        Ok(None)
    }
}

/// Compute a deadline from `base + dur` without ever panicking on `Instant` overflow.
#[inline]
pub(crate) fn deadline_after(base: tokio::time::Instant, dur: Duration) -> tokio::time::Instant {
    let bounded = dur.min(crate::config::duration::MAX_SAFE_DURATION);
    base.checked_add(bounded).unwrap_or_else(|| {
        base.checked_add(Duration::from_secs(86_400))
            .unwrap_or(base)
    })
}

/// Compute the per-attempt deadline bounded by `endpoint_deadline`, returning `None` if already expired.
#[inline]
pub(crate) fn compute_attempt_deadline(
    need_inner_timeout: bool,
    backend_timeout: Duration,
    endpoint_deadline: tokio::time::Instant,
) -> Option<tokio::time::Instant> {
    if need_inner_timeout {
        let attempt_start = tokio::time::Instant::now();
        if attempt_start >= endpoint_deadline {
            return None;
        }
        Some(deadline_after(attempt_start, backend_timeout).min(endpoint_deadline))
    } else {
        Some(endpoint_deadline)
    }
}

/// Resolve the upstream target URI and optional host slot / in-flight guard for a single attempt.
#[inline]
pub(crate) fn resolve_attempt_uri(
    backend: &CompiledBackend,
    start_host_idx: usize,
    attempt: u32,
    req_path: &str,
    params: &[(&str, &str)],
    filtered_query: Option<&str>,
    prev_host_slot: Option<&HostSlot>,
) -> Result<ResolvedTarget, BackendCallError> {
    backend
        .resolve_uri_with_slot(
            start_host_idx,
            attempt,
            req_path,
            params,
            filtered_query,
            prev_host_slot,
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
        })
}

/// Start an OpenTelemetry client span for an upstream attempt and inject trace propagation headers.
#[inline]
pub(crate) fn start_upstream_span(
    tracing_enabled: bool,
    method: &Method,
    upstream_req: &mut Request<UpstreamBody>,
    attempt: u32,
) -> Option<tracing::Span> {
    if !tracing_enabled {
        return None;
    }
    let authority = upstream_req
        .uri()
        .authority()
        .map(|a| a.as_str())
        .unwrap_or("");
    let span = build_upstream_attempt_span(method, authority, attempt);
    crate::telemetry::inject_span_context(&span, upstream_req.headers_mut());
    Some(span)
}

/// Start an OpenTelemetry client span for a `fast_http1` upstream attempt and extract W3C
/// `traceparent`/`tracestate` headers directly without allocating an intermediate `HeaderMap`.
#[inline]
pub(crate) fn start_fast_upstream_span(
    tracing_enabled: bool,
    method: &Method,
    authority: &str,
    attempt: u32,
) -> Option<(tracing::Span, crate::telemetry::TraceHeaders)> {
    if !tracing_enabled {
        return None;
    }
    let span = build_upstream_attempt_span(method, authority, attempt);
    let trace_headers = crate::telemetry::extract_span_trace_headers(&span);
    Some((span, trace_headers))
}

#[inline]
fn build_upstream_attempt_span(method: &Method, authority: &str, attempt: u32) -> tracing::Span {
    // Strip any `userinfo@` from authority before recording in OpenTelemetry spans.
    let server_addr = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let safe_method = crate::proxy::l7::otel_normalized_method(method);
    let span_name = format!("upstream {safe_method}");
    tracing::info_span!(
        "upstream_attempt",
        otel.name = %span_name,
        otel.kind = "client",
        server.address = server_addr,
        retry.attempt = attempt as i64,
        outcome = tracing::field::Empty,
        http.response.status_code = tracing::field::Empty,
    )
}

/// Execute a single upstream HTTP request, optionally bounded by `attempt_deadline`.
#[inline]
pub(crate) async fn send_upstream_request(
    client: &UpstreamClient,
    upstream_req: Request<UpstreamBody>,
    need_inner_timeout: bool,
    attempt_deadline: tokio::time::Instant,
) -> Result<hyper::Response<Incoming>, (StatusCode, String)> {
    if need_inner_timeout {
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
    }
}

/// Decide whether another retry attempt is allowed within `endpoint_deadline` and `retry_budget`,
/// updating `backend_retries` / `retry_budget_exhausted` metrics and returning the sleep delay.
#[inline]
pub(crate) fn try_acquire_retry_delay(
    backend: &CompiledBackend,
    metrics: &Metrics,
    attempt: u32,
    max_attempts: u32,
    endpoint_deadline: tokio::time::Instant,
) -> Option<Duration> {
    if attempt + 1 >= max_attempts {
        return None;
    }
    let delay = crate::proxy::l7::retry_delay_within_deadline(
        backend.retry_backoff,
        attempt + 1,
        endpoint_deadline,
    )?;
    if backend
        .retry_budget
        .as_ref()
        .is_none_or(|rb| rb.try_acquire_retry())
    {
        metrics.backend_retries.fetch_add(1, Ordering::Relaxed);
        Some(delay)
    } else {
        metrics
            .retry_budget_exhausted
            .fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// Record passive health, error counter, and circuit-breaker outcome for a completed HTTP status.
#[inline]
pub(crate) fn record_backend_status_outcome(
    backend: &CompiledBackend,
    metrics: &Metrics,
    host_slot: Option<&HostSlot>,
    cb_permit: &mut Option<CircuitPermit<'_>>,
    is_server_error: bool,
) {
    if is_server_error {
        metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
        backend.record_passive_outcome(host_slot, true);
        if let Some(permit) = cb_permit.take() {
            permit.record_failure();
        }
    } else {
        backend.record_passive_outcome(host_slot, false);
        if let Some(permit) = cb_permit.take() {
            permit.record_success();
        }
    }
}

/// Settle a remaining circuit breaker permit after all retry attempts are exhausted.
#[inline]
pub(crate) fn settle_cb_on_exhaustion(
    mut cb_permit: Option<CircuitPermit<'_>>,
    last_err: Option<BackendCallError>,
) -> BackendCallError {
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

    last_err.unwrap_or_else(|| BackendCallError {
        status: StatusCode::BAD_GATEWAY,
        message: "upstream request failed".into(),
    })
}

/// Zero-copy fast path for single-frame bodies; falls back to bounded `Vec<u8>` for multi-frame bodies.
pub(crate) async fn read_limited_body_mapped<B, E>(
    mut body: B,
    max_bytes: usize,
    on_too_large: impl FnOnce() -> E,
    mut on_io: impl FnMut(B::Error) -> E,
) -> Result<Bytes, E>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let mut first: Option<Bytes> = None;
    let mut collected: Option<Vec<u8>> = None;

    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(&mut on_io)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }

        if let Some(buf) = &mut collected {
            if data.len() > max_bytes.saturating_sub(buf.len()) {
                return Err(on_too_large());
            }
            buf.extend_from_slice(&data);
        } else if let Some(prev) = first.take() {
            if data.len() > max_bytes.saturating_sub(prev.len()) {
                return Err(on_too_large());
            }
            // Cap pre-allocation from untrusted Content-Length hints to prevent memory amplification DoS.
            const MAX_BODY_PREALLOC_BYTES: usize = 64 * 1024;
            let hint_cap = usize::try_from(body.size_hint().lower())
                .unwrap_or(usize::MAX)
                .min(max_bytes)
                .min(MAX_BODY_PREALLOC_BYTES);
            let mut buf = Vec::with_capacity((prev.len() + data.len()).max(hint_cap));
            buf.extend_from_slice(&prev);
            buf.extend_from_slice(&data);
            collected = Some(buf);
        } else {
            if data.len() > max_bytes {
                return Err(on_too_large());
            }
            first = Some(data);
        }
    }

    if let Some(buf) = collected {
        Ok(Bytes::from(buf))
    } else if let Some(single) = first {
        Ok(single)
    } else {
        Ok(Bytes::new())
    }
}
