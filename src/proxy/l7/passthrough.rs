use crate::config::compiled::{CompiledBackend, CompiledEndpoint};
use crate::metrics::Metrics;
use crate::middleware::circuit_breaker::CircuitPermit;
use crate::proxy::l7::aggregate::{read_limited_body, BackendCallError};
use crate::proxy::l7::client::{
    parse_connection_headers, UpstreamBody, UpstreamClient, BODY_ERR_CLIENT_ABORT, BODY_ERR_NONE,
    BODY_ERR_TOO_LARGE,
};
use crate::proxy::l7::fast_http1::{execute_fast_http1_attempt, FastH1Body, FastPoolHandle};
use crate::proxy::l7::fast_http2::{FastHttp2PoolHandle, FastHttp2SendOutcome};
use crate::proxy::l7::upstream::{self, UpstreamHeaderCtx};
use crate::proxy::l7::ws::{
    compute_websocket_accept, generate_websocket_key, spawn_websocket_tunnel,
};
pub use crate::proxy::l7::ws::{
    is_h2_websocket_connect, is_websocket_upgrade, WsTunnelTracker, WsUpgradeMode,
};
use crate::proxy::l7::{full_body, ProxyBody};
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, HOST, TE, UPGRADE};
use http::{Method, Request, StatusCode};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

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

#[inline]
fn strip_hop_by_hop_in_place(headers: &mut HeaderMap, preserve_content_length: bool) {
    const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
    const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
    const TRAILERS: HeaderName = HeaderName::from_static("trailers");

    // Single linear pass classifying present removable headers:
    // - HTTP/2 & gRPC responses typically have 0 removable headers -> 0 hash lookups.
    // - Common non-HEAD responses with only `Content-Length` -> 1 hash lookup instead of 11.
    let mut has_cl = false;
    let mut has_conn = false;
    let mut has_other_hop = false;
    for name in headers.keys() {
        if *name == http::header::CONTENT_LENGTH {
            if !preserve_content_length {
                has_cl = true;
            }
        } else if *name == CONNECTION {
            has_conn = true;
        } else if *name == KEEP_ALIVE
            || *name == PROXY_CONNECTION
            || *name == http::header::PROXY_AUTHENTICATE
            || *name == http::header::PROXY_AUTHORIZATION
            || *name == TE
            || *name == TRAILERS
            || *name == http::header::TRANSFER_ENCODING
            || *name == HOST
            || *name == UPGRADE
        {
            has_other_hop = true;
        }
    }
    if !has_conn && !has_other_hop {
        if has_cl {
            headers.remove(http::header::CONTENT_LENGTH);
        }
        return;
    }

    // Strip headers dynamically nominated in `Connection` before removing `Connection` itself
    if has_conn {
        let nominated = parse_connection_headers(headers);
        for hn in &nominated {
            headers.remove(hn);
        }
        headers.remove(CONNECTION);
    }
    if has_other_hop {
        headers.remove(KEEP_ALIVE);
        headers.remove(PROXY_CONNECTION);
        headers.remove(http::header::PROXY_AUTHENTICATE);
        headers.remove(http::header::PROXY_AUTHORIZATION);
        headers.remove(TE);
        headers.remove(TRAILERS);
        headers.remove(http::header::TRANSFER_ENCODING);
        headers.remove(HOST);
        headers.remove(UPGRADE);
    }
    if has_cl {
        headers.remove(http::header::CONTENT_LENGTH);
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
    fast_http2_pool: Option<&FastHttp2PoolHandle>,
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
        fast_http2_pool,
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
    fast_http2_pool: Option<&FastHttp2PoolHandle>,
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

        let resp_res = if let Some(h2_pool) = fast_http2_pool.filter(|_| {
            backend.http2_only
                && backend.client.is_none()
                && !is_ws
                && upstream_req.uri().scheme_str() == Some("http")
        }) {
            match h2_pool
                .try_send(upstream_req, need_inner_timeout, attempt_deadline)
                .await
            {
                FastHttp2SendOutcome::Handled(res) => res,
                FastHttp2SendOutcome::Fallback(req) => {
                    upstream::send_upstream_request(
                        client,
                        *req,
                        need_inner_timeout,
                        attempt_deadline,
                    )
                    .await
                }
            }
        } else {
            upstream::send_upstream_request(
                client,
                upstream_req,
                need_inner_timeout,
                attempt_deadline,
            )
            .await
        };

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
            if !upstream_ws_h2 && !is_websocket_upgrade(resp.headers()) {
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
            strip_hop_by_hop_in_place(&mut resp_parts.headers, false);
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
                spawn_websocket_tunnel(client_upg, upstream_upgrade, ws_tracker, host_in_flight);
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
        strip_hop_by_hop_in_place(&mut resp_parts.headers, preserve_content_length);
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
            let mut read_err: Option<BackendCallError> = None;
            loop {
                let frame_res = if need_inner_timeout {
                    match tokio::time::timeout_at(attempt_deadline, body_in.frame()).await {
                        Ok(f) => f,
                        Err(_) => {
                            read_err = Some(BackendCallError {
                                status: StatusCode::GATEWAY_TIMEOUT,
                                message: "upstream body read timed out".into(),
                            });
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
                        read_err = Some(BackendCallError {
                            status: StatusCode::BAD_GATEWAY,
                            message: format!("upstream body read failed: {e}"),
                        });
                        break;
                    }
                    None => break,
                }
            }
            if let Some(err) = read_err {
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
