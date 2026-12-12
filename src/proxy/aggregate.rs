use crate::config::compiled::{
    CompiledBackend, CompiledEndpoint, CompiledMapping, FieldTree, HostOverride, ResolveUriError,
};
use crate::config::ErrorStrategy;
use crate::metrics::Metrics;
use crate::proxy::client::{
    is_forwarding_header, is_hop_by_hop_header, parse_connection_headers, UpstreamBody,
    UpstreamClient,
};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Map, Value};
use std::sync::atomic::Ordering;

pub struct AggregatedResponse {
    pub status: StatusCode,
    pub body: Bytes,
    pub upstream_cacheable: bool,
}

#[derive(Debug)]
pub struct BackendCallError {
    pub status: StatusCode,
    pub message: String,
}

#[derive(Debug)]
pub enum BodyReadError {
    TooLarge,
    Io(String),
}

impl BodyReadError {
    pub fn into_call_error(self) -> BackendCallError {
        match self {
            Self::TooLarge => BackendCallError {
                status: StatusCode::BAD_GATEWAY,
                message: "upstream response exceeded max_body_bytes".into(),
            },
            Self::Io(msg) => BackendCallError {
                status: StatusCode::BAD_GATEWAY,
                message: msg,
            },
        }
    }
}

type TransformedBackendResult = Result<(StatusCode, Value, usize, HeaderMap), BackendCallError>;

/// Execute all configured backends concurrently (fan-out) and merge JSON payloads.
#[allow(clippy::too_many_arguments)]
pub async fn execute_aggregate(
    client: &UpstreamClient,
    h2_client: &UpstreamClient,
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
    req_body: &Bytes,
    req_id_header: &HeaderName,
    max_body_bytes: usize,
    endpoint_deadline: tokio::time::Instant,
    tracing_enabled: bool,
) -> Result<AggregatedResponse, BackendCallError> {
    // Single-backend fast path: direct `.await` avoids `FuturesUnordered` allocation
    if endpoint.backends.len() == 1 {
        let backend = &endpoint.backends[0];
        let b_client = backend.client.as_deref().unwrap_or(if backend.http2_only {
            h2_client
        } else {
            client
        });
        let needs_transform = backend.needs_json_transform();

        if !needs_transform {
            let res = call_backend_raw(
                b_client,
                metrics,
                endpoint,
                backend,
                req_method,
                req_path,
                req_headers,
                req_authority,
                forwarding_headers,
                propagated_headers,
                params,
                filtered_query,
                req_body,
                max_body_bytes,
                endpoint_deadline,
                tracing_enabled,
            )
            .await;

            return match res {
                Ok((status, body, upstream_hdrs)) => Ok(AggregatedResponse {
                    status,
                    body: if body.is_empty() {
                        Bytes::from_static(b"{}")
                    } else {
                        body
                    },
                    upstream_cacheable: crate::proxy::is_response_cacheable_for_endpoint(
                        &upstream_hdrs,
                        endpoint,
                        req_id_header,
                        req_headers,
                    ),
                }),
                Err(err) => {
                    if let Some(fb) = &backend.fallback {
                        let bytes = encode_json_presized(fb, 256)?;
                        return Ok(AggregatedResponse {
                            status: StatusCode::OK,
                            body: bytes,
                            upstream_cacheable: false,
                        });
                    }
                    if backend.on_error == ErrorStrategy::Ignore {
                        return Ok(AggregatedResponse {
                            status: StatusCode::OK,
                            body: Bytes::from_static(b"{}"),
                            upstream_cacheable: false,
                        });
                    }
                    Err(err)
                }
            };
        }

        let res = call_and_transform_backend(
            b_client,
            metrics,
            endpoint,
            backend,
            req_method,
            req_path,
            req_headers,
            req_authority,
            forwarding_headers,
            propagated_headers,
            params,
            filtered_query,
            req_body,
            max_body_bytes,
            endpoint_deadline,
            tracing_enabled,
        )
        .await;

        return match res {
            Ok((status, val, raw_len, upstream_hdrs)) => {
                let final_val = wrap_group(val, backend.group.as_deref());
                let body = encode_json_presized(&final_val, raw_len)?;
                Ok(AggregatedResponse {
                    status,
                    body,
                    upstream_cacheable: crate::proxy::is_response_cacheable_for_endpoint(
                        &upstream_hdrs,
                        endpoint,
                        req_id_header,
                        req_headers,
                    ),
                })
            }
            Err(err) => {
                if let Some(fb) = &backend.fallback {
                    let final_val = wrap_group(fb.clone(), backend.group.as_deref());
                    let body = encode_json_presized(&final_val, 256)?;
                    return Ok(AggregatedResponse {
                        status: StatusCode::OK,
                        body,
                        upstream_cacheable: false,
                    });
                }
                if backend.on_error == ErrorStrategy::Ignore {
                    return Ok(AggregatedResponse {
                        status: StatusCode::OK,
                        body: Bytes::from_static(b"{}"),
                        upstream_cacheable: false,
                    });
                }
                Err(err)
            }
        };
    }

    // Fast 2-backend stack-allocated fan-out preserving fatal-error short-circuiting
    // without FuturesUnordered heap nodes or Vec slot allocation.
    if endpoint.backends.len() == 2 {
        let b0 = &endpoint.backends[0];
        let b1 = &endpoint.backends[1];
        let c0 = b0
            .client
            .as_deref()
            .unwrap_or(if b0.http2_only { h2_client } else { client });
        let c1 = b1
            .client
            .as_deref()
            .unwrap_or(if b1.http2_only { h2_client } else { client });

        let f0 = call_and_transform_backend(
            c0,
            metrics,
            endpoint,
            b0,
            req_method,
            req_path,
            req_headers,
            req_authority,
            forwarding_headers,
            propagated_headers,
            params,
            filtered_query,
            req_body,
            max_body_bytes,
            endpoint_deadline,
            tracing_enabled,
        );
        let f1 = call_and_transform_backend(
            c1,
            metrics,
            endpoint,
            b1,
            req_method,
            req_path,
            req_headers,
            req_authority,
            forwarding_headers,
            propagated_headers,
            params,
            filtered_query,
            req_body,
            max_body_bytes,
            endpoint_deadline,
            tracing_enabled,
        );
        tokio::pin!(f0);
        tokio::pin!(f1);

        let (r0, r1) = tokio::select! {
            r0 = &mut f0 => {
                if let Err(err) = r0 {
                    if b0.fallback.is_none() && b0.on_error == ErrorStrategy::Fail {
                        // Short-circuit immediately; dropping `f1` cancels sibling backend call.
                        return Err(err);
                    }
                    (Err(err), f1.await)
                } else {
                    (r0, f1.await)
                }
            }
            r1 = &mut f1 => {
                if let Err(err) = r1 {
                    if b1.fallback.is_none() && b1.on_error == ErrorStrategy::Fail {
                        // Short-circuit immediately; dropping `f0` cancels sibling backend call.
                        return Err(err);
                    }
                    (f0.await, Err(err))
                } else {
                    (f0.await, r1)
                }
            }
        };

        let mut merged = Map::with_capacity(8);
        let mut estimated_bytes = 64usize;
        let mut all_cacheable = true;

        for (backend, res) in [(b0, r0), (b1, r1)] {
            match res {
                Ok((_status, val, raw_len, upstream_hdrs)) => {
                    estimated_bytes = estimated_bytes.saturating_add(raw_len);
                    if !crate::proxy::is_response_cacheable_for_endpoint(
                        &upstream_hdrs,
                        endpoint,
                        req_id_header,
                        req_headers,
                    ) {
                        all_cacheable = false;
                    }
                    merge_value(&mut merged, val, backend.group.as_deref());
                }
                Err(err) => {
                    all_cacheable = false;
                    if let Some(fb) = &backend.fallback {
                        merge_value(&mut merged, fb.clone(), backend.group.as_deref());
                    } else if backend.on_error == ErrorStrategy::Fail {
                        return Err(err);
                    }
                }
            }
        }

        let body = encode_json_presized(&Value::Object(merged), estimated_bytes)?;
        return Ok(AggregatedResponse {
            status: StatusCode::OK,
            body,
            upstream_cacheable: all_cacheable,
        });
    }

    // Multi-backend parallel fan-out (3+ backends) with short-circuit on fatal backend errors
    let backend_count = endpoint.backends.len();
    let mut in_flight: FuturesUnordered<_> = endpoint
        .backends
        .iter()
        .enumerate()
        .map(|(idx, backend)| async move {
            let b_client = backend.client.as_deref().unwrap_or(if backend.http2_only {
                h2_client
            } else {
                client
            });
            let res = call_and_transform_backend(
                b_client,
                metrics,
                endpoint,
                backend,
                req_method,
                req_path,
                req_headers,
                req_authority,
                forwarding_headers,
                propagated_headers,
                params,
                filtered_query,
                req_body,
                max_body_bytes,
                endpoint_deadline,
                tracing_enabled,
            )
            .await;
            (idx, res)
        })
        .collect();

    let mut slots: Vec<Option<TransformedBackendResult>> =
        (0..backend_count).map(|_| None).collect();

    while let Some((idx, result)) = in_flight.next().await {
        if let Err(err) = result {
            let backend = &endpoint.backends[idx];
            if backend.fallback.is_none() && backend.on_error == ErrorStrategy::Fail {
                // Short-circuit immediately; dropping `in_flight` cancels sibling backend calls.
                return Err(err);
            }
            slots[idx] = Some(Err(err));
        } else {
            slots[idx] = Some(result);
        }
    }

    let mut merged = Map::with_capacity(backend_count * 4);
    let mut estimated_bytes = 64usize;
    let mut all_cacheable = true;

    for (backend, slot) in endpoint.backends.iter().zip(slots) {
        match slot.expect("all backends completed") {
            Ok((_status, val, raw_len, upstream_hdrs)) => {
                estimated_bytes = estimated_bytes.saturating_add(raw_len);
                if !crate::proxy::is_response_cacheable_for_endpoint(
                    &upstream_hdrs,
                    endpoint,
                    req_id_header,
                    req_headers,
                ) {
                    all_cacheable = false;
                }
                merge_value(&mut merged, val, backend.group.as_deref());
            }
            Err(err) => {
                all_cacheable = false;
                if let Some(fb) = &backend.fallback {
                    merge_value(&mut merged, fb.clone(), backend.group.as_deref());
                } else if backend.on_error == ErrorStrategy::Fail {
                    return Err(err);
                }
            }
        }
    }

    let body = encode_json_presized(&Value::Object(merged), estimated_bytes)?;
    Ok(AggregatedResponse {
        status: StatusCode::OK,
        body,
        upstream_cacheable: all_cacheable,
    })
}

#[inline]
fn encode_json_presized(val: &Value, cap_hint: usize) -> Result<Bytes, BackendCallError> {
    let mut buf = Vec::with_capacity(cap_hint.clamp(128, 1024 * 1024));
    serde_json::to_writer(&mut buf, val).map_err(|e| BackendCallError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        message: format!("failed to serialize JSON: {e}"),
    })?;
    Ok(Bytes::from(buf))
}

#[inline]
fn wrap_group(val: Value, group: Option<&str>) -> Value {
    if let Some(g) = group {
        let mut root = Map::with_capacity(1);
        root.insert(g.to_string(), val);
        Value::Object(root)
    } else {
        val
    }
}

#[inline]
fn merge_value(merged: &mut Map<String, Value>, val: Value, group: Option<&str>) {
    if let Some(g) = group {
        merged.insert(g.to_string(), val);
    } else if let Value::Object(obj) = val {
        for (k, v) in obj {
            merged.insert(k, v);
        }
    } else {
        merged.insert("collection".to_string(), val);
    }
}

#[allow(clippy::too_many_arguments)]
async fn call_and_transform_backend(
    client: &UpstreamClient,
    metrics: &Metrics,
    endpoint: &CompiledEndpoint,
    backend: &CompiledBackend,
    req_method: &Method,
    req_path: &str,
    req_headers: &HeaderMap,
    req_authority: Option<&http::uri::Authority>,
    forwarding_headers: &[(HeaderName, HeaderValue)],
    propagated_headers: &[(HeaderName, HeaderValue)],
    params: &[(&str, &str)],
    filtered_query: Option<&str>,
    req_body: &Bytes,
    max_body_bytes: usize,
    endpoint_deadline: tokio::time::Instant,
    tracing_enabled: bool,
) -> Result<(StatusCode, Value, usize, HeaderMap), BackendCallError> {
    let (status, body_bytes, upstream_hdrs) = call_backend_raw(
        client,
        metrics,
        endpoint,
        backend,
        req_method,
        req_path,
        req_headers,
        req_authority,
        forwarding_headers,
        propagated_headers,
        params,
        filtered_query,
        req_body,
        max_body_bytes,
        endpoint_deadline,
        tracing_enabled,
    )
    .await?;

    let raw_len = body_bytes.len();
    let json_val: Value = if body_bytes.is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_slice(&body_bytes).map_err(|e| BackendCallError {
            status: StatusCode::BAD_GATEWAY,
            message: format!("upstream returned invalid JSON: {e}"),
        })?
    };

    let transformed = transform_value(json_val, backend);
    Ok((status, transformed, raw_len, upstream_hdrs))
}

#[allow(clippy::too_many_arguments)]
async fn call_backend_raw(
    client: &UpstreamClient,
    metrics: &Metrics,
    endpoint: &CompiledEndpoint,
    backend: &CompiledBackend,
    req_method: &Method,
    req_path: &str,
    req_headers: &HeaderMap,
    req_authority: Option<&http::uri::Authority>,
    forwarding_headers: &[(HeaderName, HeaderValue)],
    propagated_headers: &[(HeaderName, HeaderValue)],
    params: &[(&str, &str)],
    filtered_query: Option<&str>,
    req_body: &Bytes,
    max_body_bytes: usize,
    endpoint_deadline: tokio::time::Instant,
    tracing_enabled: bool,
) -> Result<(StatusCode, Bytes, HeaderMap), BackendCallError> {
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

    let method = backend.method_override.as_ref().unwrap_or(req_method);

    let start_host_idx = backend.next_host_index();
    let max_attempts = if backend.can_retry_method(method) {
        backend.retries + 1
    } else {
        1
    };
    // Skip redundant inner timers only when outer endpoint_deadline enforces the exact same bound
    // and no breaker, outlier pool, retry, fallback, or on_error=ignore needs inner timeout capture.
    let need_inner_timeout = backend.circuit_breaker.is_some()
        || backend.health_pool.is_some()
        || max_attempts > 1
        || backend.timeout < endpoint.timeout
        || backend.fallback.is_some()
        || backend.on_error == ErrorStrategy::Ignore;
    let scan_req_headers = !endpoint.input_headers.is_none();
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

        let mut upstream_req = Request::new(UpstreamBody::full(req_body.clone()));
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
                // In JSON aggregation mode, never forward client Accept-Encoding upstream
                // so backends always return uncompressed JSON that Axle can parse/transform.
                if !is_hop_by_hop_header(lower)
                    && !is_forwarding_header(lower)
                    && lower != "accept-encoding"
                    && !conn_nominated.iter().any(|h| h == name)
                    && endpoint.input_headers.allows(name)
                    && !backend.removes_request_header(name)
                {
                    out_hdrs.append(name.clone(), value.clone());
                }
            }
        }

        if !req_body.is_empty() && !backend.removes_request_header(&CONTENT_TYPE) {
            if let Some(ct) = req_headers.get(CONTENT_TYPE) {
                out_hdrs.insert(CONTENT_TYPE, ct.clone());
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

        let resp = match resp_res {
            Ok(r) => r,
            Err((status, message)) => {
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
                backend
                    .metrics
                    .record(call_start.elapsed().as_micros() as u64);
                metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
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
        if let Some(span) = &attempt_span {
            span.record("http.response.status_code", status.as_u16() as i64);
        }

        if backend.should_retry_status(status) {
            if let Some(span) = &attempt_span {
                span.record(
                    "outcome",
                    if status.is_server_error() {
                        "server_error"
                    } else {
                        "client_error"
                    },
                );
            }
            backend
                .metrics
                .record(call_start.elapsed().as_micros() as u64);
            if status.is_server_error() {
                metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                backend.record_passive_outcome(host_slot.as_deref(), true);
            } else {
                backend.record_passive_outcome(host_slot.as_deref(), false);
            }
            let err_status = if status.is_server_error() {
                StatusCode::BAD_GATEWAY
            } else {
                status
            };
            let call_err = BackendCallError {
                status: err_status,
                message: format!("upstream returned status {}", status.as_u16()),
            };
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
                        last_err = Some(call_err);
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
            if !status.is_server_error() {
                if let Some(permit) = cb_permit.take() {
                    permit.record_success();
                }
                return Err(call_err);
            }
            last_err = Some(call_err);
            break;
        }

        if status.is_server_error() {
            // Non-retryable 5xx (e.g. 501 Not Implemented / 505 or excluded by retry_on_status)
            if let Some(span) = &attempt_span {
                span.record("outcome", "server_error");
            }
            backend
                .metrics
                .record(call_start.elapsed().as_micros() as u64);
            metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
            backend.record_passive_outcome(host_slot.as_deref(), true);
            if let Some(permit) = cb_permit.take() {
                permit.record_failure();
            }
            return Err(BackendCallError {
                status: StatusCode::BAD_GATEWAY,
                message: format!("upstream returned status {}", status.as_u16()),
            });
        }

        if !status.is_success() {
            if let Some(span) = &attempt_span {
                span.record("outcome", "client_error");
            }
            backend
                .metrics
                .record(call_start.elapsed().as_micros() as u64);
            backend.record_passive_outcome(host_slot.as_deref(), false);
            if let Some(permit) = cb_permit.take() {
                permit.record_success();
            }
            return Err(BackendCallError {
                status,
                message: format!("upstream returned status {}", status.as_u16()),
            });
        }

        let (resp_parts, resp_body) = resp.into_parts();
        let raw_body_res = if need_inner_timeout {
            match tokio::time::timeout_at(
                attempt_deadline,
                read_limited_body(resp_body, max_body_bytes),
            )
            .await
            {
                Ok(r) => Ok(r),
                Err(_) => Err(()),
            }
        } else {
            Ok(read_limited_body(resp_body, max_body_bytes).await)
        };
        let body_res = match raw_body_res {
            Ok(Ok(b)) => Ok(b),
            Ok(Err(BodyReadError::TooLarge)) => {
                // Local max_body_bytes limit is not an upstream outage: do not retry or trip breaker.
                backend.record_passive_outcome(host_slot.as_deref(), false);
                if let Some(permit) = cb_permit.take() {
                    permit.disarm_non_failure();
                }
                return Err(BodyReadError::TooLarge.into_call_error());
            }
            Ok(Err(err @ BodyReadError::Io(_))) => Err(err.into_call_error()),
            Err(()) => Err(BackendCallError {
                status: StatusCode::GATEWAY_TIMEOUT,
                message: "upstream body read timed out".into(),
            }),
        };

        let body_bytes = match body_res {
            Ok(b) => {
                if let Some(span) = &attempt_span {
                    span.record("outcome", "ok");
                }
                backend
                    .metrics
                    .record(call_start.elapsed().as_micros() as u64);
                b
            }
            Err(err) => {
                if let Some(span) = &attempt_span {
                    span.record(
                        "outcome",
                        if err.status == StatusCode::GATEWAY_TIMEOUT {
                            "timeout"
                        } else {
                            "error"
                        },
                    );
                }
                backend
                    .metrics
                    .record(call_start.elapsed().as_micros() as u64);
                metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                backend.record_passive_outcome(host_slot.as_deref(), true);
                last_err = Some(err);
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

        backend.record_passive_outcome(host_slot.as_deref(), false);
        if let Some(permit) = cb_permit.take() {
            permit.record_success();
        }
        return Ok((status, body_bytes, resp_parts.headers));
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

/// Zero-copy fast path for single-frame bodies; falls back to bounded `Vec<u8>` for multi-frame bodies.
pub async fn read_limited_body<B>(mut body: B, max_bytes: usize) -> Result<Bytes, BodyReadError>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let mut first: Option<Bytes> = None;
    let mut collected: Option<Vec<u8>> = None;

    while let Some(frame) = body.frame().await {
        let frame =
            frame.map_err(|e| BodyReadError::Io(format!("error reading upstream body: {e}")))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }

        if let Some(buf) = &mut collected {
            if buf.len() + data.len() > max_bytes {
                return Err(BodyReadError::TooLarge);
            }
            buf.extend_from_slice(&data);
        } else if let Some(prev) = first.take() {
            if prev.len() + data.len() > max_bytes {
                return Err(BodyReadError::TooLarge);
            }
            // Cap pre-allocation from untrusted Content-Length hints to prevent memory amplification DoS.
            const MAX_BODY_PREALLOC_BYTES: usize = 64 * 1024;
            let hint_cap = (body.size_hint().lower() as usize)
                .min(max_bytes)
                .min(MAX_BODY_PREALLOC_BYTES);
            let mut buf = Vec::with_capacity((prev.len() + data.len()).max(hint_cap));
            buf.extend_from_slice(&prev);
            buf.extend_from_slice(&data);
            collected = Some(buf);
        } else {
            if data.len() > max_bytes {
                return Err(BodyReadError::TooLarge);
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

/// Apply response transformations: target extraction -> is_collection -> allow/deny -> mapping.
fn transform_value(mut val: Value, backend: &CompiledBackend) -> Value {
    // 1. Target extraction (dot-separated nested path)
    if !backend.target_path.is_empty() {
        for key in &backend.target_path {
            match val {
                Value::Object(mut map) => {
                    val = map.remove(key).unwrap_or(Value::Null);
                }
                _ => {
                    val = Value::Null;
                    break;
                }
            }
        }
    }

    // 2. Wrap array if is_collection is enabled
    if backend.is_collection && val.is_array() {
        let mut wrapper = Map::with_capacity(1);
        wrapper.insert("collection".to_string(), val);
        val = Value::Object(wrapper);
    }

    // 3. Field filtering (allow / deny) & renaming/moving (mapping) on JSON objects (supports dot-notation)
    if let Value::Object(mut map) = val {
        if let Some(allow_tree) = &backend.allow {
            apply_allow(&mut map, allow_tree);
        } else if let Some(deny_tree) = &backend.deny {
            apply_deny(&mut map, deny_tree);
        }

        if !backend.mapping.is_empty() {
            apply_mapping(&mut map, &backend.mapping);
        }

        Value::Object(map)
    } else {
        val
    }
}

fn apply_allow(map: &mut Map<String, Value>, tree: &FieldTree) {
    if tree.whole {
        return;
    }
    map.retain(|k, _| tree.children.contains_key(k));
    for (k, v) in map.iter_mut() {
        if let Some(child_tree) = tree.children.get(k) {
            if !child_tree.whole {
                apply_allow_value(v, child_tree);
            }
        }
    }
}

fn apply_allow_value(val: &mut Value, tree: &FieldTree) {
    match val {
        Value::Object(sub_map) => apply_allow(sub_map, tree),
        Value::Array(items) => {
            for item in items.iter_mut() {
                apply_allow_value(item, tree);
            }
        }
        _ => {}
    }
}

fn apply_deny(map: &mut Map<String, Value>, tree: &FieldTree) {
    for (k, child_tree) in &tree.children {
        if child_tree.whole {
            map.remove(k);
        } else if let Some(v) = map.get_mut(k) {
            apply_deny_value(v, child_tree);
        }
    }
}

fn apply_deny_value(val: &mut Value, tree: &FieldTree) {
    match val {
        Value::Object(sub_map) => apply_deny(sub_map, tree),
        Value::Array(items) => {
            for item in items.iter_mut() {
                apply_deny_value(item, tree);
            }
        }
        _ => {}
    }
}

fn apply_mapping(map: &mut Map<String, Value>, mappings: &[CompiledMapping]) {
    for m in mappings {
        if m.from.len() == 1 && m.to.len() == 1 {
            if let Some(v) = map.remove(&m.from[0]) {
                map.insert(m.to[0].clone(), v);
            }
        } else if let Some(v) = remove_nested(map, &m.from) {
            insert_nested(map, &m.to, v);
        }
    }
}

/// Remove a value at a dot-separated path, pruning intermediate objects that become empty.
fn remove_nested(map: &mut Map<String, Value>, path: &[String]) -> Option<Value> {
    let (head, tail) = path.split_first()?;
    if tail.is_empty() {
        return map.remove(head);
    }

    let (removed, became_empty) = match map.get_mut(head) {
        Some(Value::Object(sub)) => {
            let val = remove_nested(sub, tail);
            (val, sub.is_empty())
        }
        _ => return None,
    };

    if removed.is_some() && became_empty {
        map.remove(head);
    }
    removed
}

/// Insert a value at a dot-separated path, creating intermediate JSON objects as needed.
fn insert_nested(map: &mut Map<String, Value>, path: &[String], val: Value) {
    let Some((head, tail)) = path.split_first() else {
        return;
    };
    if tail.is_empty() {
        map.insert(head.clone(), val);
        return;
    }

    let entry = map
        .entry(head.clone())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    if let Value::Object(sub) = entry {
        insert_nested(sub, tail, val);
    }
}
