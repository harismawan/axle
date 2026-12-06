pub mod aggregate;
pub mod client;
pub mod passthrough;

use crate::config::compiled::{CompiledEndpoint, CompiledGateway};
use crate::config::{ConfigError, GatewayConfig, OutputEncoding};
use crate::metrics::Metrics;
use crate::middleware::compression::CompiledCompression;
use crate::proxy::aggregate::execute_aggregate;
use crate::proxy::client::UpstreamClient;
use crate::proxy::passthrough::{execute_passthrough, is_websocket_upgrade, PassthroughBody};
use crate::router::Router;
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCESS_CONTROL_REQUEST_METHOD, CONTENT_ENCODING,
    CONTENT_TYPE, VARY,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::upgrade::OnUpgrade;
use std::cell::Cell;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;
use tracing::info;
use uuid::Uuid;

/// Zero-allocation response body (avoids `BoxBody` heap allocation & vtable dispatch).
pub enum ProxyBody {
    Full(Full<Bytes>),
    Stream(Incoming),
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(full) => match Pin::new(full).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            Self::Stream(incoming) => Pin::new(incoming).poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(full) => full.is_end_stream(),
            Self::Stream(incoming) => incoming.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(full) => full.size_hint(),
            Self::Stream(incoming) => incoming.size_hint(),
        }
    }
}

#[inline]
pub fn full_body(bytes: Bytes) -> ProxyBody {
    ProxyBody::Full(Full::new(bytes))
}

pub struct GatewayState {
    pub config: CompiledGateway,
    pub router: Router,
    pub client: UpstreamClient,
    pub metrics: Arc<Metrics>,
}

impl GatewayState {
    pub fn from_config(cfg: &GatewayConfig) -> Result<Self, ConfigError> {
        let metrics = Arc::new(Metrics::new());
        Self::from_config_with_metrics(cfg, metrics)
    }

    /// Build a fresh `GatewayState` preserving an existing `Metrics` registry (used for SIGHUP reload).
    pub fn from_config_with_metrics(
        cfg: &GatewayConfig,
        metrics: Arc<Metrics>,
    ) -> Result<Self, ConfigError> {
        let compiled = CompiledGateway::compile(cfg, &metrics)?;
        let router = Router::build(&compiled.endpoints)?;
        let client = client::build_upstream_client(&compiled.server);
        Ok(Self {
            config: compiled,
            router,
            client,
            metrics,
        })
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

struct ThreadReqIdState {
    prefix: [u8; 16],
    counter: Cell<u64>,
}

thread_local! {
    static THREAD_REQ_ID: ThreadReqIdState = {
        let raw = Uuid::new_v4().as_u128() as u64;
        let mut prefix = [0u8; 16];
        for (i, chunk) in prefix.chunks_exact_mut(2).enumerate() {
            let byte = ((raw >> (56 - i * 8)) & 0xff) as usize;
            chunk[0] = HEX_LOWER[byte >> 4];
            chunk[1] = HEX_LOWER[byte & 0x0f];
        }
        ThreadReqIdState {
            prefix,
            counter: Cell::new(1),
        }
    };
}

/// Zero-contention, zero-RNG correlation ID: per-thread 64-bit random prefix + thread-local counter (32 hex chars).
#[inline]
fn generate_request_id_header() -> HeaderValue {
    THREAD_REQ_ID.with(|st| {
        let seq = st.counter.get();
        st.counter.set(seq.wrapping_add(1));

        let mut buf = [0u8; 32];
        buf[..16].copy_from_slice(&st.prefix);
        for i in 0..8 {
            let byte = ((seq >> (56 - i * 8)) & 0xff) as usize;
            buf[16 + i * 2] = HEX_LOWER[byte >> 4];
            buf[16 + i * 2 + 1] = HEX_LOWER[byte & 0x0f];
        }
        // Safe: all 32 bytes are valid ASCII hex digits
        HeaderValue::from_bytes(&buf).unwrap()
    })
}

pub async fn handle_request(
    state: Arc<GatewayState>,
    mut req: Request<Incoming>,
    peer_addr: SocketAddr,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    let start = Instant::now();

    // Built-in operational endpoints (zero allocations on check)
    if *req.method() == Method::GET {
        let p = req.uri().path();
        if state.config.server.health_enabled && p == "/__health" {
            let body = format!(
                r#"{{"status":"ok","gateway":"{}","uptime_seconds":{},"in_flight":{}}}"#,
                state.config.name,
                state.metrics.uptime_secs(),
                state.metrics.in_flight_count()
            );
            return Ok(json_response(StatusCode::OK, Bytes::from(body)));
        }
        if state.config.server.metrics_enabled && p == "/__metrics" {
            let text = state.metrics.render_prometheus();
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
                )
                .body(full_body(Bytes::from(text)))
                .unwrap();
            return Ok(resp);
        }
    }

    state.metrics.inc_request_start();

    // Resolve real client IP honoring trusted_proxies
    let client_ip = state
        .config
        .trusted_proxies
        .resolve_client_ip(peer_addr.ip(), req.headers());

    // Extract or generate correlation Request ID (stack-encoded UUID, no intermediate String)
    let req_id_header = &state.config.request_id_header;
    let request_id_val = match req.headers().get(req_id_header) {
        Some(existing) => existing.clone(),
        None => generate_request_id_header(),
    };

    // Capture WebSocket upgrade handle before decomposing request
    let client_upgrade = if is_websocket_upgrade(req.headers()) {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let (parts, body) = req.into_parts();
    let path = parts.uri.path();

    // Handle CORS preflight honoring per-endpoint CORS overrides (including `cors.disabled: true`)
    if parts.method == Method::OPTIONS {
        let req_method = parts
            .headers
            .get(ACCESS_CONTROL_REQUEST_METHOD)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| Method::from_bytes(s.as_bytes()).ok());
        let preflight_ep = state
            .router
            .find_for_preflight(path, req_method.as_ref());
        let effective_cors = match preflight_ep {
            Some(ep) => ep.cors.as_ref(),
            None => state.config.cors.as_ref(),
        };
        if let Some(cors) = effective_cors {
            let mut resp = Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header(req_id_header, request_id_val.clone())
                .body(full_body(Bytes::new()))
                .unwrap();
            cors.apply_headers(&parts.headers, resp.headers_mut(), true);
            finish_request(
                &state,
                resp.status().as_u16(),
                start,
                preflight_ep.map(Arc::as_ref),
                client_ip,
                &parts.method,
                path,
                &request_id_val,
            );
            return Ok(resp);
        }
    }

    let (mut resp, matched_ep) = dispatch_request(
        &state,
        &parts,
        body,
        client_ip,
        client_upgrade,
        req_id_header,
        &request_id_val,
    )
    .await;

    // Attach correlation ID & effective CORS headers (per-endpoint or global fallback)
    if !resp.headers().contains_key(req_id_header) {
        resp.headers_mut()
            .insert(req_id_header.clone(), request_id_val.clone());
    }
    let effective_cors = match &matched_ep {
        Some(ep) => ep.cors.as_ref(),
        None => match state.router.find_for_preflight(path, None) {
            Some(ep) => ep.cors.as_ref(),
            None => state.config.cors.as_ref(),
        },
    };
    if let Some(cors) = effective_cors {
        cors.apply_headers(&parts.headers, resp.headers_mut(), false);
    }

    finish_request(
        &state,
        resp.status().as_u16(),
        start,
        matched_ep.as_deref(),
        client_ip,
        &parts.method,
        path,
        &request_id_val,
    );
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn finish_request(
    state: &GatewayState,
    status: u16,
    start: Instant,
    endpoint: Option<&CompiledEndpoint>,
    client_ip: IpAddr,
    method: &Method,
    path: &str,
    request_id: &HeaderValue,
) {
    let elapsed_us = start.elapsed().as_micros() as u64;
    state.metrics.dec_in_flight();
    state
        .metrics
        .record_response(status, elapsed_us, endpoint.map(|e| e.metrics.as_ref()));

    let log_enabled = endpoint
        .map(|e| e.access_log)
        .unwrap_or(state.config.server.access_log);
    if log_enabled {
        let rid = request_id.to_str().unwrap_or("-");
        info!(
            request_id = rid,
            client_ip = %client_ip,
            method = %method,
            path = path,
            status = status,
            latency_ms = (elapsed_us as f64) / 1000.0,
            "http_request"
        );
    }
}

async fn dispatch_request(
    state: &GatewayState,
    parts: &http::request::Parts,
    incoming_body: Incoming,
    client_ip: IpAddr,
    client_upgrade: Option<OnUpgrade>,
    req_id_header: &HeaderName,
    request_id_val: &HeaderValue,
) -> (Response<ProxyBody>, Option<Arc<CompiledEndpoint>>) {
    // 1. Route matching (resolved first so per-endpoint rate_limit / auth / cors overrides apply cleanly)
    let path = parts.uri.path();
    let matched = match state.router.find(&parts.method, path) {
        Some(m) => m,
        None => {
            // Apply global rate limit on unmatched routes to protect against 404 floods
            if let Some(rl) = &state.config.global_rate_limit {
                if !rl.check(client_ip) {
                    state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                    return (
                        error_json(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded"),
                        None,
                    );
                }
            }
            let resp = if state.router.path_exists_for_other_method(path) {
                error_json(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
            } else {
                error_json(StatusCode::NOT_FOUND, "endpoint not found")
            };
            return (resp, None);
        }
    };

    let endpoint = matched.endpoint;
    let matched_ep = Some(Arc::clone(endpoint));

    // 2. Effective rate limit (endpoint override, inherited global, or None if disabled)
    if let Some(rl) = &endpoint.rate_limit {
        if !rl.check(client_ip) {
            state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
            return (
                error_json(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded"),
                matched_ep,
            );
        }
    }

    // 3. Effective authentication (endpoint override, inherited global, or None if disabled)
    let mut propagated_headers = if let Some(auth) = &endpoint.auth {
        match auth.authenticate(&parts.headers, &state.client).await {
            Ok(hdrs) => hdrs,
            Err(reason) => {
                state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                return (error_json(StatusCode::UNAUTHORIZED, reason), matched_ep);
            }
        }
    } else {
        Vec::new()
    };

    // Always propagate correlation Request ID to backends (unless already forwarded via input_headers)
    if !endpoint.input_headers.allows(req_id_header) {
        propagated_headers.push((req_id_header.clone(), request_id_val.clone()));
    }

    // 4. Filtered query string & cache key
    let filtered_query = endpoint.input_query_strings.filter_query(parts.uri.query());
    let is_cacheable = endpoint.cache.is_some()
        && client_upgrade.is_none()
        && (parts.method == Method::GET || parts.method == Method::HEAD);

    let cache_key = if is_cacheable {
        let mut key = String::with_capacity(path.len() + 32);
        key.push_str(parts.method.as_str());
        key.push(':');
        key.push_str(path);
        if let Some(q) = &filtered_query {
            key.push('?');
            key.push_str(q);
        }
        Some(key)
    } else {
        None
    };

    // 5. Check stateless in-memory response cache (Arc<CachedResponse> + memoized compressed body)
    if let (Some(cache), Some(key)) = (&endpoint.cache, &cache_key) {
        if let Some(cached) = cache.get(key) {
            state.metrics.inc_cache_hit();
            let mut resp_headers = cached.headers.clone();
            resp_headers.insert(
                HeaderName::from_static("x-axle-cache"),
                HeaderValue::from_static("HIT"),
            );

            let out_bytes = if let Some(comp) = endpoint.compression.as_ref() {
                if let Some(enc) = comp.negotiate(&parts.headers) {
                    if comp.should_compress(cached.body.len(), &resp_headers) {
                        if let Some(compressed) = cached.get_or_compress(comp, enc) {
                            resp_headers.insert(CONTENT_ENCODING, enc.header_value());
                            resp_headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
                            compressed
                        } else {
                            cached.body.clone()
                        }
                    } else {
                        cached.body.clone()
                    }
                } else {
                    cached.body.clone()
                }
            } else {
                cached.body.clone()
            };

            let mut resp = Response::new(full_body(out_bytes));
            *resp.status_mut() = cached.status;
            *resp.headers_mut() = resp_headers;
            return (resp, matched_ep);
        }
        state.metrics.inc_cache_miss();
    }

    // 6. Read incoming body with effective per-endpoint max_body_bytes limit
    // Fast path: skip async frame polling completely for bodyless GET/HEAD requests
    let max_body = endpoint.max_body_bytes;
    let req_body = if client_upgrade.is_some() || incoming_body.is_end_stream() {
        Bytes::new()
    } else {
        match read_incoming_body(incoming_body, max_body).await {
            Ok(b) => b,
            Err(status) => {
                return (
                    error_json(status, "request body too large or unreadable"),
                    matched_ep,
                );
            }
        }
    };

    // 7. Execute backend proxy under endpoint timeout
    enum ExecOutput {
        Buffered {
            status: StatusCode,
            headers: HeaderMap,
            body: Bytes,
        },
        Stream {
            status: StatusCode,
            headers: HeaderMap,
            body: ProxyBody,
        },
    }

    let exec_result = tokio::time::timeout(endpoint.timeout, async {
        match endpoint.output_encoding {
            OutputEncoding::NoOp => {
                let res = execute_passthrough(
                    &state.client,
                    &state.metrics,
                    endpoint,
                    &parts.method,
                    &parts.headers,
                    &propagated_headers,
                    &matched.params,
                    filtered_query.as_deref(),
                    req_body,
                    client_upgrade,
                    is_cacheable,
                    max_body,
                )
                .await?;
                match res.body {
                    PassthroughBody::Buffered(body) => Ok::<_, aggregate::BackendCallError>(
                        ExecOutput::Buffered {
                            status: res.status,
                            headers: res.headers,
                            body,
                        },
                    ),
                    PassthroughBody::Stream(body) => Ok(ExecOutput::Stream {
                        status: res.status,
                        headers: res.headers,
                        body,
                    }),
                }
            }
            OutputEncoding::Json => {
                let res = execute_aggregate(
                    &state.client,
                    &state.metrics,
                    endpoint,
                    &parts.method,
                    &parts.headers,
                    &propagated_headers,
                    &matched.params,
                    filtered_query.as_deref(),
                    &req_body,
                    max_body,
                )
                .await?;
                let mut headers = HeaderMap::with_capacity(endpoint.response_headers.len() + 3);
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                Ok(ExecOutput::Buffered {
                    status: res.status,
                    headers,
                    body: res.body,
                })
            }
        }
    })
    .await;

    let output = match exec_result {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => return (error_json(err.status, &err.message), matched_ep),
        Err(_) => {
            return (
                error_json(StatusCode::GATEWAY_TIMEOUT, "endpoint timeout exceeded"),
                matched_ep,
            )
        }
    };

    match output {
        ExecOutput::Stream {
            status,
            mut headers,
            body,
        } => {
            for (k, v) in &endpoint.response_headers {
                headers.append(k.clone(), v.clone());
            }
            let mut resp = Response::new(body);
            *resp.status_mut() = status;
            *resp.headers_mut() = headers;
            (resp, matched_ep)
        }
        ExecOutput::Buffered {
            status,
            mut headers,
            body,
        } => {
            for (k, v) in &endpoint.response_headers {
                headers.append(k.clone(), v.clone());
            }

            // Store uncompressed response in cache so each client negotiates its own Accept-Encoding
            if let (Some(cache), Some(key)) = (&endpoint.cache, cache_key) {
                if status.is_success() {
                    cache.insert(key, status, headers.clone(), body.clone());
                }
            }

            if is_cacheable {
                headers.insert(
                    HeaderName::from_static("x-axle-cache"),
                    HeaderValue::from_static("MISS"),
                );
            }

            let out_bytes = maybe_compress(
                endpoint.compression.as_ref(),
                &parts.headers,
                &mut headers,
                body,
            );
            let mut resp = Response::new(full_body(out_bytes));
            *resp.status_mut() = status;
            *resp.headers_mut() = headers;
            (resp, matched_ep)
        }
    }
}

#[inline]
fn maybe_compress(
    compression: Option<&CompiledCompression>,
    req_headers: &HeaderMap,
    resp_headers: &mut HeaderMap,
    body: Bytes,
) -> Bytes {
    match compression {
        Some(comp) => comp.compress_body(req_headers, resp_headers, body),
        None => body,
    }
}

async fn read_incoming_body(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Bytes, StatusCode> {
    let mut first: Option<Bytes> = None;
    let mut collected: Option<Vec<u8>> = None;

    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if let Some(buf) = &mut collected {
            if buf.len() + data.len() > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            buf.extend_from_slice(&data);
        } else if let Some(prev) = first.take() {
            if prev.len() + data.len() > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            let mut buf = Vec::with_capacity(prev.len() + data.len());
            buf.extend_from_slice(&prev);
            buf.extend_from_slice(&data);
            collected = Some(buf);
        } else {
            if data.len() > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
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

#[inline]
fn json_response(status: StatusCode, body: Bytes) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(full_body(body))
        .unwrap()
}

#[inline]
fn error_json(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    let payload = serde_json::json!({
        "error": msg,
        "status": status.as_u16()
    });
    let bytes = serde_json::to_vec(&payload)
        .unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
    json_response(status, Bytes::from(bytes))
}
