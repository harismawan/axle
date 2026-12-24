use super::{full_body, json_response, GatewayState, ProxyBody};
use bytes::Bytes;
use http::header::{HeaderValue, CONTENT_LENGTH, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use std::fmt::Write as _;

use crate::metrics::{escape_prom_label, RouteSeries};

#[inline]
fn json_or_head_response(status: StatusCode, body: Vec<u8>, is_head: bool) -> Response<ProxyBody> {
    if is_head {
        let len = body.len();
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .header(CONTENT_LENGTH, HeaderValue::from(len))
            .body(full_body(Bytes::new()))
            .unwrap()
    } else {
        json_response(status, Bytes::from(body))
    }
}

#[inline]
pub(super) fn try_serve_operational(
    state: &GatewayState,
    method: &Method,
    path: &str,
) -> Option<Response<ProxyBody>> {
    let is_head = *method == Method::HEAD;
    if *method != Method::GET && !is_head {
        return None;
    }
    if state.config.server.health_enabled && path == "/__health" {
        let payload = serde_json::json!({
            "status": "ok",
            "gateway": state.config.name,
            "uptime_seconds": state.metrics.uptime_secs(),
            "in_flight": state.metrics.in_flight_count(),
        });
        let body = serde_json::to_vec(&payload).unwrap_or_else(|_| br#"{"status":"ok"}"#.to_vec());
        return Some(json_or_head_response(StatusCode::OK, body, is_head));
    }
    if state.config.server.health_enabled && path == "/__ready" {
        if state.metrics.is_draining() {
            let payload = serde_json::json!({
                "status": "draining",
                "gateway": state.config.name,
                "in_flight": state.metrics.in_flight_count(),
            });
            let body = serde_json::to_vec(&payload)
                .unwrap_or_else(|_| br#"{"status":"draining"}"#.to_vec());
            return Some(json_or_head_response(
                StatusCode::SERVICE_UNAVAILABLE,
                body,
                is_head,
            ));
        }
        if !state.metrics.is_ready() {
            let payload = serde_json::json!({
                "status": "not_ready",
                "reason": "initializing",
                "gateway": state.config.name,
            });
            let body = serde_json::to_vec(&payload)
                .unwrap_or_else(|_| br#"{"status":"not_ready"}"#.to_vec());
            return Some(json_or_head_response(
                StatusCode::SERVICE_UNAVAILABLE,
                body,
                is_head,
            ));
        }
        let missing_discovery = state.config.all_endpoints().any(|ep| {
            ep.backends.iter().any(|b| {
                b.discovery.is_some()
                    && b.health_pool
                        .as_ref()
                        .is_some_and(|pool| pool.hosts.load().is_empty())
            })
        });
        if missing_discovery {
            let payload = serde_json::json!({
                "status": "not_ready",
                "reason": "no discovered upstream hosts",
                "gateway": state.config.name,
            });
            let body = serde_json::to_vec(&payload)
                .unwrap_or_else(|_| br#"{"status":"not_ready"}"#.to_vec());
            return Some(json_or_head_response(
                StatusCode::SERVICE_UNAVAILABLE,
                body,
                is_head,
            ));
        }
        let payload = serde_json::json!({
            "status": "ready",
            "gateway": state.config.name,
            "uptime_seconds": state.metrics.uptime_secs(),
            "in_flight": state.metrics.in_flight_count(),
        });
        let body =
            serde_json::to_vec(&payload).unwrap_or_else(|_| br#"{"status":"ready"}"#.to_vec());
        return Some(json_or_head_response(StatusCode::OK, body, is_head));
    }
    if !is_head && state.config.server.metrics_enabled && path == "/__metrics" {
        return Some(render_prometheus_response(state));
    }
    None
}

fn render_prometheus_response(state: &GatewayState) -> Response<ProxyBody> {
    let head = state.metrics.render_gateway();
    let mut text = String::new();
    #[cfg(feature = "pangolin")]
    let acme_certs = state
        .acme_manager
        .as_ref()
        .map(|mgr| mgr.active_certs_metadata());
    append_operational_metrics(
        state,
        &mut text,
        #[cfg(feature = "pangolin")]
        acme_certs.as_deref(),
    );
    if state.cluster.is_some() {
        state.metrics.append_cluster_prometheus(&mut text);
    }
    #[cfg(feature = "pangolin")]
    if state.metrics.has_traefik_metrics() {
        state
            .metrics
            .append_traefik_prometheus(&mut text, acme_certs.as_deref().unwrap_or(&[]));
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )
        .body(ProxyBody::Metrics(Box::new(MetricsBody {
            head: Some(head),
            routes: state.metrics.route_series(),
            tail: Some(text),
        })))
        .unwrap()
}

/// A scrape, of which only a small part is in memory, however many routes there are.
pub struct MetricsBody {
    head: Option<String>,
    routes: RouteSeries,
    tail: Option<String>,
}

impl MetricsBody {
    pub(super) fn next_part(&mut self) -> Option<Bytes> {
        let head = self.head.take();
        let part = head.or_else(|| self.routes.next());
        part.or_else(|| self.tail.take()).map(Bytes::from)
    }
}

/// Traefik-compatible `/ping` response: `200 OK` ("OK") normally, `503 Service Unavailable`
/// while draining for graceful shutdown.
pub(super) fn ping_response(state: &GatewayState, is_head: bool) -> Response<ProxyBody> {
    let (status, text): (StatusCode, &'static [u8]) = if state.metrics.is_draining() {
        (StatusCode::SERVICE_UNAVAILABLE, b"Service Unavailable")
    } else {
        (StatusCode::OK, b"OK")
    };
    let len = text.len();
    let body = if is_head {
        Bytes::new()
    } else {
        Bytes::from_static(text)
    };
    let mut builder = Response::builder().status(status).header(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if is_head {
        builder = builder.header(CONTENT_LENGTH, HeaderValue::from(len));
    }
    builder.body(full_body(body)).unwrap()
}

fn try_serve_ping(
    state: &GatewayState,
    method: &Method,
    path: &str,
) -> Option<Response<ProxyBody>> {
    if path != "/ping" {
        return None;
    }
    if *method == Method::GET || *method == Method::HEAD {
        return Some(ping_response(state, *method == Method::HEAD));
    }
    Some(
        Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(http::header::ALLOW, HeaderValue::from_static("GET, HEAD"))
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            )
            .body(full_body(Bytes::from_static(b"Method Not Allowed")))
            .unwrap(),
    )
}

fn append_operational_metrics(
    state: &GatewayState,
    out: &mut String,
    #[cfg(feature = "pangolin")] acme_certs: Option<&[(String, Vec<String>, u64)]>,
) {
    out.push_str(
        "# HELP axle_max_connections Configured maximum concurrent client TCP connections.\n",
    );
    out.push_str("# TYPE axle_max_connections gauge\n");
    let _ = writeln!(
        out,
        "axle_max_connections {}",
        state.config.server.max_connections
    );

    let mut host_header_written = false;
    let mut cb_lines = Vec::new();
    let mut cache_bytes_lines = Vec::new();
    let mut cache_entries_lines = Vec::new();

    for ep in state.config.all_endpoints() {
        let ep_label = escape_prom_label(&ep.metrics_key);

        if let Some(cache) = &ep.cache {
            cache_bytes_lines.push((ep_label.clone(), cache.current_bytes()));
            cache_entries_lines.push((ep_label.clone(), cache.len()));
        }

        let indexed_backends = ep
            .backends
            .iter()
            .enumerate()
            .map(|(i, b)| (crate::metrics::BackendSlot::Primary(i).prom_label(), b))
            .chain(
                ep.fallback_backends
                    .iter()
                    .enumerate()
                    .map(|(i, b)| (crate::metrics::BackendSlot::Fallback(i).prom_label(), b)),
            )
            .chain(ep.mirror.as_ref().map(|m| {
                (
                    crate::metrics::BackendSlot::Mirror.prom_label(),
                    m.backend.as_ref(),
                )
            }))
            .chain(ep.extra_mirrors.iter().enumerate().map(|(i, m)| {
                (
                    crate::metrics::BackendSlot::ExtraMirror(i).prom_label(),
                    m.backend.as_ref(),
                )
            }));

        for (b_label, backend) in indexed_backends {
            if let Some(pool) = &backend.health_pool {
                let snap = pool.metrics_snapshot();
                if !snap.is_empty() {
                    if !host_header_written {
                        out.push_str("# HELP axle_backend_host_healthy Whether a backend upstream host is currently healthy and not ejected (1=healthy, 0=unhealthy/ejected).\n");
                        out.push_str("# TYPE axle_backend_host_healthy gauge\n");
                        host_header_written = true;
                    }
                    for (host, healthy) in snap {
                        let redacted_host = crate::config::redact_url_userinfo(&host);
                        let h_label = escape_prom_label(&redacted_host);
                        let val = if healthy { 1 } else { 0 };
                        let _ = writeln!(
                            out,
                            "axle_backend_host_healthy{{endpoint=\"{ep_label}\",backend=\"{b_label}\",host=\"{h_label}\"}} {val}"
                        );
                    }
                }
            }
            if let Some(cb) = &backend.circuit_breaker {
                cb_lines.push((ep_label.clone(), b_label, cb.state_code()));
            }
        }
    }

    if !cb_lines.is_empty() {
        out.push_str("# HELP axle_circuit_breaker_state Current backend circuit breaker state (0=closed, 1=open, 2=half_open).\n");
        out.push_str("# TYPE axle_circuit_breaker_state gauge\n");
        for (ep_label, b_label, code) in cb_lines {
            let _ = writeln!(
                out,
                "axle_circuit_breaker_state{{endpoint=\"{ep_label}\",backend=\"{b_label}\"}} {code}"
            );
        }
    }

    if !cache_bytes_lines.is_empty() {
        out.push_str(
            "# HELP axle_cache_bytes Current in-memory response cache bytes per endpoint.\n",
        );
        out.push_str("# TYPE axle_cache_bytes gauge\n");
        for (ep_label, bytes) in cache_bytes_lines {
            let _ = writeln!(out, "axle_cache_bytes{{endpoint=\"{ep_label}\"}} {bytes}");
        }
    }

    if !cache_entries_lines.is_empty() {
        out.push_str("# HELP axle_cache_entries Current in-memory response cache entry count per endpoint.\n");
        out.push_str("# TYPE axle_cache_entries gauge\n");
        for (ep_label, count) in cache_entries_lines {
            let _ = writeln!(out, "axle_cache_entries{{endpoint=\"{ep_label}\"}} {count}");
        }
    }

    out.push_str(
        "# HELP axle_cache_total_bytes Current gateway-wide in-memory response cache bytes.\n",
    );
    out.push_str("# TYPE axle_cache_total_bytes gauge\n");
    let _ = writeln!(
        out,
        "axle_cache_total_bytes {}",
        state.config.global_cache_budget.current_bytes()
    );

    out.push_str(
        "# HELP axle_cache_total_max_bytes Configured gateway-wide response cache byte budget.\n",
    );
    out.push_str("# TYPE axle_cache_total_max_bytes gauge\n");
    let _ = writeln!(
        out,
        "axle_cache_total_max_bytes {}",
        state.config.global_cache_budget.max_bytes()
    );

    #[cfg(feature = "pangolin")]
    if let Some(mgr) = &state.acme_manager {
        let (ok, err) = mgr.order_stats();
        let certs = acme_certs.unwrap_or(&[]);
        out.push_str("# HELP axle_acme_orders_total ACME certificate order outcomes.\n");
        out.push_str("# TYPE axle_acme_orders_total counter\n");
        let _ = writeln!(out, "axle_acme_orders_total{{result=\"ok\"}} {ok}");
        let _ = writeln!(out, "axle_acme_orders_total{{result=\"error\"}} {err}");
        out.push_str(
            "# HELP axle_acme_certs_loaded Number of currently active non-expired TLS certificates.\n",
        );
        out.push_str("# TYPE axle_acme_certs_loaded gauge\n");
        let _ = writeln!(out, "axle_acme_certs_loaded {}", certs.len());
        if !certs.is_empty() {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let min_ttl = certs
                .iter()
                .map(|(_, _, not_after)| not_after.saturating_sub(now_secs))
                .min()
                .unwrap_or(0);
            out.push_str("# HELP axle_acme_cert_expiry_min_seconds Minimum remaining TTL in seconds across active loaded TLS certificates.\n");
            out.push_str("# TYPE axle_acme_cert_expiry_min_seconds gauge\n");
            let _ = writeln!(out, "axle_acme_cert_expiry_min_seconds {min_ttl}");
        }
    }
}

/// Request handler for the dedicated admin listener (`server.admin_listen`).
/// Serves built-in operational endpoints (`/__health`, `/__ready`, `/__metrics`, `/ping`),
/// plus optional Pangolin Traefik v3 REST API (`/api/*`) and `/metrics` alias when enabled.
pub async fn handle_admin_request(
    state: &GatewayState,
    req: Request<Incoming>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    let path = req.uri().path();
    if let Some(resp) = try_serve_operational(state, req.method(), path) {
        return Ok(resp);
    }
    if let Some(resp) = try_serve_ping(state, req.method(), path) {
        return Ok(resp);
    }
    #[cfg(feature = "pangolin")]
    {
        if state.metrics.has_traefik_metrics() && *req.method() == Method::GET && path == "/metrics"
        {
            return Ok(render_prometheus_response(state));
        }
        if state.traefik_api_enabled && (path == "/api" || path.starts_with("/api/")) {
            return Ok(crate::pangolin::traefik_api::handle_traefik_api(
                state,
                req.method(),
                req.uri(),
            ));
        }
    }
    Ok(json_response(
        StatusCode::NOT_FOUND,
        Bytes::from_static(br#"{"error":"not found"}"#),
    ))
}

/// Request handler for the dedicated Traefik v3 read-only API listener (`--traefik-api-listen`).
/// Serves `/ping`, `/api/*`, and (when `--traefik-metrics` is enabled) `/metrics` and `/__metrics`.
#[cfg(feature = "pangolin")]
pub async fn handle_traefik_api_request(
    state: &GatewayState,
    req: Request<Incoming>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    let path = req.uri().path();
    if let Some(resp) = try_serve_ping(state, req.method(), path) {
        return Ok(resp);
    }
    if state.metrics.has_traefik_metrics()
        && *req.method() == Method::GET
        && (path == "/metrics" || path == "/__metrics")
    {
        return Ok(render_prometheus_response(state));
    }
    if path == "/api" || path.starts_with("/api/") {
        return Ok(crate::pangolin::traefik_api::handle_traefik_api(
            state,
            req.method(),
            req.uri(),
        ));
    }
    Ok(json_response(
        StatusCode::NOT_FOUND,
        Bytes::from_static(br#"{"error":"not found"}"#),
    ))
}
