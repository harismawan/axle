use super::{GatewayState, MAX_MIRROR_DRAIN_BYTES};
use crate::config::compiled::{CompiledEndpoint, CompiledMirror};
use crate::proxy::l7::client::{parse_connection_headers, UpstreamBody};
use crate::proxy::l7::upstream::{self, UpstreamHeaderCtx};
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use smallvec::SmallVec;
use std::sync::Arc;
use std::time::Instant;

/// Fire-and-forget bounded shadow request for traffic mirroring (Gateway API `RequestMirror`).
/// Errors and responses are discarded; primary request latency and status are never affected.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_mirror_request(
    state: &GatewayState,
    endpoint: &CompiledEndpoint,
    mirror: Arc<CompiledMirror>,
    permit: tokio::sync::OwnedSemaphorePermit,
    req_method: &Method,
    req_path: &str,
    req_headers: &HeaderMap,
    req_authority: Option<&http::uri::Authority>,
    forwarding_headers: &[(HeaderName, HeaderValue)],
    propagated_headers: &[(HeaderName, HeaderValue)],
    params: &[(&str, &str)],
    filtered_query: Option<&str>,
    req_body: Bytes,
) {
    let backend = &mirror.backend;
    let start_idx = backend.next_host_index();
    let Ok((target_uri, host_slot, host_in_flight)) =
        backend.resolve_uri_with_slot(start_idx, 0, req_path, params, filtered_query, None)
    else {
        drop(permit);
        return;
    };

    let has_body = !req_body.is_empty();
    let method = backend
        .method_override
        .as_ref()
        .unwrap_or(req_method)
        .clone();
    let out_body = if has_body {
        UpstreamBody::full(req_body)
    } else {
        UpstreamBody::empty()
    };
    let mut upstream_req = Request::new(out_body);
    *upstream_req.method_mut() = method;
    *upstream_req.uri_mut() = target_uri;

    let conn_nominated = if !endpoint.input_headers.is_none() {
        parse_connection_headers(req_headers)
    } else {
        SmallVec::new()
    };
    let header_ctx = UpstreamHeaderCtx {
        endpoint,
        backend,
        req_headers,
        req_authority,
        conn_nominated: &conn_nominated,
        forwarding_headers,
        propagated_headers,
        claim_headers: endpoint.claim_header_names(),
        forward_ws_headers: false,
        emit_h1_upgrade: false,
        has_body,
    };
    upstream::populate_upstream_headers::<false, false, true>(
        upstream_req.headers_mut(),
        &header_ctx,
    );
    if state.config.tracing_enabled && !state.config.trust_incoming_trace {
        upstream_req.headers_mut().remove("traceparent");
        upstream_req.headers_mut().remove("tracestate");
    }

    let client = backend
        .select_client(&state.client, &state.h2_client)
        .clone();
    let timeout = backend.timeout;
    let mirror_backend = Arc::clone(&mirror.backend);
    let metrics_enabled = state.config.server.metrics_enabled;

    tokio::spawn(async move {
        let _permit = permit;
        let _in_flight = host_in_flight;
        let cb_permit = if let Some(cb) = &mirror_backend.circuit_breaker {
            match cb.acquire() {
                Some(p) => Some(p),
                None => return,
            }
        } else {
            None
        };
        let mirror_start = metrics_enabled.then(Instant::now);
        let res = tokio::time::timeout(timeout, async move {
            let mut resp = client.request(upstream_req).await?;
            let status = resp.status();
            // Drain up to MAX_MIRROR_DRAIN_BYTES so HTTP/1.1 keep-alive connections are reused
            let mut drained = 0usize;
            while let Some(frame_res) = resp.body_mut().frame().await {
                let Ok(frame) = frame_res else { break };
                if let Some(data) = frame.data_ref() {
                    drained = drained.saturating_add(data.len());
                    if drained >= MAX_MIRROR_DRAIN_BYTES {
                        break;
                    }
                }
            }
            Ok::<StatusCode, hyper_util::client::legacy::Error>(status)
        })
        .await;
        if let Some(ms) = mirror_start {
            mirror_backend
                .metrics
                .record(ms.elapsed().as_micros() as u64);
        }

        let ok = matches!(res, Ok(Ok(st)) if !st.is_server_error());
        if let Some(slot) = host_slot.as_deref() {
            if let Some(pool) = &mirror_backend.health_pool {
                pool.record_passive_outcome(slot, !ok);
            }
        }
        if let Some(p) = cb_permit {
            if ok {
                p.record_success();
            } else {
                p.record_failure();
            }
        }
    });
}
