use super::{GatewayState, MAX_MIRROR_DRAIN_BYTES};
use crate::config::compiled::CompiledMirror;
use crate::proxy::l7::client::{parse_connection_headers, UpstreamBody};
use crate::proxy::l7::upstream::{self, UpstreamHeaderCtx, UpstreamRequestCtx};
use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use smallvec::SmallVec;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// What all mirrored requests may have at the same time. Beyond it, requests are only sent to their
/// backend.
pub(super) struct MirrorLimits {
    requests: Arc<Semaphore>,
    body_kib: Arc<Semaphore>,
}

impl Default for MirrorLimits {
    fn default() -> Self {
        const MAX_REQUESTS: usize = 256;
        const MAX_BODY_KIB: usize = 32 * 1024;
        Self {
            requests: Arc::new(Semaphore::new(MAX_REQUESTS)),
            body_kib: Arc::new(Semaphore::new(MAX_BODY_KIB)),
        }
    }
}

impl MirrorLimits {
    pub(super) fn has_free_request(&self) -> bool {
        self.requests.available_permits() > 0
    }

    /// To be taken when the body is there, so that slow clients do not keep others from being mirrored.
    pub(super) fn request(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.requests).try_acquire_owned().ok()
    }

    /// Room for a body of up to this size, to be taken before it is read.
    pub(super) fn body(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let kib = u32::try_from(bytes.div_ceil(1024)).ok()?;
        Arc::clone(&self.body_kib).try_acquire_many_owned(kib).ok()
    }
}

/// A body that gives back its room with the last clone, and at once what it does not need. The backend
/// can need it until it answers.
pub(super) fn counted_body(body: Bytes, mut room: OwnedSemaphorePermit) -> Bytes {
    let unused = room.num_permits().saturating_sub(body.len().div_ceil(1024));
    drop(room.split(unused));
    struct Counted(Bytes, #[allow(dead_code)] OwnedSemaphorePermit);
    impl AsRef<[u8]> for Counted {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    Bytes::from_owner(Counted(body, room))
}

/// Fire-and-forget bounded shadow request for traffic mirroring (Gateway API `RequestMirror`).
/// Errors and responses are discarded; primary request latency and status are never affected.
pub(super) fn spawn_mirror_request(
    state: &GatewayState,
    mirror: Arc<CompiledMirror>,
    permit: OwnedSemaphorePermit,
    req: &UpstreamRequestCtx<'_>,
    req_body: Bytes,
) {
    let endpoint = req.endpoint;
    let backend = &mirror.backend;
    let Ok(own_client) = backend.client_of_config(false) else {
        return;
    };
    let start_idx = backend.start_index_for_client(req.client_ip);
    let Ok((target_uri, host_slot, host_in_flight)) =
        backend.resolve_uri_with_slot(start_idx, 0, req.path, req.params, req.filtered_query, None)
    else {
        drop(permit);
        return;
    };

    let has_body = !req_body.is_empty();
    let method = backend
        .method_override
        .as_ref()
        .unwrap_or(req.method)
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
        parse_connection_headers(req.headers)
    } else {
        SmallVec::new()
    };
    let header_ctx = UpstreamHeaderCtx {
        endpoint,
        backend,
        req_headers: req.headers,
        req_authority: req.authority,
        conn_nominated: &conn_nominated,
        forwarding_headers: req.forwarding_headers,
        propagated_headers: req.propagated_headers,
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

    let common_client = || backend.select_client(&state.client, &state.h2_client);
    let client = own_client.unwrap_or_else(|| common_client().clone());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_has_its_room_until_the_last_clone_is_gone() {
        let limits = MirrorLimits::default();
        let mib = 1024 * 1024;
        let bodies: Vec<Bytes> = (0..32)
            .map(|_| counted_body(vec![b'a'; mib].into(), limits.body(mib).unwrap()))
            .collect();
        assert!(limits.body(1).is_none());
        assert!(
            limits.body(0).is_some(),
            "without a body there is always room"
        );
        let clone = bodies[0].clone();
        drop(bodies);
        assert_eq!(clone.len(), mib);
        assert!(limits.body(31 * mib).is_some());
        assert!(limits.body(32 * mib).is_none());
        drop(clone);
        assert!(limits.body(32 * mib).is_some());

        // One without a length can be shorter than expected.
        let _small = counted_body(Bytes::from_static(b"body"), limits.body(mib).unwrap());
        assert!(limits.body(32 * mib - 1024).is_some());
        assert!(limits.body(32 * mib).is_none());
    }
}
