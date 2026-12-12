pub mod aggregate;
pub mod client;
pub mod passthrough;

use crate::cluster::ClusterHandle;
use crate::config::compiled::{
    validate_request_path, validate_route_param, CompiledEndpoint, CompiledGateway, CompiledMirror,
    HeaderFilter, HostOverride, PoolConfigFingerprint,
};
use crate::config::{ConfigError, GatewayConfig, OutputEncoding};
use crate::metrics::{escape_prom_label, Metrics};
use crate::middleware::auth::{AuthError, ClientCertIdentity};
use crate::middleware::cache::{
    CacheLookup, CachedResponse, CoalesceOutcome, CoalesceRole, InFlightLeader, ResponseCache,
};
use crate::middleware::compression::{
    ensure_vary_accept_encoding, weaken_strong_etag, CompiledCompression,
};
use crate::middleware::health::{
    spawn_dns_discovery_task, spawn_health_check_task, BackgroundTaskGuard, HostInFlightGuard,
};
use crate::middleware::rate_limit::{EffectiveRateLimiter, IdentityBucketKey, RateLimitDecision};
use crate::proxy::aggregate::execute_aggregate;
use crate::proxy::client::{
    is_forwarding_header, is_hop_by_hop_header, parse_connection_headers, UpstreamBody,
    UpstreamClient,
};
use crate::proxy::passthrough::{
    execute_passthrough, is_websocket_upgrade, PassthroughBody, PassthroughReqBody, WsTunnelTracker,
};
use crate::router::{RouteMatch, Router};
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCESS_CONTROL_REQUEST_METHOD, ALLOW, CACHE_CONTROL,
    CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, ORIGIN, RETRY_AFTER,
    SET_COOKIE, TE, VARY, WWW_AUTHENTICATE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::upgrade::OnUpgrade;
use smallvec::SmallVec;
use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tracing::{info, Instrument};
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Out-of-line helpers keeping `ProxyBody::StreamTracked` off the hot `Stream`/`Full` icache lines.
#[cold]
#[inline(never)]
fn poll_tracked_stream(
    tracked: &mut (Incoming, HostInFlightGuard),
    cx: &mut Context<'_>,
) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
    Pin::new(&mut tracked.0).poll_frame(cx)
}

/// Zero-allocation response body (avoids `BoxBody` heap allocation & vtable dispatch).
/// `StreamTracked` boxes its inner pair so `size_of::<ProxyBody>()` remains identical to the
/// 2-variant baseline for default `round_robin` streaming.
pub enum ProxyBody {
    Full(Full<Bytes>),
    Stream(Incoming),
    /// Streaming upstream body holding an RAII `HostInFlightGuard` for `least_connections` LB.
    StreamTracked(Box<(Incoming, HostInFlightGuard)>),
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
            Self::StreamTracked(tracked) => poll_tracked_stream(tracked, cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(full) => full.is_end_stream(),
            Self::Stream(incoming) => incoming.is_end_stream(),
            Self::StreamTracked(tracked) => tracked.0.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(full) => full.size_hint(),
            Self::Stream(incoming) => incoming.size_hint(),
            Self::StreamTracked(tracked) => tracked.0.size_hint(),
        }
    }
}

#[inline]
pub fn full_body(bytes: Bytes) -> ProxyBody {
    ProxyBody::Full(Full::new(bytes))
}

/// Returns `false` if response headers forbid shared caching:
/// `Set-Cookie`, `Vary: *`, or `Cache-Control` `no-store`, `private`, `no-cache`,
/// `max-age=0`, or `s-maxage=0` (RFC 9111 §4.1 & §5.2.2).
pub fn is_response_cacheable(headers: &HeaderMap) -> bool {
    if headers.contains_key(SET_COOKIE) {
        return false;
    }
    for val in headers.get_all(VARY) {
        let Ok(s) = val.to_str() else {
            return false;
        };
        if s.split(',').any(|t| t.trim() == "*") {
            return false;
        }
    }
    for val in headers.get_all(CACHE_CONTROL) {
        let Ok(s) = val.to_str() else {
            return false;
        };
        for directive in s.split(',') {
            let d = directive.trim();
            if d.eq_ignore_ascii_case("no-store")
                || d.eq_ignore_ascii_case("private")
                || d.eq_ignore_ascii_case("no-cache")
                || (d.len() > 8 && d.as_bytes()[..8].eq_ignore_ascii_case(b"private="))
                || (d.len() > 9 && d.as_bytes()[..9].eq_ignore_ascii_case(b"no-cache="))
            {
                return false;
            }
            if let Some((k, v)) = d.split_once('=') {
                let k = k.trim();
                let v = v.trim().trim_matches('"');
                if (k.eq_ignore_ascii_case("max-age") || k.eq_ignore_ascii_case("s-maxage"))
                    && v.parse::<u64>().ok() == Some(0)
                {
                    return false;
                }
            }
        }
    }
    true
}

/// Endpoint-aware cacheability check: rejects responses carrying `Vary` header names (other
/// than `Accept-Encoding`, which is handled by lazy variant memoization) that are not actually
/// incorporated into `build_cache_key` for this endpoint (preventing cross-client cache poisoning).
pub(crate) fn is_response_cacheable_for_endpoint(
    headers: &HeaderMap,
    endpoint: &CompiledEndpoint,
    req_id_header: &HeaderName,
    req_headers: &HeaderMap,
) -> bool {
    if !is_response_cacheable(headers) {
        return false;
    }
    let mut conn_nominated: Option<SmallVec<[HeaderName; 4]>> = None;
    let is_json = endpoint.output_encoding == OutputEncoding::Json;
    for val in headers.get_all(VARY) {
        let Ok(s) = val.to_str() else {
            return false;
        };
        for token in s.split(',') {
            let name = token.trim();
            if name.is_empty() || name.eq_ignore_ascii_case("accept-encoding") {
                continue;
            }
            let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) else {
                return false;
            };
            if hn == HOST && (endpoint.has_preserve_host || endpoint.cache_varies_by_host) {
                continue;
            }
            // Only explicit AllowList headers are serialized into `build_cache_key`; `HeaderFilter::All`
            // does not enumerate arbitrary request headers into the key, so fail closed on `Vary`.
            if !matches!(endpoint.input_headers, HeaderFilter::AllowList { .. })
                || !endpoint.input_headers.allows(&hn)
            {
                return false;
            }
            let lower = hn.as_str();
            let nominated =
                conn_nominated.get_or_insert_with(|| parse_connection_headers(req_headers));
            if hn == *req_id_header
                || is_hop_by_hop_header(lower)
                || is_forwarding_header(lower)
                || (is_json && lower == "accept-encoding")
                || nominated.contains(&hn)
                || endpoint.remove_request_headers.contains(&hn)
            {
                return false;
            }
        }
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolBgTaskKey {
    pool_ptr: usize,
    http2_only: bool,
    custom_client_ptr: usize,
    host_override_bytes: Option<Vec<u8>>,
    preserve_host: bool,
}

/// Cancellation lifecycle tied to a `GatewayState`: dropping the state on SIGHUP reload
/// or shutdown notifies all spawned stale-while-revalidate refresh tasks to abort immediately.
struct SwrLifecycle {
    cancel_tx: tokio::sync::watch::Sender<bool>,
}

impl SwrLifecycle {
    fn new() -> Self {
        let (cancel_tx, _) = tokio::sync::watch::channel(false);
        Self { cancel_tx }
    }

    #[inline]
    fn subscribe(&self) -> tokio::sync::watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }
}

impl Drop for SwrLifecycle {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
    }
}

const MAX_INFLIGHT_MIRROR_REQUESTS: usize = 256;
/// Hard per-request cap for mirroring request bodies so large uploads stream straight to the
/// primary backend without RAM amplification across concurrent background shadow tasks.
const MAX_MIRROR_BODY_BYTES: usize = 1024 * 1024; // 1 MiB
/// Max mirror response bytes drained to keep HTTP/1.1 keep-alive connections reusable.
const MAX_MIRROR_DRAIN_BYTES: usize = 64 * 1024; // 64 KiB

pub struct GatewayState {
    pub config: CompiledGateway,
    pub router: Router,
    pub client: UpstreamClient,
    pub h2_client: UpstreamClient,
    pub metrics: Arc<Metrics>,
    pub cluster: Option<Arc<ClusterHandle>>,
    mirror_semaphore: Arc<tokio::sync::Semaphore>,
    pool_fingerprint: PoolConfigFingerprint,
    pool_bg_tasks: std::collections::HashMap<PoolBgTaskKey, Arc<BackgroundTaskGuard>>,
    swr_lifecycle: SwrLifecycle,
}

impl GatewayState {
    pub fn from_config(cfg: &GatewayConfig) -> Result<Self, ConfigError> {
        let metrics = Arc::new(Metrics::with_latency_buckets(&cfg.metrics.latency_buckets));
        Self::from_config_with_metrics(cfg, metrics)
    }

    /// Compile and validate `GatewayState` without spawning background probe/discovery tasks
    /// (used by `axle check` dry-run validation).
    pub fn from_config_for_check(cfg: &GatewayConfig) -> Result<Self, ConfigError> {
        let metrics = Arc::new(Metrics::with_latency_buckets(&cfg.metrics.latency_buckets));
        Self::build_state(cfg, metrics, None, false, false)
    }

    /// Build a fresh `GatewayState` preserving an existing `Metrics` registry.
    pub fn from_config_with_metrics(
        cfg: &GatewayConfig,
        metrics: Arc<Metrics>,
    ) -> Result<Self, ConfigError> {
        Self::build_state(cfg, metrics, None, true, false)
    }

    /// Build a reloaded `GatewayState` carrying over unchanged stateful components
    /// (rate limiters, circuit breakers, JWKS caches, health/outlier pools, response caches)
    /// from `prev` and logging any reset components.
    pub fn from_config_reloading(
        cfg: &GatewayConfig,
        prev: &GatewayState,
    ) -> Result<Self, ConfigError> {
        Self::from_config_reloading_with_tls_status(cfg, prev, false)
    }

    /// Build a reloaded `GatewayState`, indicating whether the live listener's `TlsAcceptor`
    /// was actually rotated alongside this reload (`tls_reloaded`).
    pub(crate) fn from_config_reloading_with_tls_status(
        cfg: &GatewayConfig,
        prev: &GatewayState,
        tls_reloaded: bool,
    ) -> Result<Self, ConfigError> {
        Self::build_state(
            cfg,
            Arc::clone(&prev.metrics),
            Some(prev),
            true,
            tls_reloaded,
        )
    }

    fn build_state(
        cfg: &GatewayConfig,
        metrics: Arc<Metrics>,
        prev: Option<&GatewayState>,
        spawn_bg: bool,
        tls_reloaded: bool,
    ) -> Result<Self, ConfigError> {
        let active_cluster_cfg = cfg.cluster.as_ref().filter(|c| c.active());
        let (cluster, cluster_reset, is_new_cluster) = if spawn_bg {
            match active_cluster_cfg {
                Some(new_cluster_cfg) => match prev.and_then(|p| p.cluster.as_ref()) {
                    Some(prev_cluster) if prev_cluster.cfg == *new_cluster_cfg => {
                        (Some(Arc::clone(prev_cluster)), false, false)
                    }
                    _ => {
                        let handle = ClusterHandle::prepare(new_cluster_cfg, Arc::clone(&metrics))?;
                        (Some(handle), prev.is_some(), true)
                    }
                },
                None => (None, prev.is_some_and(|p| p.cluster.is_some()), false),
            }
        } else {
            (None, false, false)
        };

        let (mut compiled, mut resets) = CompiledGateway::compile_with_carryover(
            cfg,
            &metrics,
            prev.map(|p| &p.config.reload_state),
            cluster.as_ref(),
        )?;
        // Preserve startup-immutable listener/telemetry fields across SIGHUP reloads so
        // live runtime state never drifts from the bound listeners or installed OTel subscriber.
        if let Some(p) = prev {
            compiled.tracing_enabled = p.config.tracing_enabled;
            compiled.tracing = p.config.tracing.clone();
            compiled.metrics_latency_buckets = p.config.metrics_latency_buckets.clone();
            compiled.logging = p.config.logging.clone();
            compiled.startup_tls_enabled = p.config.startup_tls_enabled;
            if !p.config.startup_tls_enabled {
                // Listener started in plain-HTTP mode; adding `server.tls` / `https_redirect`
                // on SIGHUP requires a restart and must never blackhole plain-HTTP traffic.
                compiled.active_mtls_required = false;
                compiled.https_redirect = None;
            } else if !tls_reloaded {
                // Live TLS acceptor was not swapped: keep enforcing the active listener's mTLS mode.
                compiled.active_mtls_required = p.config.active_mtls_required;
            }
            compiled.server.listen = p.config.server.listen.clone();
            compiled.server.http_listen = p.config.server.http_listen.clone();
            compiled.server.admin_listen = p.config.server.admin_listen.clone();
            compiled.server.proxy_protocol = p.config.server.proxy_protocol;
            compiled.server.max_connections = p.config.server.max_connections;
            compiled.server.header_read_timeout = p.config.server.header_read_timeout;
            compiled.server.tls_handshake_timeout = p.config.server.tls_handshake_timeout;
            compiled.server.http2_keep_alive_interval = p.config.server.http2_keep_alive_interval;
            compiled.server.http2_keep_alive_timeout = p.config.server.http2_keep_alive_timeout;
            compiled.server.idle_timeout = p.config.server.idle_timeout;
            compiled.server.write_timeout = p.config.server.write_timeout;
            compiled.server.tcp_nodelay = p.config.server.tcp_nodelay;
            compiled.server.shutdown_timeout = p.config.server.shutdown_timeout;
        }
        if cluster_reset {
            resets.push("cluster".to_string());
        }
        let router = Router::build_with_default_backend(
            &compiled.endpoints,
            compiled.default_backend.clone(),
        )?;

        // Point of no return: all fallible config/router steps have succeeded.
        // Activate any newly prepared ClusterHandle and commit cluster sinks / registrations.
        if is_new_cluster {
            if let Some(handle) = &cluster {
                handle.activate();
            }
        }
        if spawn_bg {
            compiled.activate_cluster(cluster.as_ref());
        }

        let pool_fingerprint = PoolConfigFingerprint::from_server(&compiled.server);
        let (client, h2_client, default_pools_reused) = match prev {
            Some(p) if p.pool_fingerprint == pool_fingerprint => {
                (p.client.clone(), p.h2_client.clone(), true)
            }
            Some(_) => {
                resets.push("upstream_connection_pools".to_string());
                (
                    client::build_upstream_client(&compiled.server),
                    client::build_upstream_client_h2c(&compiled.server),
                    false,
                )
            }
            None => (
                client::build_upstream_client(&compiled.server),
                client::build_upstream_client_h2c(&compiled.server),
                false,
            ),
        };

        if prev.is_some() {
            let active_endpoints: std::collections::HashSet<String> = compiled
                .all_endpoints()
                .map(|ep| ep.metrics_key.clone())
                .collect();
            let active_backends: std::collections::HashSet<(String, usize)> = compiled
                .all_endpoints()
                .flat_map(|ep| {
                    let key = ep.metrics_key.clone();
                    let mirror_key = ep.mirror.as_ref().map(|_| (key.clone(), usize::MAX));
                    (0..ep.backends.len())
                        .map(move |idx| (key.clone(), idx))
                        .chain(mirror_key)
                })
                .collect();
            metrics.prune_unused(&active_endpoints, &active_backends);

            if resets.is_empty() {
                info!("configuration reload preserved all stateful components and upstream pools");
            } else {
                info!(
                    reset_components = %resets.join(", "),
                    "configuration reload reset changed stateful components"
                );
            }
        }

        let mut pool_bg_tasks: std::collections::HashMap<PoolBgTaskKey, Arc<BackgroundTaskGuard>> =
            std::collections::HashMap::new();

        if spawn_bg && tokio::runtime::Handle::try_current().is_ok() {
            for ep in compiled.all_endpoints() {
                let mirror_backend = ep.mirror.as_ref().map(|m| m.backend.as_ref());
                for backend in ep.backends.iter().chain(mirror_backend) {
                    if let Some(pool) = &backend.health_pool {
                        let (host_override_bytes, preserve_host) = match &backend.host_override {
                            HostOverride::Default => (None, false),
                            HostOverride::Fixed(hv) => (Some(hv.as_bytes().to_vec()), false),
                            HostOverride::Preserve => (None, true),
                        };
                        let custom_client_ptr = backend
                            .client
                            .as_ref()
                            .map(|c| Arc::as_ptr(c) as usize)
                            .unwrap_or(0);
                        let task_key = PoolBgTaskKey {
                            pool_ptr: Arc::as_ptr(pool) as usize,
                            http2_only: backend.http2_only,
                            custom_client_ptr,
                            host_override_bytes,
                            preserve_host,
                        };

                        // If the pool AND its probe client/config were carried over unchanged,
                        // carry over the existing Arc<BackgroundTaskGuard> so at most one set of
                        // background tasks runs per live pool (zero duplicate probes during drain).
                        let can_reuse_tasks = custom_client_ptr != 0 || default_pools_reused;
                        if can_reuse_tasks {
                            if let Some(existing_guard) =
                                prev.and_then(|p| p.pool_bg_tasks.get(&task_key))
                            {
                                pool_bg_tasks.insert(task_key, Arc::clone(existing_guard));
                                continue;
                            }
                        }

                        let mut pool_guard = BackgroundTaskGuard::new();
                        if let Some(disc) = &backend.discovery {
                            pool_guard.push(spawn_dns_discovery_task(
                                Arc::clone(pool),
                                disc.clone(),
                                backend.url_template.clone(),
                            ));
                        }
                        if let Some(hc) = &pool.health_check {
                            let probe_client = backend
                                .client
                                .as_deref()
                                .unwrap_or(if backend.http2_only {
                                    &h2_client
                                } else {
                                    &client
                                })
                                .clone();
                            pool_guard.push(spawn_health_check_task(
                                Arc::clone(pool),
                                hc.clone(),
                                probe_client,
                                backend.host_override.clone(),
                            ));
                        }
                        if !pool_guard.is_empty() {
                            pool_bg_tasks.insert(task_key, Arc::new(pool_guard));
                        }
                    }
                }
            }
        }

        Ok(Self {
            config: compiled,
            router,
            client,
            h2_client,
            metrics,
            cluster,
            mirror_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_MIRROR_REQUESTS)),
            pool_fingerprint,
            pool_bg_tasks,
            swr_lifecycle: SwrLifecycle::new(),
        })
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

struct ThreadReqIdState {
    prefix: [u8; 16],
    counter: Cell<u64>,
}

fn os_random_u64() -> u64 {
    RandomState::new().hash_one(0u8)
}

thread_local! {
    static THREAD_REQ_ID: ThreadReqIdState = {
        let raw = os_random_u64();
        let mut prefix = [0u8; 16];
        for (i, chunk) in prefix.as_chunks_mut::<2>().0.iter_mut().enumerate() {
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

/// RAII guard ensuring `in_flight` is always decremented even if a client disconnects mid-request
/// and hyper drops the service future before `finish_request` runs.
struct InFlightGuard<'a>(&'a Metrics);

impl Drop for InFlightGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.dec_in_flight();
    }
}

thread_local! {
    static THREAD_RNG: Cell<u64> = {
        let seed = os_random_u64();
        Cell::new(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    };
}

/// Zero-alloc, zero-syscall thread-local xorshift64 PRNG for retry backoff jitter.
#[inline]
fn fast_rand_u64() -> u64 {
    THREAD_RNG.with(|cell| {
        let mut x = cell.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        cell.set(x);
        x
    })
}

/// Exponential backoff with equal jitter in `[exp / 2, exp]` to prevent synchronized retry storms.
#[inline]
pub(crate) fn jittered_retry_delay(base: Duration, attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(5);
    let exp = base.saturating_mul(1u32 << shift);
    let exp_us = exp.as_micros().min(u64::MAX as u128) as u64;
    if exp_us <= 1 {
        return exp;
    }
    let half = exp_us / 2;
    let span = (exp_us - half) + 1;
    let jittered_us = half + (fast_rand_u64() % span);
    Duration::from_micros(jittered_us)
}

/// Return `Some(delay)` if a retry for `next_attempt` fits before `endpoint_deadline`,
/// or `None` if the deadline is already reached or cannot accommodate the backoff delay.
#[inline]
pub(crate) fn retry_delay_within_deadline(
    retry_backoff: Duration,
    next_attempt: u32,
    endpoint_deadline: tokio::time::Instant,
) -> Option<Duration> {
    let now = tokio::time::Instant::now();
    if now >= endpoint_deadline {
        return None;
    }
    if retry_backoff.is_zero() {
        Some(Duration::ZERO)
    } else {
        let delay = jittered_retry_delay(retry_backoff, next_attempt);
        if now + delay >= endpoint_deadline {
            None
        } else {
            Some(delay)
        }
    }
}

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
fn try_serve_operational(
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
        let mut text = state.metrics.render_prometheus();
        append_operational_metrics(state, &mut text);
        if state.cluster.is_some() {
            state.metrics.append_cluster_prometheus(&mut text);
        }
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            )
            .body(full_body(Bytes::from(text)))
            .unwrap();
        return Some(resp);
    }
    None
}

fn append_operational_metrics(state: &GatewayState, out: &mut String) {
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
            .map(|(i, b)| (i.to_string(), b))
            .chain(
                ep.mirror
                    .as_ref()
                    .map(|m| ("mirror".to_string(), m.backend.as_ref())),
            );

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
                        let h_label = escape_prom_label(&host);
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
}

/// Request handler for the dedicated admin listener (`server.admin_listen`).
/// Only serves built-in operational endpoints (`/__health`, `/__ready`, `/__metrics`).
pub async fn handle_admin_request(
    state: &GatewayState,
    req: Request<Incoming>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    if let Some(resp) = try_serve_operational(state, req.method(), req.uri().path()) {
        return Ok(resp);
    }
    Ok(json_response(
        StatusCode::NOT_FOUND,
        Bytes::from_static(br#"{"error":"not found"}"#),
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_request(
    state: &GatewayState,
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    peer_ip_header: &HeaderValue,
    is_tls: bool,
    client_cert: Option<&ClientCertIdentity>,
    serve_ops: bool,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    handle_request_with_proxy_trust(
        state,
        req,
        peer_addr,
        peer_ip_header,
        is_tls,
        client_cert,
        serve_ops,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_request_with_proxy_trust(
    state: &GatewayState,
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    peer_ip_header: &HeaderValue,
    is_tls: bool,
    client_cert: Option<&ClientCertIdentity>,
    serve_ops: bool,
    allow_l7_proxy_trust: bool,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    handle_request_with_conn_ctx(
        state,
        req,
        peer_addr,
        peer_ip_header,
        is_tls,
        client_cert,
        serve_ops,
        allow_l7_proxy_trust,
        None,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_request_with_conn_ctx(
    state: &GatewayState,
    mut req: Request<Incoming>,
    peer_addr: SocketAddr,
    peer_ip_header: &HeaderValue,
    is_tls: bool,
    client_cert: Option<&ClientCertIdentity>,
    serve_ops: bool,
    allow_l7_proxy_trust: bool,
    ws_tracker: Option<&WsTunnelTracker>,
    check_ws_upgrade: bool,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    let start = Instant::now();

    // Built-in operational endpoints are served on the public listener only when no dedicated
    // admin listener was started (captured at listener startup so SIGHUP cannot orphan /__health).
    if serve_ops {
        if let Some(resp) = try_serve_operational(state, req.method(), req.uri().path()) {
            return Ok(resp);
        }
    }

    state.metrics.inc_request_start();
    let _in_flight_guard = InFlightGuard(&state.metrics);

    // Resolve real client IP honoring trusted_proxies (disabled on PROXY protocol LOCAL/UNKNOWN)
    let peer_ip = peer_addr.ip();
    let is_l7_trusted = allow_l7_proxy_trust && state.config.trusted_proxies.is_trusted(peer_ip);
    let client_ip = if is_l7_trusted {
        state
            .config
            .trusted_proxies
            .resolve_client_ip(peer_ip, req.headers())
    } else {
        peer_ip
    };

    // Extract or generate correlation Request ID
    let req_id_header = &state.config.request_id_header;
    let request_id_val = match req.headers().get(req_id_header) {
        Some(existing) => existing.clone(),
        None => generate_request_id_header(),
    };

    // Capture WebSocket upgrade handle only on HTTP/1.1 GET upgrade requests (RFC 6455).
    // When invoked from `serve_connection_bounded`, `check_ws_upgrade` is already false unless
    // `UPGRADE` was seen on an HTTP/1.1 GET, avoiding a redundant `HeaderMap` lookup.
    let client_upgrade = if check_ws_upgrade
        && req.method() == Method::GET
        && req.version() == http::Version::HTTP_11
        && is_websocket_upgrade(req.headers())
    {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let (parts, body) = req.into_parts();
    let path = parts.uri.path();

    // When plain HTTP arrives while HTTPS redirect or required listener mTLS is active, validate
    // the full request path before evaluating exclude_paths so traversal payloads like
    // `/.well-known/acme-challenge/../../secret` or `OPTIONS *` cannot bypass redirects or mTLS.
    let listener_mtls_required = state.config.active_mtls_required;

    let https_redirect_cfg = if !is_tls {
        state.config.https_redirect.as_ref()
    } else {
        None
    };

    if (!is_tls && (https_redirect_cfg.is_some() || listener_mtls_required))
        && validate_request_path(path).is_err()
    {
        let mut resp = error_json(StatusCode::BAD_REQUEST, "invalid request path");
        resp.headers_mut()
            .insert(req_id_header.clone(), request_id_val.clone());
        finish_request(
            state,
            resp.status().as_u16(),
            start,
            None,
            client_ip,
            &parts,
            &request_id_val,
        );
        return Ok(resp);
    }

    let https_redirect = https_redirect_cfg.filter(|hr| hr.should_redirect(path));

    // Always validate Host / :authority upfront (RFC 9112 §3.2 / RFC 9113 §8.3.1) so duplicate,
    // mismatched, or malformed hosts return 400 Bad Request even on non-host-scoped routes.
    // On non-host-scoped routes without redirect, validate raw bytes in one pass without `to_str()`.
    let need_host_str = state.router.has_host_routes() || https_redirect.is_some();
    let validated_host = if need_host_str {
        match extract_validated_request_host(&parts) {
            Ok(h) => h,
            Err(msg) => {
                let mut resp = error_json(StatusCode::BAD_REQUEST, msg);
                resp.headers_mut()
                    .insert(req_id_header.clone(), request_id_val.clone());
                finish_request(
                    state,
                    resp.status().as_u16(),
                    start,
                    None,
                    client_ip,
                    &parts,
                    &request_id_val,
                );
                return Ok(resp);
            }
        }
    } else {
        if let Err(msg) = validate_request_host_only(&parts) {
            let mut resp = error_json(StatusCode::BAD_REQUEST, msg);
            resp.headers_mut()
                .insert(req_id_header.clone(), request_id_val.clone());
            finish_request(
                state,
                resp.status().as_u16(),
                start,
                None,
                client_ip,
                &parts,
                &request_id_val,
            );
            return Ok(resp);
        }
        None
    };

    if let Some(hr) = https_redirect {
        // Apply global pre-auth rate limit to HTTP->HTTPS redirects to prevent unthrottled floods
        if let Some(rl) = &state.config.global_rate_limit {
            if !rl.local().is_post_auth() {
                let decision = match rl {
                    EffectiveRateLimiter::Local(l) => l.check_pre_auth(client_ip, &parts.headers),
                    EffectiveRateLimiter::Cluster(c) => {
                        match c.try_check_pre_auth_sync(client_ip, &parts.headers) {
                            Some(d) => d,
                            None => {
                                Box::pin(c.check_exact_pre_auth(client_ip, &parts.headers)).await
                            }
                        }
                    }
                };
                if !decision.allowed {
                    state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                    let mut resp = rate_limit_response(decision);
                    resp.headers_mut()
                        .insert(req_id_header.clone(), request_id_val.clone());
                    finish_request(
                        state,
                        resp.status().as_u16(),
                        start,
                        None,
                        client_ip,
                        &parts,
                        &request_id_val,
                    );
                    return Ok(resp);
                }
            }
        }

        // Prevent open redirects when all configured routes are host-scoped: only redirect known hosts
        if state.router.has_host_routes() && !state.router.has_unscoped_routes() {
            let known_host = validated_host.is_some_and(|h| state.router.host_is_configured(h));
            if !known_host {
                let mut resp = error_json(StatusCode::NOT_FOUND, "endpoint not found");
                resp.headers_mut()
                    .insert(req_id_header.clone(), request_id_val.clone());
                finish_request(
                    state,
                    resp.status().as_u16(),
                    start,
                    None,
                    client_ip,
                    &parts,
                    &request_id_val,
                );
                return Ok(resp);
            }
        }

        let Some(location) =
            validated_host.and_then(|h| hr.build_location(h, path, parts.uri.query()))
        else {
            let mut resp = error_json(StatusCode::BAD_REQUEST, "missing or invalid Host header");
            resp.headers_mut()
                .insert(req_id_header.clone(), request_id_val.clone());
            finish_request(
                state,
                resp.status().as_u16(),
                start,
                None,
                client_ip,
                &parts,
                &request_id_val,
            );
            return Ok(resp);
        };
        let resp = Response::builder()
            .status(hr.status)
            .header(LOCATION, location)
            .header(req_id_header, request_id_val.clone())
            .body(full_body(Bytes::new()))
            .unwrap();
        finish_request(
            state,
            resp.status().as_u16(),
            start,
            None,
            client_ip,
            &parts,
            &request_id_val,
        );
        return Ok(resp);
    }

    // Hard defense-in-depth guard: if listener mTLS is `required`, never allow non-redirected
    // plain-HTTP requests through except validated ACME HTTP-01 challenge paths.
    if !is_tls && listener_mtls_required && !path.starts_with("/.well-known/acme-challenge/") {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        let mut resp = error_json(StatusCode::FORBIDDEN, "client TLS certificate required");
        resp.headers_mut()
            .insert(req_id_header.clone(), request_id_val.clone());
        finish_request(
            state,
            resp.status().as_u16(),
            start,
            None,
            client_ip,
            &parts,
            &request_id_val,
        );
        return Ok(resp);
    }

    // Handle CORS preflight honoring per-endpoint CORS & rate_limit overrides (including `cors.disabled: true`).
    // Only intercept OPTIONS requests carrying an `Origin` header (and either `Access-Control-Request-Method`
    // or no explicit OPTIONS endpoint), so non-CORS OPTIONS requests route normally.
    if parts.method == Method::OPTIONS && parts.headers.contains_key(ORIGIN) {
        let req_host = if state.router.has_host_routes() {
            validated_host
        } else {
            None
        };
        let req_method = parts
            .headers
            .get(ACCESS_CONTROL_REQUEST_METHOD)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| Method::from_bytes(s.as_bytes()).ok());
        let is_browser_preflight = req_method.is_some()
            || state
                .router
                .find_for_request(
                    is_tls,
                    req_host,
                    &Method::OPTIONS,
                    path,
                    &parts.headers,
                    parts.uri.query(),
                )
                .is_none();
        if is_browser_preflight {
            let preflight_ep = state.router.find_for_preflight_protocol(
                is_tls,
                req_host,
                path,
                req_method.as_ref(),
            );
            let effective_cors = match preflight_ep {
                Some(ep) => ep.cors.as_ref(),
                None => state.config.cors.as_ref(),
            };
            if let Some(cors) = effective_cors {
                // Enforce effective rate limit on preflight requests to prevent unthrottled OPTIONS floods
                let effective_rl = match preflight_ep {
                    Some(ep) => ep.rate_limit.as_ref(),
                    None => state.config.global_rate_limit.as_ref(),
                };
                if let Some(rl) = effective_rl {
                    let decision = match rl {
                        EffectiveRateLimiter::Local(l) => {
                            l.check_pre_auth(client_ip, &parts.headers)
                        }
                        EffectiveRateLimiter::Cluster(c) => {
                            match c.try_check_pre_auth_sync(client_ip, &parts.headers) {
                                Some(d) => d,
                                None => {
                                    Box::pin(c.check_exact_pre_auth(client_ip, &parts.headers))
                                        .await
                                }
                            }
                        }
                    };
                    if !decision.allowed {
                        state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                        let mut resp = rate_limit_response(decision);
                        resp.headers_mut()
                            .insert(req_id_header.clone(), request_id_val.clone());
                        cors.apply_headers(&parts.headers, resp.headers_mut(), false);
                        finish_request(
                            state,
                            resp.status().as_u16(),
                            start,
                            preflight_ep.map(Arc::as_ref),
                            client_ip,
                            &parts,
                            &request_id_val,
                        );
                        return Ok(resp);
                    }
                }

                let mut resp = Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .header(req_id_header, request_id_val.clone())
                    .body(full_body(Bytes::new()))
                    .unwrap();
                cors.apply_headers(&parts.headers, resp.headers_mut(), true);
                finish_request(
                    state,
                    resp.status().as_u16(),
                    start,
                    preflight_ep.map(Arc::as_ref),
                    client_ip,
                    &parts,
                    &request_id_val,
                );
                return Ok(resp);
            }
        }
    }

    let (mut resp, matched_ep) = if state.config.tracing_enabled {
        // Resolve route once when tracing is enabled and pass into dispatch_request (no double lookup).
        let req_host = if state.router.has_host_routes() {
            extract_request_host(&parts)
        } else {
            None
        };
        let pre_matched = state.router.find_for_request(
            is_tls,
            req_host,
            &parts.method,
            path,
            &parts.headers,
            parts.uri.query(),
        );
        let parent_cx = crate::telemetry::extract_parent_context(
            &parts.headers,
            state.config.trust_incoming_trace,
        );
        let rid = request_id_val.to_str().unwrap_or("-");
        let client_ip_str = client_ip.to_string();
        let server_addr_owned: Option<String> = extract_request_host(&parts).and_then(|raw| {
            crate::router::with_normalized_host(raw, |h| Some(h.to_string()))
                .or_else(|| Some(raw.to_string()))
        });
        let server_addr = server_addr_owned.as_deref().unwrap_or("");
        let route_template = pre_matched
            .as_ref()
            .map(|m| m.endpoint.path.as_str())
            .or_else(|| {
                if state.router.default_backend().is_some()
                    && state
                        .router
                        .allowed_methods_for_request(
                            is_tls,
                            req_host,
                            path,
                            &parts.headers,
                            parts.uri.query(),
                        )
                        .is_empty()
                {
                    Some("DEFAULT")
                } else {
                    None
                }
            });
        let span_name = match route_template {
            Some(route) => format!("{} {route}", parts.method),
            None => parts.method.to_string(),
        };
        let server_span = match route_template {
            Some(route) => tracing::info_span!(
                "http_request",
                otel.name = span_name.as_str(),
                otel.kind = "server",
                http.request.method = %parts.method,
                http.route = route,
                server.address = server_addr,
                http.response.status_code = tracing::field::Empty,
                client.address = %client_ip_str,
                request.id = rid,
            ),
            None => tracing::info_span!(
                "http_request",
                otel.name = span_name.as_str(),
                otel.kind = "server",
                http.request.method = %parts.method,
                server.address = server_addr,
                http.response.status_code = tracing::field::Empty,
                client.address = %client_ip_str,
                request.id = rid,
            ),
        };
        let _ = server_span.set_parent(parent_cx);
        let (resp, matched_ep) = dispatch_request(
            state,
            PreMatch::Resolved(pre_matched),
            &parts,
            body,
            peer_ip,
            peer_ip_header,
            client_ip,
            is_l7_trusted,
            validated_host,
            is_tls,
            client_cert,
            client_upgrade,
            ws_tracker,
            req_id_header,
            &request_id_val,
        )
        .instrument(server_span.clone())
        .await;
        server_span.record("http.response.status_code", resp.status().as_u16() as i64);
        (resp, matched_ep)
    } else {
        dispatch_request(
            state,
            PreMatch::Unresolved,
            &parts,
            body,
            peer_ip,
            peer_ip_header,
            client_ip,
            is_l7_trusted,
            validated_host,
            is_tls,
            client_cert,
            client_upgrade,
            ws_tracker,
            req_id_header,
            &request_id_val,
        )
        .await
    };

    // Attach correlation ID & effective CORS headers (per-endpoint or global fallback)
    if !resp.headers().contains_key(req_id_header) {
        resp.headers_mut()
            .insert(req_id_header.clone(), request_id_val.clone());
    }
    let effective_cors = match &matched_ep {
        Some(ep) => ep.cors.as_ref(),
        None => {
            let req_host = if state.router.has_host_routes() {
                validated_host
            } else {
                None
            };
            match state
                .router
                .find_for_preflight_protocol(is_tls, req_host, path, None)
            {
                Some(ep) => ep.cors.as_ref(),
                None => state.config.cors.as_ref(),
            }
        }
    };
    if let Some(cors) = effective_cors {
        cors.apply_headers(&parts.headers, resp.headers_mut(), false);
    }

    finish_request(
        state,
        resp.status().as_u16(),
        start,
        matched_ep.as_deref(),
        client_ip,
        &parts,
        &request_id_val,
    );
    Ok(resp)
}

#[inline]
fn extract_request_host(parts: &http::request::Parts) -> Option<&str> {
    if let Some(hv) = parts.headers.get(HOST) {
        hv.to_str().ok()
    } else {
        parts.uri.authority().map(|a| a.as_str())
    }
}

/// Fast byte-level RFC 9112 §3.2 / RFC 9113 §8.3.1 `Host` / `:authority` validation for
/// non-host-scoped routes: identical rejection semantics without a redundant `to_str()` scan.
#[inline]
fn validate_request_host_only(parts: &http::request::Parts) -> Result<(), &'static str> {
    let mut host_iter = parts.headers.get_all(HOST).iter();
    let host_bytes = match host_iter.next() {
        Some(hv) => {
            if host_iter.next().is_some() {
                return Err("multiple Host headers not permitted");
            }
            Some(hv.as_bytes())
        }
        None => None,
    };
    let uri_auth = parts.uri.authority().map(|a| a.as_str().as_bytes());
    let raw = match (host_bytes, uri_auth) {
        (Some(h), Some(a)) => {
            if !h.eq_ignore_ascii_case(a) {
                return Err("mismatched Host header and request authority");
            }
            Some(h)
        }
        (Some(h), None) => Some(h),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    if let Some(r) = raw {
        if !crate::router::is_valid_request_host_bytes(r) {
            return Err("invalid Host header");
        }
    }
    Ok(())
}

#[inline]
fn extract_validated_request_host(
    parts: &http::request::Parts,
) -> Result<Option<&str>, &'static str> {
    let mut host_iter = parts.headers.get_all(HOST).iter();
    let host_hdr = match host_iter.next() {
        Some(hv) => {
            if host_iter.next().is_some() {
                return Err("multiple Host headers not permitted");
            }
            Some(hv.to_str().map_err(|_| "invalid Host header")?)
        }
        None => None,
    };
    let uri_auth = parts.uri.authority().map(|a| a.as_str());

    let raw = match (host_hdr, uri_auth) {
        (Some(h), Some(a)) => {
            if !h.eq_ignore_ascii_case(a) {
                return Err("mismatched Host header and request authority");
            }
            Some(h)
        }
        (Some(h), None) => Some(h),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    };

    if let Some(r) = raw {
        if !crate::router::is_valid_request_host(r) {
            return Err("invalid Host header");
        }
    }
    Ok(raw)
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn finish_request(
    state: &GatewayState,
    status: u16,
    start: Instant,
    endpoint: Option<&CompiledEndpoint>,
    client_ip: IpAddr,
    parts: &http::request::Parts,
    request_id: &HeaderValue,
) {
    let elapsed_us = start.elapsed().as_micros() as u64;
    state
        .metrics
        .record_response(status, elapsed_us, endpoint.map(|e| e.metrics.as_ref()));

    let log_enabled = endpoint
        .map(|e| e.access_log)
        .unwrap_or(state.config.server.access_log);
    if log_enabled {
        let rid = request_id.to_str().unwrap_or("-");
        let host_str = extract_request_host(parts).unwrap_or("-");
        info!(
            request_id = rid,
            client_ip = %client_ip,
            host = host_str,
            method = %parts.method,
            path = parts.uri.path(),
            status = status,
            latency_ms = (elapsed_us as f64) / 1000.0,
            "http_request"
        );
    }
}

/// Stack-allocated fixed buffer implementing `fmt::Write` to avoid heap `String` formatting.
struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    #[inline]
    fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> std::fmt::Write for StackBuf<N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

#[inline]
pub fn ip_to_header_value(ip: IpAddr) -> HeaderValue {
    let mut buf = StackBuf::<48>::new();
    let _ = write!(&mut buf, "{ip}");
    HeaderValue::from_bytes(buf.as_bytes()).unwrap()
}

#[inline]
fn resolve_effective_scheme(
    parts: &http::request::Parts,
    is_tls: bool,
    is_trusted: bool,
) -> &'static str {
    let derived = if is_tls { "https" } else { "http" };
    if is_trusted {
        // Respect multi-header / comma-separated X-Forwarded-Proto by taking the rightmost hop.
        let last_proto = parts
            .headers
            .get_all("x-forwarded-proto")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').next())
            .map(str::trim);
        match last_proto {
            Some(p) if p.eq_ignore_ascii_case("https") => "https",
            Some(p) if p.eq_ignore_ascii_case("http") => "http",
            _ => derived,
        }
    } else {
        derived
    }
}

/// Build gateway-controlled forwarding headers (never forwarding spoofed client values).
/// When `is_trusted` is true (peer is in `trusted_proxies` and not PROXY `LOCAL`/`UNKNOWN`),
/// existing `X-Forwarded-For` chain is extended and valid `X-Forwarded-Proto` (`http`/`https`)
/// and `X-Forwarded-Host` values are preserved.
#[allow(clippy::too_many_arguments)]
fn build_forwarding_headers(
    parts: &http::request::Parts,
    peer_ip: IpAddr,
    peer_ip_header: &HeaderValue,
    client_ip: IpAddr,
    is_trusted: bool,
    is_tls: bool,
    normalize_xf_host: bool,
) -> SmallVec<[(HeaderName, HeaderValue); 4]> {
    let mut hdrs = SmallVec::new();

    // X-Forwarded-For: combine ALL incoming XFF headers (RFC 9110 §5.3) when peer_ip is trusted,
    // then append peer_ip so a second header appended by an upstream proxy is never dropped.
    let xff_val = if is_trusted {
        let mut xff_iter = parts.headers.get_all("x-forwarded-for").iter();
        match (xff_iter.next(), xff_iter.next()) {
            (None, _) => Some(peer_ip_header.clone()),
            (Some(only), None) => match only.to_str().ok().map(str::trim) {
                Some(existing) if !existing.is_empty() => {
                    let mut stack = StackBuf::<256>::new();
                    if write!(&mut stack, "{existing}, {peer_ip}").is_ok() {
                        HeaderValue::from_bytes(stack.as_bytes()).ok()
                    } else {
                        let s = format!("{existing}, {peer_ip}");
                        HeaderValue::from_str(&s).ok()
                    }
                }
                _ => Some(peer_ip_header.clone()),
            },
            (Some(first), Some(second)) => {
                let mut combined = String::new();
                let mut invalid_utf8 = false;
                for hv in std::iter::once(first)
                    .chain(std::iter::once(second))
                    .chain(xff_iter)
                {
                    match hv.to_str() {
                        Ok(s) => {
                            let t = s.trim();
                            if !t.is_empty() {
                                if !combined.is_empty() {
                                    combined.push_str(", ");
                                }
                                combined.push_str(t);
                            }
                        }
                        Err(_) => {
                            invalid_utf8 = true;
                            break;
                        }
                    }
                }
                if invalid_utf8 || combined.is_empty() {
                    Some(peer_ip_header.clone())
                } else {
                    let _ = write!(&mut combined, ", {peer_ip}");
                    HeaderValue::from_str(&combined).ok()
                }
            }
        }
    } else {
        Some(peer_ip_header.clone())
    };
    if let Some(hv) = xff_val {
        hdrs.push((HeaderName::from_static("x-forwarded-for"), hv));
    }

    // X-Forwarded-Proto: trust valid http/https from trusted proxy, otherwise derive from TLS state
    let proto = resolve_effective_scheme(parts, is_tls, is_trusted);
    hdrs.push((
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(proto),
    ));

    // X-Forwarded-Host: preserve validated host from trusted proxy when present, otherwise use Host / authority
    let trusted_xf_host = if is_trusted {
        parts
            .headers
            .get_all("x-forwarded-host")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty() && crate::router::is_valid_request_host(s))
            .and_then(|s| HeaderValue::from_str(s).ok())
    } else {
        None
    };

    if let Some(xf_host) = trusted_xf_host {
        hdrs.push((HeaderName::from_static("x-forwarded-host"), xf_host));
    } else if normalize_xf_host {
        if let Some(raw_host) = extract_request_host(parts) {
            let norm_hv = crate::router::with_normalized_host(raw_host, |norm| {
                HeaderValue::from_str(norm).ok()
            })
            .or_else(|| HeaderValue::from_str(raw_host).ok());
            if let Some(hv) = norm_hv {
                hdrs.push((HeaderName::from_static("x-forwarded-host"), hv));
            }
        }
    } else if let Some(host) = parts.headers.get(HOST) {
        hdrs.push((HeaderName::from_static("x-forwarded-host"), host.clone()));
    } else if let Some(auth) = parts.uri.authority() {
        if let Ok(hv) = HeaderValue::from_str(auth.as_str()) {
            hdrs.push((HeaderName::from_static("x-forwarded-host"), hv));
        }
    }

    // X-Real-IP: resolved client IP (reuse pre-formatted peer_ip_header when client_ip == peer_ip)
    let real_ip_val = if client_ip == peer_ip {
        peer_ip_header.clone()
    } else {
        ip_to_header_value(client_ip)
    };
    hdrs.push((HeaderName::from_static("x-real-ip"), real_ip_val));

    hdrs
}

/// Build a deterministic cache key including method, path, filtered query, and allowlisted
/// forwarded request headers (always excluding `request_id_header`).
fn build_cache_key(
    endpoint: &CompiledEndpoint,
    effective_method: &Method,
    parts: &http::request::Parts,
    filtered_query: Option<&str>,
    req_id_header: &HeaderName,
    is_trusted_proxy: bool,
) -> String {
    let path = parts.uri.path();
    let mut key = String::with_capacity(path.len() + 64);
    key.push_str(effective_method.as_str());
    key.push(':');
    key.push_str(path);
    if let Some(q) = filtered_query {
        key.push('?');
        key.push_str(q);
    }

    if let HeaderFilter::AllowList { sorted, .. } = &endpoint.input_headers {
        let conn_nominated = parse_connection_headers(&parts.headers);
        let is_json = endpoint.output_encoding == OutputEncoding::Json;
        for name in sorted {
            if name == req_id_header {
                continue;
            }
            let lower = name.as_str();
            if is_hop_by_hop_header(lower)
                || is_forwarding_header(lower)
                || (is_json && lower == "accept-encoding")
                || conn_nominated.iter().any(|h| h == name)
                || (!endpoint.remove_request_headers.is_empty()
                    && endpoint.remove_request_headers.iter().any(|h| h == name))
            {
                continue;
            }
            for val in parts.headers.get_all(name) {
                key.push('\n');
                key.push_str(lower);
                key.push(':');
                key.push_str(&String::from_utf8_lossy(val.as_bytes()));
            }
        }
    }

    if endpoint.has_preserve_host {
        if let Some(hv) = parts.headers.get(HOST) {
            key.push_str("\nhost:");
            for ch in String::from_utf8_lossy(hv.as_bytes()).chars() {
                key.push(ch.to_ascii_lowercase());
            }
        } else if let Some(auth) = parts.uri.authority() {
            key.push_str("\nhost:");
            for ch in auth.as_str().chars() {
                key.push(ch.to_ascii_lowercase());
            }
        }
    } else if endpoint.cache_varies_by_host {
        if let Some(raw_host) = extract_request_host(parts) {
            let appended = crate::router::with_normalized_host(raw_host, |norm| {
                key.push_str("\nhost:");
                key.push_str(norm);
                Some(())
            });
            if appended.is_none() {
                key.push_str("\nhost:");
                for ch in raw_host.chars() {
                    key.push(ch.to_ascii_lowercase());
                }
            }
        }
    }

    if is_trusted_proxy {
        if let Some(xfh) = parts
            .headers
            .get_all("x-forwarded-host")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty() && crate::router::is_valid_request_host(s))
        {
            key.push_str("\nxfh:");
            for ch in xfh.chars() {
                key.push(ch.to_ascii_lowercase());
            }
        }
    }

    key
}

enum PreMatch<'a> {
    Unresolved,
    Resolved(Option<RouteMatch<'a>>),
}

/// Out-of-line boxed helper for async-IO auth (JWKS/introspection) or `jwt_claim` rate limiting
/// so `dispatch_request` keeps a minimal Future frame for static JWT, API key, and unauthenticated routes.
#[inline(never)]
async fn authenticate_out_of_line(
    auth: &crate::middleware::auth::CompiledAuth,
    headers: &HeaderMap,
    client: &UpstreamClient,
    authz: Option<&crate::middleware::auth::CompiledAuthorization>,
    rl_claim_path: Option<&[String]>,
    deadline: Option<tokio::time::Instant>,
) -> Result<
    Result<
        (
            SmallVec<[(HeaderName, HeaderValue); 4]>,
            Option<IdentityBucketKey>,
        ),
        AuthError,
    >,
    tokio::time::error::Elapsed,
> {
    if let Some(dl) = deadline {
        tokio::time::timeout_at(
            dl,
            auth.authenticate_with_authz_and_rl_claim(headers, client, authz, rl_claim_path),
        )
        .await
    } else {
        Ok(auth
            .authenticate_with_authz_and_rl_claim(headers, client, authz, rl_claim_path)
            .await)
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_request<'a>(
    state: &'a GatewayState,
    pre_match: PreMatch<'a>,
    parts: &'a http::request::Parts,
    incoming_body: Incoming,
    peer_ip: IpAddr,
    peer_ip_header: &HeaderValue,
    client_ip: IpAddr,
    is_l7_trusted: bool,
    validated_host: Option<&'a str>,
    is_tls: bool,
    client_cert: Option<&ClientCertIdentity>,
    client_upgrade: Option<OnUpgrade>,
    ws_tracker: Option<&WsTunnelTracker>,
    req_id_header: &HeaderName,
    request_id_val: &HeaderValue,
) -> (Response<ProxyBody>, Option<Arc<CompiledEndpoint>>) {
    // 1. Route matching (reuses pre-resolved match when tracing is enabled; zero extra state when disabled)
    let path = parts.uri.path();
    let matched_opt = match pre_match {
        PreMatch::Resolved(m) => m,
        PreMatch::Unresolved => {
            let req_host = if state.router.has_host_routes() {
                validated_host.or_else(|| extract_request_host(parts))
            } else {
                None
            };
            state.router.find_for_request(
                is_tls,
                req_host,
                &parts.method,
                path,
                &parts.headers,
                parts.uri.query(),
            )
        }
    };
    let matched = match matched_opt {
        Some(m) => m,
        None => {
            let req_host = if state.router.has_host_routes() {
                validated_host.or_else(|| extract_request_host(parts))
            } else {
                None
            };
            let allowed = state.router.allowed_methods_for_request(
                is_tls,
                req_host,
                path,
                &parts.headers,
                parts.uri.query(),
            );
            if !allowed.is_empty() {
                // Apply global rate limit before returning 405 Method Not Allowed
                if let Some(rl) = &state.config.global_rate_limit {
                    let decision = match rl {
                        EffectiveRateLimiter::Local(l) => {
                            l.check_pre_auth(client_ip, &parts.headers)
                        }
                        EffectiveRateLimiter::Cluster(c) => {
                            match c.try_check_pre_auth_sync(client_ip, &parts.headers) {
                                Some(d) => d,
                                None => {
                                    Box::pin(c.check_exact_pre_auth(client_ip, &parts.headers))
                                        .await
                                }
                            }
                        }
                    };
                    if !decision.allowed {
                        state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                        return (rate_limit_response(decision), None);
                    }
                }
                let mut r = error_json(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
                let allow_str = allowed
                    .iter()
                    .map(Method::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                if let Ok(hv) = HeaderValue::from_str(&allow_str) {
                    r.headers_mut().insert(ALLOW, hv);
                }
                return (r, None);
            }

            if let Some(def_ep) = state.router.default_backend() {
                RouteMatch {
                    endpoint: def_ep,
                    params: SmallVec::new(),
                    head_fallback_to_get: false,
                }
            } else {
                // Apply global rate limit on unmatched routes to protect against 404 floods
                if let Some(rl) = &state.config.global_rate_limit {
                    let decision = match rl {
                        EffectiveRateLimiter::Local(l) => {
                            l.check_pre_auth(client_ip, &parts.headers)
                        }
                        EffectiveRateLimiter::Cluster(c) => {
                            match c.try_check_pre_auth_sync(client_ip, &parts.headers) {
                                Some(d) => d,
                                None => {
                                    Box::pin(c.check_exact_pre_auth(client_ip, &parts.headers))
                                        .await
                                }
                            }
                        }
                    };
                    if !decision.allowed {
                        state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                        return (rate_limit_response(decision), None);
                    }
                }
                return (
                    error_json(StatusCode::NOT_FOUND, "endpoint not found"),
                    None,
                );
            }
        }
    };

    let endpoint = matched.endpoint;
    let matched_ep = Some(Arc::clone(endpoint));
    let is_head = parts.method == Method::HEAD;
    let upstream_method = if matched.head_fallback_to_get {
        &Method::GET
    } else {
        &parts.method
    };
    // Capture the shared endpoint deadline lazily on the first async I/O boundary (cluster Exact
    // rate-limit Redis I/O, async auth, cache miss/stale, or body/upstream execution) so local fast
    // paths (redirects, static errors, warm L1 cache hits, sync auth/rate-limit/413 rejections)
    // avoid a clock_gettime syscall.
    let mut endpoint_deadline: Option<tokio::time::Instant> = None;

    // 2. Validate route parameters (Template) or full request path (Prefix / default_backend)
    //    against path traversal, repeated slashes (`//`), and unsafe percent-encodings.
    if endpoint.needs_path_validation {
        if let Err(msg) = validate_request_path(path) {
            return (error_json(StatusCode::BAD_REQUEST, msg), matched_ep);
        }
    }
    for &(name, val) in &matched.params {
        if let Err(msg) = validate_route_param(val, endpoint.is_catch_all_param(name)) {
            return (error_json(StatusCode::BAD_REQUEST, msg), matched_ep);
        }
    }

    // 3. Pre-auth rate limit (`global`, `ip`, `header`) — rejects floods before auth crypto/IO
    if let Some(rl) = &endpoint.rate_limit {
        if !rl.local().is_post_auth() {
            let decision = match rl {
                EffectiveRateLimiter::Local(l) => l.check_pre_auth(client_ip, &parts.headers),
                EffectiveRateLimiter::Cluster(c) => {
                    match c.try_check_pre_auth_sync(client_ip, &parts.headers) {
                        Some(d) => d,
                        None => {
                            endpoint_deadline.get_or_insert_with(|| {
                                tokio::time::Instant::now() + endpoint.timeout
                            });
                            Box::pin(c.check_exact_pre_auth(client_ip, &parts.headers)).await
                        }
                    }
                }
            };
            if !decision.allowed {
                state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                return (rate_limit_response(decision), matched_ep);
            }
        }
    }

    // 4. Effective authentication & per-route authorization + post-auth identity rate limit (`api_key` / `jwt_claim`).
    //    `rl_claim_identity` stays scoped inside this block so it never bloats `dispatch_request` across upstream `.await`.
    let mut propagated_headers: SmallVec<[(HeaderName, HeaderValue); 4]> =
        if let Some(auth) = &endpoint.auth {
            if let Err(reason) = auth.check_mtls(client_cert) {
                state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                return (error_json(StatusCode::FORBIDDEN, reason), matched_ep);
            }
            let rl_claim_path = endpoint
                .rate_limit
                .as_ref()
                .and_then(|rl| rl.local().claim_path());
            let (hdrs, rl_claim_identity) = if auth.has_async_io() || rl_claim_path.is_some() {
                let dl = auth.has_async_io().then(|| {
                    *endpoint_deadline
                        .get_or_insert_with(|| tokio::time::Instant::now() + endpoint.timeout)
                });
                match Box::pin(authenticate_out_of_line(
                    auth,
                    &parts.headers,
                    &state.client,
                    endpoint.authorization.as_ref(),
                    rl_claim_path,
                    dl,
                ))
                .await
                {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(AuthError::Unauthorized(reason))) => {
                        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                        return (error_json(StatusCode::UNAUTHORIZED, reason), matched_ep);
                    }
                    Ok(Err(AuthError::Forbidden {
                        message,
                        www_authenticate,
                    })) => {
                        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                        let mut resp = error_json(StatusCode::FORBIDDEN, message);
                        if let Some(hdr) = www_authenticate {
                            resp.headers_mut().insert(WWW_AUTHENTICATE, hdr);
                        }
                        return (resp, matched_ep);
                    }
                    Ok(Err(AuthError::ServiceUnavailable(reason))) => {
                        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                        return (
                            error_json(StatusCode::SERVICE_UNAVAILABLE, reason),
                            matched_ep,
                        );
                    }
                    Err(_) => {
                        return (
                            error_json(StatusCode::GATEWAY_TIMEOUT, "endpoint timeout exceeded"),
                            matched_ep,
                        );
                    }
                }
            } else {
                match auth
                    .authenticate_with_authz(
                        &parts.headers,
                        &state.client,
                        endpoint.authorization.as_ref(),
                    )
                    .await
                {
                    Ok(hdrs) => (hdrs, None),
                    Err(AuthError::Unauthorized(reason)) => {
                        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                        return (error_json(StatusCode::UNAUTHORIZED, reason), matched_ep);
                    }
                    Err(AuthError::Forbidden {
                        message,
                        www_authenticate,
                    }) => {
                        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                        let mut resp = error_json(StatusCode::FORBIDDEN, message);
                        if let Some(hdr) = www_authenticate {
                            resp.headers_mut().insert(WWW_AUTHENTICATE, hdr);
                        }
                        return (resp, matched_ep);
                    }
                    Err(AuthError::ServiceUnavailable(reason)) => {
                        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                        return (
                            error_json(StatusCode::SERVICE_UNAVAILABLE, reason),
                            matched_ep,
                        );
                    }
                }
            };

            // 4b. Post-auth identity rate limit (`api_key`, `jwt_claim`) — only verified callers enter the table
            if let Some(rl) = &endpoint.rate_limit {
                if rl.local().is_post_auth() {
                    let key = match rl.local().strategy() {
                        crate::config::RateLimitStrategy::ApiKey => auth
                            .api_key_header()
                            .and_then(|hn| parts.headers.get(hn))
                            .map(|v| v.as_bytes().trim_ascii())
                            .filter(|b| !b.is_empty())
                            .map(IdentityBucketKey::from_identity_bytes)
                            .unwrap_or_else(|| IdentityBucketKey::from_ip(client_ip)),
                        crate::config::RateLimitStrategy::JwtClaim => rl_claim_identity
                            .unwrap_or_else(|| IdentityBucketKey::from_ip(client_ip)),
                        _ => IdentityBucketKey::from_ip(client_ip),
                    };
                    let decision = match rl {
                        EffectiveRateLimiter::Local(l) => l.check_with_identity(key),
                        EffectiveRateLimiter::Cluster(c) => match c.try_check_identity_sync(key) {
                            Some(d) => d,
                            None => {
                                endpoint_deadline.get_or_insert_with(|| {
                                    tokio::time::Instant::now() + endpoint.timeout
                                });
                                Box::pin(c.check_exact_identity(key)).await
                            }
                        },
                    };
                    if !decision.allowed {
                        state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                        return (rate_limit_response(decision), matched_ep);
                    }
                }
            }
            hdrs
        } else {
            SmallVec::new()
        };

    // Propagate verified mTLS client identity headers upstream (client-supplied copies are always stripped)
    if let Some(cert) = client_cert {
        propagated_headers.push((
            HeaderName::from_static("x-client-cert-subject"),
            cert.subject_header.clone(),
        ));
        if let Some(san_hdr) = &cert.san_header {
            propagated_headers.push((
                HeaderName::from_static("x-client-cert-san"),
                san_hdr.clone(),
            ));
        }
    }

    // Always propagate correlation Request ID to backends
    propagated_headers.push((req_id_header.clone(), request_id_val.clone()));

    // 4c. Synthetic static error response (e.g. Gateway API RefNotPermitted / BackendNotFound / 0 ready pods)
    if let Some(status) = endpoint.static_status {
        let mut resp = error_json(
            status,
            status.canonical_reason().unwrap_or("backend unavailable"),
        );
        endpoint.apply_response_headers(resp.headers_mut());
        return (resp, matched_ep);
    }

    // 4d. Per-endpoint built-in HTTP redirect (Gateway API `RequestRedirect` compatible)
    if let Some(redirect) = &endpoint.redirect {
        let incoming_scheme = resolve_effective_scheme(parts, is_tls, is_l7_trusted);
        let need_incoming_host = redirect.hostname.is_none()
            || (redirect.port.is_none()
                && redirect
                    .scheme
                    .as_deref()
                    .is_none_or(|s| s == incoming_scheme));
        let req_host = if need_incoming_host {
            if let Some(h) = validated_host {
                Some(h)
            } else {
                match extract_validated_request_host(parts) {
                    Ok(Some(h)) => Some(h),
                    Ok(None) if redirect.hostname.is_none() => {
                        return (
                            error_json(StatusCode::BAD_REQUEST, "missing Host header for redirect"),
                            matched_ep,
                        );
                    }
                    Ok(None) => None,
                    Err(msg) => return (error_json(StatusCode::BAD_REQUEST, msg), matched_ep),
                }
            }
        } else {
            None
        };
        let Some(location) =
            redirect.build_location(incoming_scheme, req_host, path, parts.uri.query())
        else {
            return (
                error_json(StatusCode::BAD_REQUEST, "invalid redirect Location target"),
                matched_ep,
            );
        };
        let mut resp = Response::builder()
            .status(redirect.status)
            .header(LOCATION, location)
            .body(full_body(Bytes::new()))
            .unwrap();
        endpoint.apply_response_headers(resp.headers_mut());
        return (resp, matched_ep);
    }

    // 5. Filtered query string & cache key
    // Bypass cache when endpoint has auth or a verified client cert (prevent cross-identity leaks)
    // or wildcard input_headers "*" (prevent unbounded cache cardinality).
    let filtered_query = endpoint.input_query_strings.filter_query(parts.uri.query());
    let is_cacheable = endpoint.cache.is_some()
        && endpoint.auth.is_none()
        && client_cert.is_none()
        && !matches!(endpoint.input_headers, HeaderFilter::All)
        && client_upgrade.is_none()
        && (parts.method == Method::GET || parts.method == Method::HEAD);

    let cache_key = if is_cacheable {
        Some(build_cache_key(
            endpoint,
            upstream_method,
            parts,
            filtered_query.as_deref(),
            req_id_header,
            is_l7_trusted,
        ))
    } else {
        None
    };

    // 6. Check stateless in-memory response cache (Arc<CachedResponse> + memoized compressed body).
    //    Warm HIT runs inline with zero extra allocations; cold STALE / MISS singleflight paths
    //    are boxed out-of-line so uncached routes (`noop`/`transform`/`fanout`/`secure`) keep a
    //    compact `dispatch_request` Future frame.
    let mut coalesce_leader: Option<Box<InFlightLeader>> = None;
    if let (Some(cache), Some(key)) = (&endpoint.cache, &cache_key) {
        match cache.lookup(key) {
            CacheLookup::Fresh(cached) => {
                state.metrics.inc_cache_hit();
                let resp =
                    build_cached_response(endpoint, &parts.headers, is_head, &cached, "HIT").await;
                return (resp, matched_ep);
            }
            initial_miss_or_stale => {
                let dl = *endpoint_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + endpoint.timeout);
                match Box::pin(resolve_cache_miss_or_stale(
                    state,
                    endpoint,
                    cache,
                    key,
                    initial_miss_or_stale,
                    parts,
                    peer_ip,
                    peer_ip_header,
                    client_ip,
                    is_l7_trusted,
                    is_tls,
                    upstream_method,
                    &propagated_headers,
                    &matched.params,
                    filtered_query.as_deref(),
                    is_head,
                    dl,
                ))
                .await
                {
                    CacheMissResolution::Serve(resp) => return (resp, matched_ep),
                    CacheMissResolution::FetchAsLeader(leader) => {
                        coalesce_leader = Some(Box::new(leader));
                    }
                    CacheMissResolution::FetchUncoalesced => {}
                }
            }
        }
    }

    // 7. Prepare incoming request body:
    // - `no-op` mode streams request bodies directly to upstream without buffering (checking
    //   Content-Length up front for fast 413 and enforcing max_body_bytes incrementally while streaming).
    // - `json` mode (or an eligible traffic mirror sample) buffers the incoming body so it can be shared.
    let max_body = endpoint.max_body_bytes;
    let body_not_ended = !incoming_body.is_end_stream();
    let has_incoming_body = client_upgrade.is_none() && body_not_ended;
    // Do NOT gate Content-Length on `client_upgrade.is_none()` so spoofed WebSocket upgrade headers
    // carrying a huge Content-Length still trigger immediate pre-flight 413 rejection before upstream.
    let parsed_content_length = if body_not_ended {
        parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
    } else {
        None
    };

    // Always enforce fast pre-flight 413 BEFORE deciding whether to buffer for mirroring
    if let Some(cl) = parsed_content_length {
        if cl > max_body {
            return (
                error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ),
                matched_ep,
            );
        }
    }

    let endpoint_deadline =
        endpoint_deadline.unwrap_or_else(|| tokio::time::Instant::now() + endpoint.timeout);

    // Never pre-buffer streaming gRPC requests without Content-Length (prevents bidi stream deadlock)
    // or request bodies larger than MAX_MIRROR_BODY_BYTES (prevents mirror RAM amplification).
    // Only inspect Content-Type and mirror permits when the endpoint actually configures a mirror.
    let mirror_target = if let Some(mirror) = &endpoint.mirror {
        let is_unbounded_grpc_stream = has_incoming_body
            && parsed_content_length.is_none()
            && is_grpc_content_type(&parts.headers);
        let mirror_body_too_large =
            parsed_content_length.is_some_and(|cl| cl > MAX_MIRROR_BODY_BYTES);
        if client_upgrade.is_none()
            && !is_unbounded_grpc_stream
            && !mirror_body_too_large
            && state.mirror_semaphore.available_permits() > 0
            && mirror.should_mirror()
        {
            Some(Arc::clone(mirror))
        } else {
            None
        }
    } else {
        None
    };

    enum PreparedReqBody {
        Buffered(Bytes),
        Passthrough(PassthroughReqBody),
    }

    let mut mirror_body: Option<Bytes> = None;
    let prepared_body = match endpoint.output_encoding {
        OutputEncoding::NoOp => {
            if client_upgrade.is_some() || incoming_body.is_end_stream() {
                if mirror_target.is_some() {
                    mirror_body = Some(Bytes::new());
                }
                PreparedReqBody::Passthrough(PassthroughReqBody::Empty)
            } else if mirror_target.is_some()
                && (max_body <= MAX_MIRROR_BODY_BYTES || parsed_content_length.is_some())
            {
                let req_body = match tokio::time::timeout_at(
                    endpoint_deadline,
                    read_incoming_body(incoming_body, max_body),
                )
                .await
                {
                    Ok(Ok(b)) => b,
                    Ok(Err(status)) => {
                        return (
                            error_json(status, "request body too large or unreadable"),
                            matched_ep,
                        );
                    }
                    Err(_) => {
                        return (
                            error_json(StatusCode::REQUEST_TIMEOUT, "request body read timed out"),
                            matched_ep,
                        );
                    }
                };
                if req_body.len() <= MAX_MIRROR_BODY_BYTES {
                    mirror_body = Some(req_body.clone());
                }
                PreparedReqBody::Passthrough(PassthroughReqBody::Buffered(req_body))
            } else {
                PreparedReqBody::Passthrough(PassthroughReqBody::Stream(incoming_body))
            }
        }
        OutputEncoding::Json => {
            let req_body = if client_upgrade.is_some() || incoming_body.is_end_stream() {
                Bytes::new()
            } else {
                match tokio::time::timeout_at(
                    endpoint_deadline,
                    read_incoming_body(incoming_body, max_body),
                )
                .await
                {
                    Ok(Ok(b)) => b,
                    Ok(Err(status)) => {
                        return (
                            error_json(status, "request body too large or unreadable"),
                            matched_ep,
                        );
                    }
                    Err(_) => {
                        return (
                            error_json(StatusCode::REQUEST_TIMEOUT, "request body read timed out"),
                            matched_ep,
                        );
                    }
                }
            };
            if mirror_target.is_some() && req_body.len() <= MAX_MIRROR_BODY_BYTES {
                mirror_body = Some(req_body.clone());
            }
            PreparedReqBody::Buffered(req_body)
        }
    };

    // 8. Build gateway-controlled forwarding headers (client-supplied ones are always stripped)
    let normalize_xf_host =
        is_cacheable && !endpoint.has_preserve_host && !endpoint.hosts.is_empty();
    let forwarding_headers = build_forwarding_headers(
        parts,
        peer_ip,
        peer_ip_header,
        client_ip,
        is_l7_trusted,
        is_tls,
        normalize_xf_host,
    );

    // 8b. Acquire bounded permit AFTER body readiness (prevents slow-loris permit starvation) and spawn mirror
    if let (Some(mirror), Some(m_body)) = (mirror_target, mirror_body) {
        if let Ok(permit) = state.mirror_semaphore.clone().try_acquire_owned() {
            spawn_mirror_request(
                state,
                endpoint,
                mirror,
                permit,
                upstream_method,
                path,
                &parts.headers,
                parts.uri.authority(),
                &forwarding_headers,
                &propagated_headers,
                &matched.params,
                filtered_query.as_deref(),
                m_body,
            );
        }
    }

    // 9. Execute backend proxy bounded by endpoint_deadline.
    // Inner backend attempts clamp strictly to `endpoint_deadline` so they fire first and
    // record circuit breaker failures deterministically; the outer deadline carries a small
    // safety-net margin so it never races with the inner timer on the same tick.
    enum ExecOutput {
        Buffered {
            status: StatusCode,
            headers: HeaderMap,
            body: Bytes,
            upstream_cacheable: bool,
        },
        Stream {
            status: StatusCode,
            headers: HeaderMap,
            body: ProxyBody,
        },
    }

    let outer_safety_deadline = endpoint_deadline + Duration::from_millis(50);
    let exec_result = tokio::time::timeout_at(outer_safety_deadline, async {
        match prepared_body {
            PreparedReqBody::Passthrough(req_body) => {
                let backend0 = &endpoint.backends[0];
                let upstream_client =
                    backend0
                        .client
                        .as_deref()
                        .unwrap_or(if backend0.http2_only {
                            &state.h2_client
                        } else {
                            &state.client
                        });
                let res = execute_passthrough(
                    upstream_client,
                    &state.metrics,
                    endpoint,
                    upstream_method,
                    path,
                    &parts.headers,
                    parts.uri.authority(),
                    &forwarding_headers,
                    &propagated_headers,
                    &matched.params,
                    filtered_query.as_deref(),
                    req_body,
                    client_upgrade,
                    ws_tracker,
                    is_cacheable,
                    is_head && !(is_cacheable && matched.head_fallback_to_get),
                    max_body,
                    endpoint_deadline,
                    state.config.tracing_enabled,
                )
                .await?;
                match res.body {
                    PassthroughBody::Buffered(body) => {
                        let upstream_cacheable = is_response_cacheable_for_endpoint(
                            &res.headers,
                            endpoint,
                            req_id_header,
                            &parts.headers,
                        );
                        Ok::<_, aggregate::BackendCallError>(ExecOutput::Buffered {
                            status: res.status,
                            headers: res.headers,
                            body,
                            upstream_cacheable,
                        })
                    }
                    PassthroughBody::Stream(body) => Ok(ExecOutput::Stream {
                        status: res.status,
                        headers: res.headers,
                        body,
                    }),
                }
            }
            PreparedReqBody::Buffered(req_body) => {
                let res = execute_aggregate(
                    &state.client,
                    &state.h2_client,
                    &state.metrics,
                    endpoint,
                    upstream_method,
                    path,
                    &parts.headers,
                    parts.uri.authority(),
                    &forwarding_headers,
                    &propagated_headers,
                    &matched.params,
                    filtered_query.as_deref(),
                    &req_body,
                    req_id_header,
                    max_body,
                    endpoint_deadline,
                    state.config.tracing_enabled,
                )
                .await?;
                let mut headers = HeaderMap::with_capacity(
                    endpoint.response_headers.len() + endpoint.set_response_headers.len() + 3,
                );
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                Ok(ExecOutput::Buffered {
                    status: res.status,
                    headers,
                    body: res.body,
                    upstream_cacheable: res.upstream_cacheable,
                })
            }
        }
    })
    .await;

    let output = match exec_result {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => {
            if let Some(leader) = coalesce_leader.take() {
                if err.status == StatusCode::GATEWAY_TIMEOUT {
                    // Timeout: drop leader so any waiter with remaining deadline can take over.
                    drop(leader);
                } else {
                    // Upstream error response (e.g. 5xx/4xx/502): do not share; waiters proceed uncoalesced.
                    leader.complete_uncacheable();
                }
            }
            return (error_json(err.status, &err.message), matched_ep);
        }
        Err(_) => {
            // Outer endpoint timeout: drop leader so waiters can take over or time out on their own deadline.
            drop(coalesce_leader.take());
            return (
                error_json(StatusCode::GATEWAY_TIMEOUT, "endpoint timeout exceeded"),
                matched_ep,
            );
        }
    };

    match output {
        ExecOutput::Stream {
            status,
            mut headers,
            body,
        } => {
            if let Some(leader) = coalesce_leader.take() {
                leader.complete_uncacheable();
            }
            endpoint.apply_response_headers(&mut headers);
            let resp_body = if is_head {
                drop(body);
                full_body(Bytes::new())
            } else {
                body
            };
            let mut resp = Response::new(resp_body);
            *resp.status_mut() = status;
            *resp.headers_mut() = headers;
            (resp, matched_ep)
        }
        ExecOutput::Buffered {
            status,
            mut headers,
            body,
            upstream_cacheable,
        } => {
            endpoint.apply_response_headers(&mut headers);

            // Store uncompressed response in cache only when status is 2xx and neither upstream
            // nor endpoint response headers forbid caching (Set-Cookie, Cache-Control: no-store/private).
            let mut stored_entry = None;
            if let (Some(cache), Some(key)) = (&endpoint.cache, cache_key) {
                if status.is_success()
                    && upstream_cacheable
                    && is_response_cacheable_for_endpoint(
                        &headers,
                        endpoint,
                        req_id_header,
                        &parts.headers,
                    )
                {
                    if let Some(cluster_cache) = &endpoint.cluster_cache {
                        stored_entry =
                            cache.insert(key.clone(), status, headers.clone(), body.clone());
                        if let Some(entry) = &stored_entry {
                            cluster_cache.put_detached(&key, entry);
                        }
                    } else {
                        stored_entry = cache.insert(key, status, headers.clone(), body.clone());
                    }
                }
            }
            if let Some(leader) = coalesce_leader.take() {
                if let Some(entry) = stored_entry {
                    leader.complete_cached(entry);
                } else {
                    leader.complete_uncacheable();
                }
            }

            if is_cacheable {
                headers.insert(
                    HeaderName::from_static("x-axle-cache"),
                    HeaderValue::from_static("MISS"),
                );
            }

            let out_bytes = maybe_compress_async(
                endpoint.compression.as_ref(),
                &parts.headers,
                &mut headers,
                body,
            )
            .await;
            let resp_body = if is_head {
                if !out_bytes.is_empty() || !headers.contains_key(CONTENT_LENGTH) {
                    headers.insert(CONTENT_LENGTH, HeaderValue::from(out_bytes.len()));
                }
                full_body(Bytes::new())
            } else {
                full_body(out_bytes)
            };
            let mut resp = Response::new(resp_body);
            *resp.status_mut() = status;
            *resp.headers_mut() = headers;
            (resp, matched_ep)
        }
    }
}

enum CacheMissResolution {
    Serve(Response<ProxyBody>),
    FetchAsLeader(InFlightLeader),
    FetchUncoalesced,
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
async fn resolve_cache_miss_or_stale(
    state: &GatewayState,
    endpoint: &Arc<CompiledEndpoint>,
    cache: &Arc<ResponseCache>,
    key: &str,
    initial: CacheLookup,
    parts: &http::request::Parts,
    peer_ip: IpAddr,
    peer_ip_header: &HeaderValue,
    client_ip: IpAddr,
    is_l7_trusted: bool,
    is_tls: bool,
    upstream_method: &Method,
    propagated_headers: &SmallVec<[(HeaderName, HeaderValue); 4]>,
    params: &[(&str, &str)],
    filtered_query: Option<&str>,
    is_head: bool,
    endpoint_deadline: tokio::time::Instant,
) -> CacheMissResolution {
    let mut lookup = initial;
    let mut counted_miss = false;

    loop {
        match lookup {
            CacheLookup::Fresh(cached) => {
                state.metrics.inc_cache_hit();
                let resp =
                    build_cached_response(endpoint, &parts.headers, is_head, &cached, "HIT").await;
                return CacheMissResolution::Serve(resp);
            }
            CacheLookup::Stale(stale) => {
                state.metrics.inc_cache_stale();
                if tokio::runtime::Handle::try_current().is_ok() {
                    if let Some(leader) = cache.try_begin_background_refresh(key) {
                        let forwarding_headers = build_forwarding_headers(
                            parts,
                            peer_ip,
                            peer_ip_header,
                            client_ip,
                            is_l7_trusted,
                            is_tls,
                            !endpoint.has_preserve_host && !endpoint.hosts.is_empty(),
                        );
                        spawn_swr_background_refresh(
                            state,
                            Arc::clone(endpoint),
                            Arc::clone(cache),
                            key.to_string(),
                            leader,
                            upstream_method.clone(),
                            parts.uri.path().to_string(),
                            parts.headers.clone(),
                            parts.uri.authority().cloned(),
                            forwarding_headers,
                            propagated_headers.clone(),
                            params
                                .iter()
                                .map(|&(k, v)| (k.to_string(), v.to_string()))
                                .collect(),
                            filtered_query.map(str::to_string),
                            is_head,
                        );
                    }
                }
                let resp =
                    build_cached_response(endpoint, &parts.headers, is_head, &stale, "STALE").await;
                return CacheMissResolution::Serve(resp);
            }
            CacheLookup::Miss => {}
        }

        if !counted_miss {
            state.metrics.inc_cache_miss();
            counted_miss = true;
        }

        match cache.begin_coalesce(key) {
            CoalesceRole::Leader(leader) => {
                match cache.lookup(key) {
                    CacheLookup::Fresh(cached) => {
                        leader.complete_cached(Arc::clone(&cached));
                        state.metrics.inc_cache_hit();
                        let resp = build_cached_response(
                            endpoint,
                            &parts.headers,
                            is_head,
                            &cached,
                            "HIT",
                        )
                        .await;
                        return CacheMissResolution::Serve(resp);
                    }
                    CacheLookup::Stale(stale) => {
                        drop(leader);
                        lookup = CacheLookup::Stale(stale);
                        continue;
                    }
                    CacheLookup::Miss => {}
                }
                if let Some(cluster_cache) = &endpoint.cluster_cache {
                    if let Some(l2) =
                        tokio::time::timeout_at(endpoint_deadline, cluster_cache.get(key))
                            .await
                            .ok()
                            .flatten()
                    {
                        let fresh_for = l2.fresh_for.min(cache.ttl());
                        let stale_for = l2.stale_for.min(cache.stale_while_revalidate());
                        if !fresh_for.is_zero() {
                            let inserted = cache.insert_with_deadlines(
                                key.to_string(),
                                l2.status,
                                l2.headers.clone(),
                                l2.body.clone(),
                                fresh_for,
                                stale_for,
                            );
                            state.metrics.inc_cache_hit_l2();
                            state.metrics.inc_cache_hit();
                            let resp = if let Some(cached) = inserted {
                                leader.complete_cached(Arc::clone(&cached));
                                build_cached_response(
                                    endpoint,
                                    &parts.headers,
                                    is_head,
                                    &cached,
                                    "HIT",
                                )
                                .await
                            } else {
                                leader.complete_uncacheable();
                                build_l2_response(
                                    endpoint,
                                    &parts.headers,
                                    is_head,
                                    l2.status,
                                    l2.headers,
                                    l2.body,
                                    "HIT",
                                )
                                .await
                            };
                            return CacheMissResolution::Serve(resp);
                        } else if !stale_for.is_zero()
                            && cache
                                .insert_with_deadlines(
                                    key.to_string(),
                                    l2.status,
                                    l2.headers,
                                    l2.body,
                                    Duration::ZERO,
                                    stale_for,
                                )
                                .is_some()
                        {
                            drop(leader);
                            lookup = cache.lookup(key);
                            continue;
                        }
                    }
                }
                return CacheMissResolution::FetchAsLeader(leader);
            }
            CoalesceRole::Bypass => {
                return CacheMissResolution::FetchUncoalesced;
            }
            CoalesceRole::Waiter(mut rx) => {
                let wait_res =
                    match tokio::time::timeout_at(endpoint_deadline, rx.wait_for(|v| v.is_some()))
                        .await
                    {
                        Ok(Ok(guard)) => Ok(guard.clone()),
                        Ok(Err(_)) => Ok(None),
                        Err(_) => Err(()),
                    };
                match wait_res {
                    Ok(Some(CoalesceOutcome::Cached(cached))) => {
                        state.metrics.inc_cache_coalesced();
                        let resp = build_cached_response(
                            endpoint,
                            &parts.headers,
                            is_head,
                            &cached,
                            "COALESCED",
                        )
                        .await;
                        return CacheMissResolution::Serve(resp);
                    }
                    Ok(Some(CoalesceOutcome::Uncacheable)) => {
                        return CacheMissResolution::FetchUncoalesced;
                    }
                    Ok(None) => {
                        lookup = cache.lookup(key);
                        continue;
                    }
                    Err(()) => {
                        return CacheMissResolution::Serve(error_json(
                            StatusCode::GATEWAY_TIMEOUT,
                            "endpoint timeout exceeded",
                        ));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_swr_background_refresh(
    state: &GatewayState,
    endpoint: Arc<CompiledEndpoint>,
    cache: Arc<ResponseCache>,
    cache_key: String,
    leader: InFlightLeader,
    upstream_method: Method,
    req_path: String,
    req_headers: HeaderMap,
    req_authority: Option<http::uri::Authority>,
    forwarding_headers: SmallVec<[(HeaderName, HeaderValue); 4]>,
    propagated_headers: SmallVec<[(HeaderName, HeaderValue); 4]>,
    params: Vec<(String, String)>,
    filtered_query: Option<String>,
    is_head: bool,
) {
    // Capture only owned/Arc handles (NEVER Arc<GatewayState>, so GatewayState drops cleanly on reload).
    let client = state.client.clone();
    let h2_client = state.h2_client.clone();
    let metrics = Arc::clone(&state.metrics);
    let req_id_header = state.config.request_id_header.clone();
    let tracing_enabled = state.config.tracing_enabled;
    let parent_span = if tracing_enabled {
        Some(tracing::Span::current())
    } else {
        None
    };
    let mut cancel_rx = state.swr_lifecycle.subscribe();

    let task_fut = async move {
        if *cancel_rx.borrow() {
            drop(leader);
            return;
        }

        let refresh_deadline = tokio::time::Instant::now() + endpoint.timeout;
        let outer_deadline = refresh_deadline + Duration::from_millis(50);
        let max_body = endpoint.max_body_bytes;
        let param_refs: SmallVec<[(&str, &str); 4]> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let refresh_fut = tokio::time::timeout_at(outer_deadline, async {
            match endpoint.output_encoding {
                OutputEncoding::NoOp => {
                    let backend0 = &endpoint.backends[0];
                    let upstream_client =
                        backend0
                            .client
                            .as_deref()
                            .unwrap_or(if backend0.http2_only {
                                &h2_client
                            } else {
                                &client
                            });
                    let res = execute_passthrough(
                        upstream_client,
                        &metrics,
                        &endpoint,
                        &upstream_method,
                        &req_path,
                        &req_headers,
                        req_authority.as_ref(),
                        &forwarding_headers,
                        &propagated_headers,
                        &param_refs,
                        filtered_query.as_deref(),
                        PassthroughReqBody::Empty,
                        None,
                        None,
                        true,
                        is_head && upstream_method == Method::HEAD,
                        max_body,
                        refresh_deadline,
                        tracing_enabled,
                    )
                    .await
                    .ok()?;
                    match res.body {
                        PassthroughBody::Buffered(body) => {
                            let upstream_cacheable = is_response_cacheable_for_endpoint(
                                &res.headers,
                                &endpoint,
                                &req_id_header,
                                &req_headers,
                            );
                            Some((res.status, res.headers, body, upstream_cacheable))
                        }
                        PassthroughBody::Stream(_) => None,
                    }
                }
                OutputEncoding::Json => {
                    let empty_body = Bytes::new();
                    let res = execute_aggregate(
                        &client,
                        &h2_client,
                        &metrics,
                        &endpoint,
                        &upstream_method,
                        &req_path,
                        &req_headers,
                        req_authority.as_ref(),
                        &forwarding_headers,
                        &propagated_headers,
                        &param_refs,
                        filtered_query.as_deref(),
                        &empty_body,
                        &req_id_header,
                        max_body,
                        refresh_deadline,
                        tracing_enabled,
                    )
                    .await
                    .ok()?;
                    let mut headers = HeaderMap::with_capacity(
                        endpoint.response_headers.len() + endpoint.set_response_headers.len() + 3,
                    );
                    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                    Some((res.status, headers, res.body, res.upstream_cacheable))
                }
            }
        });

        let result = tokio::select! {
            biased;
            _ = cancel_rx.changed() => {
                // GatewayState dropped on reload/shutdown: stop background refresh immediately
                // and drop `leader` to release the singleflight slot cleanly.
                drop(leader);
                return;
            }
            res = refresh_fut => res,
        };

        if let Ok(Some((status, mut headers, body, upstream_cacheable))) = result {
            endpoint.apply_response_headers(&mut headers);
            if status.is_success()
                && upstream_cacheable
                && is_response_cacheable_for_endpoint(
                    &headers,
                    &endpoint,
                    &req_id_header,
                    &req_headers,
                )
            {
                if let Some(cluster_cache) = &endpoint.cluster_cache {
                    if let Some(entry) = cache.insert(cache_key.clone(), status, headers, body) {
                        cluster_cache.put_detached(&cache_key, &entry);
                        leader.complete_cached(entry);
                        return;
                    }
                } else if let Some(entry) = cache.insert(cache_key, status, headers, body) {
                    leader.complete_cached(entry);
                    return;
                }
            }
            // Non-cacheable response: keep existing stale entry intact and release singleflight slot.
            leader.complete_uncacheable();
        } else {
            // Upstream failure or timeout: keep existing stale entry intact until stale_until ends.
            drop(leader);
        }
    };

    if let Some(span) = parent_span {
        tokio::spawn(task_fut.instrument(span));
    } else {
        tokio::spawn(task_fut);
    }
}

#[inline]
async fn build_cached_response(
    endpoint: &CompiledEndpoint,
    req_headers: &HeaderMap,
    is_head: bool,
    cached: &CachedResponse,
    cache_status: &'static str,
) -> Response<ProxyBody> {
    let mut resp_headers = cached.headers.clone();
    resp_headers.insert(
        HeaderName::from_static("x-axle-cache"),
        HeaderValue::from_static(cache_status),
    );

    let out_bytes = if let Some(comp) = endpoint.compression.as_ref() {
        if comp.should_compress(cached.body.len(), &resp_headers) {
            ensure_vary_accept_encoding(&mut resp_headers);
            if let Some(enc) = comp.negotiate(req_headers) {
                if let Some(compressed) = cached.get_or_compress_async(comp, enc).await {
                    resp_headers.insert(CONTENT_ENCODING, enc.header_value());
                    resp_headers.remove(CONTENT_LENGTH);
                    weaken_strong_etag(&mut resp_headers);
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

    let resp_body = if is_head {
        if !out_bytes.is_empty() || !resp_headers.contains_key(CONTENT_LENGTH) {
            resp_headers.insert(CONTENT_LENGTH, HeaderValue::from(out_bytes.len()));
        }
        full_body(Bytes::new())
    } else {
        full_body(out_bytes)
    };
    let mut resp = Response::new(resp_body);
    *resp.status_mut() = cached.status;
    *resp.headers_mut() = resp_headers;
    resp
}

async fn build_l2_response(
    endpoint: &CompiledEndpoint,
    req_headers: &HeaderMap,
    is_head: bool,
    status: StatusCode,
    mut resp_headers: HeaderMap,
    body: Bytes,
    cache_status: &'static str,
) -> Response<ProxyBody> {
    resp_headers.insert(
        HeaderName::from_static("x-axle-cache"),
        HeaderValue::from_static(cache_status),
    );
    let out_bytes = maybe_compress_async(
        endpoint.compression.as_ref(),
        req_headers,
        &mut resp_headers,
        body,
    )
    .await;
    let resp_body = if is_head {
        if !out_bytes.is_empty() || !resp_headers.contains_key(CONTENT_LENGTH) {
            resp_headers.insert(CONTENT_LENGTH, HeaderValue::from(out_bytes.len()));
        }
        full_body(Bytes::new())
    } else {
        full_body(out_bytes)
    };
    let mut resp = Response::new(resp_body);
    *resp.status_mut() = status;
    *resp.headers_mut() = resp_headers;
    resp
}

#[inline]
async fn maybe_compress_async(
    compression: Option<&CompiledCompression>,
    req_headers: &HeaderMap,
    resp_headers: &mut HeaderMap,
    body: Bytes,
) -> Bytes {
    match compression {
        Some(comp) => {
            comp.compress_body_async(req_headers, resp_headers, body)
                .await
        }
        None => body,
    }
}

async fn read_incoming_body(mut body: Incoming, max_bytes: usize) -> Result<Bytes, StatusCode> {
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
    let bytes =
        serde_json::to_vec(&payload).unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
    json_response(status, Bytes::from(bytes))
}

/// Build a `429 Too Many Requests` response with standard `Retry-After` and `RateLimit-*` headers.
#[inline]
fn rate_limit_response(decision: RateLimitDecision) -> Response<ProxyBody> {
    let retry_secs = decision.retry_after_ms.div_ceil(1000).max(1);
    let mut resp = error_json(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    let hdrs = resp.headers_mut();
    hdrs.insert(RETRY_AFTER, HeaderValue::from(retry_secs));
    hdrs.insert(
        HeaderName::from_static("ratelimit-limit"),
        HeaderValue::from(decision.limit),
    );
    hdrs.insert(
        HeaderName::from_static("ratelimit-remaining"),
        HeaderValue::from_static("0"),
    );
    hdrs.insert(
        HeaderName::from_static("ratelimit-reset"),
        HeaderValue::from(retry_secs),
    );
    resp
}

/// Fire-and-forget bounded shadow request for traffic mirroring (Gateway API `RequestMirror`).
/// Errors and responses are discarded; primary request latency and status are never affected.
#[allow(clippy::too_many_arguments)]
fn spawn_mirror_request(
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

    let out_hdrs = upstream_req.headers_mut();
    if !endpoint.input_headers.is_none() {
        let conn_nominated = parse_connection_headers(req_headers);
        for (name, value) in req_headers {
            let lower = name.as_str();
            if !is_hop_by_hop_header(lower)
                && !is_forwarding_header(lower)
                && !conn_nominated.iter().any(|h| h == name)
                && endpoint.input_headers.allows(name)
                && !backend.removes_request_header(name)
            {
                out_hdrs.append(name.clone(), value.clone());
            }
        }
    }
    if has_body && !backend.removes_request_header(&CONTENT_TYPE) {
        if let Some(ct) = req_headers.get(CONTENT_TYPE) {
            out_hdrs.insert(CONTENT_TYPE, ct.clone());
        }
    }
    // RFC 9113 §8.2.2 / gRPC: preserve `TE: trailers` when every TE value is "trailers"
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
    // Always strip every configured JWT/introspection claim header before inserting verified values
    if !out_hdrs.is_empty() {
        for hdr_name in endpoint.claim_header_names() {
            out_hdrs.remove(hdr_name);
        }
    }
    for (k, v) in forwarding_headers {
        out_hdrs.insert(k.clone(), v.clone());
    }
    for (k, v) in propagated_headers {
        out_hdrs.insert(k.clone(), v.clone());
    }
    for (k, v) in &backend.extra_headers {
        out_hdrs.insert(k.clone(), v.clone());
    }
    for (k, v) in &backend.add_headers {
        out_hdrs.append(k.clone(), v.clone());
    }
    match &backend.host_override {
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
        HostOverride::Default => {}
    }

    let client = backend
        .client
        .as_deref()
        .unwrap_or(if backend.http2_only {
            &state.h2_client
        } else {
            &state.client
        })
        .clone();
    let timeout = backend.timeout;
    let mirror_backend = Arc::clone(&mirror.backend);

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
        let mirror_start = Instant::now();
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
        mirror_backend
            .metrics
            .record(mirror_start.elapsed().as_micros() as u64);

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

#[inline]
fn is_grpc_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.trim_start()
                .get(..16)
                .is_some_and(|p| p.eq_ignore_ascii_case("application/grpc"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_grpc_content_type_handles_short_mixed_case_whitespace_and_non_ascii() {
        let check = |val: &[u8]| {
            let mut hdrs = HeaderMap::new();
            hdrs.insert(CONTENT_TYPE, HeaderValue::from_bytes(val).unwrap());
            is_grpc_content_type(&hdrs)
        };

        assert!(check(b"application/grpc"));
        assert!(check(b"application/grpc+proto"));
        assert!(check(b"  \tApplication/gRPC+json; charset=utf-8"));

        assert!(!is_grpc_content_type(&HeaderMap::new()));
        assert!(!check(b""));
        assert!(!check(b"text/plain"));
        assert!(!check(b"application/grp"));
        assert!(!check(b"application/json"));
        // Non-ASCII bytes fail HeaderValue::to_str() cleanly without panicking
        assert!(!check(b"application/grp\xc3\xa9"));
    }
}
