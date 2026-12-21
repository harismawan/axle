pub mod aggregate;
pub(crate) mod byte_range;
mod cache_flow;
pub mod client;
pub(crate) mod fast_http1;
pub(crate) mod fast_http2;
mod mirror;
mod ops;
#[cfg(feature = "pangolin")]
mod pangolin_chain;
pub mod passthrough;
pub mod static_files;
pub(crate) mod upstream;
mod ws;

pub use self::cache_flow::is_response_cacheable;
use self::cache_flow::*;
use self::mirror::spawn_mirror_request;
pub use self::ops::handle_admin_request;
#[cfg(feature = "pangolin")]
pub use self::ops::handle_traefik_api_request;
#[cfg(feature = "pangolin")]
use self::ops::ping_response;
use self::ops::try_serve_operational;
#[cfg(feature = "pangolin")]
pub(crate) use self::pangolin_chain::detect_basic_content_type;

use crate::cluster::ClusterHandle;
use crate::config::compiled::{
    validate_request_path_with_options, validate_route_param, CompiledEndpoint, CompiledGateway,
    HeaderFilter, HostOverride, PoolConfigFingerprint,
};
use crate::config::{ConfigError, GatewayConfig, OutputEncoding};
use crate::metrics::Metrics;
use crate::middleware::auth::{AuthError, ClientCertIdentity};
use crate::middleware::cache::{CacheLookup, InFlightLeader};
use crate::middleware::health::{
    spawn_dns_discovery_task, spawn_health_check_task, BackgroundTaskGuard, HostInFlightGuard,
};
use crate::middleware::rate_limit::{EffectiveRateLimiter, IdentityBucketKey, RateLimitDecision};
use crate::proxy::l7::aggregate::execute_aggregate;
use crate::proxy::l7::client::{ShardedUpstreamClient, UpstreamClient};
use crate::proxy::l7::fast_http1::{
    FastHttp1Stream, FastPoolConfig, FastPoolHandle, ProxyBodyError,
};
use crate::proxy::l7::fast_http2::{FastHttp2Config, FastHttp2PoolHandle};
use crate::proxy::l7::passthrough::{
    execute_passthrough, execute_passthrough_backend, is_h2_websocket_connect,
    is_websocket_upgrade, PassthroughBody, PassthroughReqBody, WsTunnelTracker, WsUpgradeMode,
};
use crate::router::{RouteMatch, Router};
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCESS_CONTROL_REQUEST_METHOD, ALLOW, ALT_SVC,
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, EXPECT, HOST, IF_RANGE, LOCATION, ORIGIN, RANGE,
    RETRY_AFTER, WWW_AUTHENTICATE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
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
) -> Poll<Option<Result<Frame<Bytes>, ProxyBodyError>>> {
    match Pin::new(&mut tracked.0).poll_frame(cx) {
        Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
        Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(ProxyBodyError::Hyper(e)))),
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Pending => Poll::Pending,
    }
}

/// Out-of-line boxed streaming body prepending up to two already-read prefix chunks (buffered
/// prefix + spilling frame, avoiding a ~2x `BytesMut` reallocation on spill) before streaming the
/// remaining hyper `Incoming`.
pub struct PrefixedIncomingStream {
    pub prefix: [Option<Bytes>; 2],
    pub incoming: Incoming,
    pub _host_in_flight: Option<HostInFlightGuard>,
}

#[cold]
#[inline(never)]
fn poll_prefixed_stream(
    s: &mut PrefixedIncomingStream,
    cx: &mut Context<'_>,
) -> Poll<Option<Result<Frame<Bytes>, ProxyBodyError>>> {
    if let Some(prefix) = s.prefix[0].take().or_else(|| s.prefix[1].take()) {
        return Poll::Ready(Some(Ok(Frame::data(prefix))));
    }
    match Pin::new(&mut s.incoming).poll_frame(cx) {
        Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
        Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(ProxyBodyError::Hyper(e)))),
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Pending => Poll::Pending,
    }
}

/// Zero-allocation response body (avoids `BoxBody` heap allocation & vtable dispatch).
/// `StreamTracked`, `PrefixedStream`, and `FastStream` box their inner state so `size_of::<ProxyBody>()`
/// remains identical to the 2-variant baseline.
pub enum ProxyBody {
    Full(Full<Bytes>),
    Stream(Incoming),
    /// Streaming upstream body holding an RAII `HostInFlightGuard` for `least_connections` LB.
    StreamTracked(Box<(Incoming, HostInFlightGuard)>),
    /// Streaming upstream body prefixed by an initial sniffed/spilled chunk.
    PrefixedStream(Box<PrefixedIncomingStream>),
    /// Direct thread-local HTTP/1.1 streaming body (recycles socket to pool on EOF).
    FastStream(Box<FastHttp1Stream>),
    /// Chunked 64 KiB file stream for large static assets (`> 4 MiB`).
    FileStream(Box<static_files::StaticFileStream>),
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = ProxyBodyError;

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
            Self::Stream(incoming) => match Pin::new(incoming).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(ProxyBodyError::Hyper(e)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            Self::StreamTracked(tracked) => poll_tracked_stream(tracked, cx),
            Self::PrefixedStream(stream) => poll_prefixed_stream(stream, cx),
            Self::FastStream(stream) => Pin::new(&mut **stream).poll_frame(cx),
            Self::FileStream(stream) => Pin::new(&mut **stream).poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(full) => full.is_end_stream(),
            Self::Stream(incoming) => incoming.is_end_stream(),
            Self::StreamTracked(tracked) => tracked.0.is_end_stream(),
            Self::PrefixedStream(stream) => {
                stream.prefix[0].is_none()
                    && stream.prefix[1].is_none()
                    && stream.incoming.is_end_stream()
            }
            Self::FastStream(stream) => stream.is_end_stream(),
            Self::FileStream(stream) => stream.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(full) => full.size_hint(),
            Self::Stream(incoming) => incoming.size_hint(),
            Self::StreamTracked(tracked) => tracked.0.size_hint(),
            Self::PrefixedStream(_) => hyper::body::SizeHint::default(),
            Self::FastStream(stream) => stream.size_hint(),
            Self::FileStream(stream) => stream.size_hint(),
        }
    }
}

#[inline]
pub fn full_body(bytes: Bytes) -> ProxyBody {
    ProxyBody::Full(Full::new(bytes))
}

/// Maximum incoming request body size pre-buffered for small `no-op` retries (64 KiB).
const MAX_RETRY_BODY_BYTES: usize = 64 * 1024;

/// Parsed RFC 9111 response caching policy extracted from upstream/gateway HTTP headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UpstreamCachePolicy {
    pub cacheable: bool,
    /// Remaining freshness lifetime after subtracting incoming `Age` (derived from `s-maxage`
    /// with precedence over `max-age`). `None` means upstream did not specify a freshness cap.
    pub max_age: Option<Duration>,
    /// Upstream `Age` header value in whole seconds (RFC 9111 §5.1).
    pub initial_age_secs: u64,
    /// RFC 9111 §3.5: response explicitly authorizes shared caching for requests carrying
    /// `Authorization` (`Cache-Control: public`, `s-maxage`, or `must-revalidate` with explicit
    /// freshness lifetime).
    pub allow_shared_with_auth: bool,
    /// RFC 9111 §5.2.2.2 / §5.2.2.8 / §5.2.2.10: `must-revalidate`, `proxy-revalidate`, or
    /// `s-maxage` forbids serving stale entries via `stale-while-revalidate`.
    pub must_revalidate: bool,
}

impl UpstreamCachePolicy {
    #[inline]
    pub(crate) const fn uncacheable() -> Self {
        Self {
            cacheable: false,
            max_age: None,
            initial_age_secs: 0,
            allow_shared_with_auth: false,
            must_revalidate: false,
        }
    }

    /// Combine policies across multiple aggregated upstream backends (most conservative wins).
    #[inline]
    pub(crate) fn merge(self, other: Self) -> Self {
        if !self.cacheable || !other.cacheable {
            return Self::uncacheable();
        }
        let max_age = match (self.max_age, other.max_age) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Self {
            cacheable: true,
            max_age,
            initial_age_secs: self.initial_age_secs.max(other.initial_age_secs),
            allow_shared_with_auth: self.allow_shared_with_auth && other.allow_shared_with_auth,
            must_revalidate: self.must_revalidate || other.must_revalidate,
        }
    }

    /// Combine upstream policy with post-`apply_response_headers` gateway response headers.
    /// Either layer may forbid caching, shorten TTL, or demand revalidation (`must_revalidate`).
    /// For RFC 9111 §3.5 `allow_shared_with_auth`, upstream origin authorization is ALWAYS required
    /// (gateway `set_response_headers` can never widen an un-opted-in upstream response), and if
    /// the final headers carry an explicit `Cache-Control`, both layers must permit it.
    #[inline]
    fn combine_with_final_headers(self, final_hdrs: Self, final_has_cache_control: bool) -> Self {
        if !self.cacheable || !final_hdrs.cacheable {
            return Self::uncacheable();
        }
        let max_age = match (self.max_age, final_hdrs.max_age) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let allow_shared_with_auth = if final_has_cache_control {
            self.allow_shared_with_auth && final_hdrs.allow_shared_with_auth
        } else {
            self.allow_shared_with_auth
        };
        Self {
            cacheable: true,
            max_age,
            initial_age_secs: self.initial_age_secs.max(final_hdrs.initial_age_secs),
            allow_shared_with_auth,
            must_revalidate: self.must_revalidate || final_hdrs.must_revalidate,
        }
    }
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
    pub h1_client: UpstreamClient,
    pub h2_client: ShardedUpstreamClient,
    pub(crate) fast_pool: FastPoolHandle,
    pub(crate) fast_http2_pool: FastHttp2PoolHandle,
    pub metrics: Arc<Metrics>,
    pub cluster: Option<Arc<ClusterHandle>>,
    mirror_semaphore: Arc<tokio::sync::Semaphore>,
    pool_fingerprint: PoolConfigFingerprint,
    pool_bg_tasks: std::collections::HashMap<PoolBgTaskKey, Arc<BackgroundTaskGuard>>,
    swr_lifecycle: SwrLifecycle,
    /// Runtime `Alt-Svc` header populated when the HTTP/3 UDP listener binds (supports `:0` ports).
    pub bound_http3_alt_svc: Arc<arc_swap::ArcSwap<Option<HeaderValue>>>,
    #[cfg(feature = "pangolin")]
    pub acme_challenges: Option<Arc<crate::acme::challenge::AcmeChallengeStore>>,
    #[cfg(feature = "pangolin")]
    pub per_host_tls: Option<Arc<arc_swap::ArcSwap<Option<Arc<crate::tls::PerHostTlsConfig>>>>>,
    #[cfg(feature = "pangolin")]
    pub pangolin_access_log: Option<Arc<crate::pangolin::access_log::PangolinAccessLog>>,
    #[cfg(feature = "pangolin")]
    pub https_tcp_passthrough: Arc<Vec<crate::proxy::l4::tcp::TcpRoute>>,
    #[cfg(feature = "pangolin")]
    pub ping_on_web: bool,
    #[cfg(feature = "pangolin")]
    pub traefik_api_enabled: bool,
    #[cfg(feature = "pangolin")]
    pub traefik_api_snapshot:
        Option<Arc<arc_swap::ArcSwap<crate::pangolin::traefik_api::TraefikApiSnapshot>>>,
    #[cfg(feature = "pangolin")]
    pub acme_manager: Option<Arc<crate::acme::manager::AcmeManager>>,
}

impl GatewayState {
    pub fn from_config(cfg: &GatewayConfig) -> Result<Self, ConfigError> {
        let metrics = Arc::new(Metrics::with_latency_buckets(&cfg.metrics.latency_buckets));
        Self::from_config_with_metrics(cfg, metrics)
    }

    /// Build a fresh `GatewayState` using the exact standalone listener mTLS policy hash recorded
    /// by a pre-built `TlsAcceptor` (eliminates startup CA/CRL read TOCTOU races).
    pub fn from_config_with_listener_policy_hash(
        cfg: &GatewayConfig,
        listener_mtls_policy_hash: Option<u64>,
    ) -> Result<Self, ConfigError> {
        let metrics = Arc::new(Metrics::with_latency_buckets(&cfg.metrics.latency_buckets));
        Self::build_state(cfg, metrics, None, true, listener_mtls_policy_hash)
    }

    /// Compile and validate `GatewayState` without spawning background probe/discovery tasks
    /// (used by `axle check` dry-run validation).
    pub fn from_config_for_check(cfg: &GatewayConfig) -> Result<Self, ConfigError> {
        let metrics = Arc::new(Metrics::with_latency_buckets(&cfg.metrics.latency_buckets));
        Self::build_state(cfg, metrics, None, false, None)
    }

    /// Build a fresh `GatewayState` preserving an existing `Metrics` registry.
    pub fn from_config_with_metrics(
        cfg: &GatewayConfig,
        metrics: Arc<Metrics>,
    ) -> Result<Self, ConfigError> {
        Self::build_state(cfg, metrics, None, true, None)
    }

    /// Build a reloaded `GatewayState` carrying over unchanged stateful components
    /// (rate limiters, circuit breakers, JWKS caches, health/outlier pools, response caches)
    /// from `prev` and logging any reset components.
    pub fn from_config_reloading(
        cfg: &GatewayConfig,
        prev: &GatewayState,
    ) -> Result<Self, ConfigError> {
        Self::from_config_reloading_with_tls_status(cfg, prev, None)
    }

    /// Build a reloaded `GatewayState`, passing `Some(policy_hash)` when the live listener's
    /// `TlsAcceptor` was actually rotated alongside this reload (`None` if unchanged).
    pub(crate) fn from_config_reloading_with_tls_status(
        cfg: &GatewayConfig,
        prev: &GatewayState,
        reloaded_tls_mtls_hash: Option<u64>,
    ) -> Result<Self, ConfigError> {
        Self::build_state(
            cfg,
            Arc::clone(&prev.metrics),
            Some(prev),
            true,
            reloaded_tls_mtls_hash,
        )
    }

    fn build_state(
        cfg: &GatewayConfig,
        metrics: Arc<Metrics>,
        prev: Option<&GatewayState>,
        spawn_bg: bool,
        reloaded_tls_mtls_hash: Option<u64>,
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
                compiled.listener_mtls_policy_hash = 0;
                compiled.https_redirect = None;
            } else if let Some(hash) = reloaded_tls_mtls_hash {
                // Use the exact mTLS policy hash computed from the CA/CRL bytes parsed by the
                // rotated `TlsAcceptor` (eliminates duplicate-read races).
                compiled.listener_mtls_policy_hash = hash;
            } else {
                // Live TLS acceptor was not swapped: keep enforcing the active listener's mTLS mode & policy.
                compiled.active_mtls_required = p.config.active_mtls_required;
                compiled.listener_mtls_policy_hash = p.config.listener_mtls_policy_hash;
            }
            compiled.server.preserve_restart_required(&p.config.server);
            compiled.alt_svc_header = p.config.alt_svc_header.clone();
        } else if let Some(hash) = reloaded_tls_mtls_hash {
            compiled.listener_mtls_policy_hash = hash;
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

        let build_fast_pool = || {
            FastPoolHandle::new(FastPoolConfig {
                max_idle_per_host: compiled.server.pool_max_idle_per_host,
                idle_timeout: compiled.server.pool_idle_timeout,
                connect_timeout: compiled
                    .server
                    .connect_timeout
                    .unwrap_or(compiled.server.timeout),
                write_timeout: compiled.server.write_timeout,
                tcp_nodelay: compiled.server.tcp_nodelay,
                tcp_keepalive: compiled.server.upstream_tcp_keepalive,
            })
        };
        let build_fast_http2_pool = || {
            FastHttp2PoolHandle::new(FastHttp2Config {
                max_idle_per_host: compiled.server.pool_max_idle_per_host,
                connect_timeout: compiled
                    .server
                    .connect_timeout
                    .unwrap_or(compiled.server.timeout),
                idle_timeout: compiled.server.pool_idle_timeout,
                tcp_nodelay: compiled.server.tcp_nodelay,
                tcp_keepalive: compiled.server.upstream_tcp_keepalive,
                http2_keep_alive_interval: compiled.server.upstream_http2_keep_alive_interval,
                http2_keep_alive_timeout: compiled.server.upstream_http2_keep_alive_timeout,
            })
        };
        let pool_fingerprint = PoolConfigFingerprint::from_server(&compiled.server);
        let (client, h1_client, h2_client, fast_pool, fast_http2_pool, default_pools_reused) =
            match prev {
                Some(p) if p.pool_fingerprint == pool_fingerprint => (
                    p.client.clone(),
                    p.h1_client.clone(),
                    p.h2_client.clone(),
                    p.fast_pool.clone(),
                    p.fast_http2_pool.clone(),
                    true,
                ),
                Some(_) => {
                    resets.push("upstream_connection_pools".to_string());
                    (
                        client::build_upstream_client(&compiled.server),
                        client::build_upstream_client_http1_only(&compiled.server),
                        client::build_sharded_upstream_client_h2c(&compiled.server),
                        build_fast_pool(),
                        build_fast_http2_pool(),
                        false,
                    )
                }
                None => (
                    client::build_upstream_client(&compiled.server),
                    client::build_upstream_client_http1_only(&compiled.server),
                    client::build_sharded_upstream_client_h2c(&compiled.server),
                    build_fast_pool(),
                    build_fast_http2_pool(),
                    false,
                ),
            };

        if prev.is_some() {
            let active_endpoints: std::collections::HashSet<String> = compiled
                .all_endpoints()
                .map(|ep| ep.metrics_key.clone())
                .collect();
            let active_backends: std::collections::HashSet<(String, crate::metrics::BackendSlot)> =
                compiled
                    .all_endpoints()
                    .flat_map(|ep| {
                        let key = ep.metrics_key.clone();
                        let fb_keys = (0..ep.fallback_backends.len()).map({
                            let key = key.clone();
                            move |idx| (key.clone(), crate::metrics::BackendSlot::Fallback(idx))
                        });
                        let mirror_key = ep
                            .mirror
                            .as_ref()
                            .map(|_| (key.clone(), crate::metrics::BackendSlot::Mirror));
                        let extra_mirror_keys = (0..ep.extra_mirrors.len()).map({
                            let key = key.clone();
                            move |idx| (key.clone(), crate::metrics::BackendSlot::ExtraMirror(idx))
                        });
                        (0..ep.backends.len())
                            .map(move |idx| {
                                (key.clone(), crate::metrics::BackendSlot::Primary(idx))
                            })
                            .chain(fb_keys)
                            .chain(mirror_key)
                            .chain(extra_mirror_keys)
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
                let extra_mirror_backends = ep.extra_mirrors.iter().map(|m| m.backend.as_ref());
                for backend in ep
                    .backends
                    .iter()
                    .chain(ep.fallback_backends.iter())
                    .chain(mirror_backend)
                    .chain(extra_mirror_backends)
                {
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
                            let probe_client = match &backend.client {
                                Some(c) => c.first().clone(),
                                None if backend.http2_only => h2_client.first().clone(),
                                None => client.clone(),
                            };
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
            h1_client,
            h2_client,
            fast_pool,
            fast_http2_pool,
            metrics,
            cluster,
            mirror_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_MIRROR_REQUESTS)),
            pool_fingerprint,
            pool_bg_tasks,
            swr_lifecycle: SwrLifecycle::new(),
            bound_http3_alt_svc: prev
                .map(|p| Arc::clone(&p.bound_http3_alt_svc))
                .unwrap_or_else(|| Arc::new(arc_swap::ArcSwap::from_pointee(None))),
            #[cfg(feature = "pangolin")]
            acme_challenges: prev.and_then(|p| p.acme_challenges.clone()),
            #[cfg(feature = "pangolin")]
            per_host_tls: prev.and_then(|p| p.per_host_tls.clone()),
            #[cfg(feature = "pangolin")]
            pangolin_access_log: prev.and_then(|p| p.pangolin_access_log.clone()),
            #[cfg(feature = "pangolin")]
            https_tcp_passthrough: prev
                .map(|p| Arc::clone(&p.https_tcp_passthrough))
                .unwrap_or_else(|| Arc::new(Vec::new())),
            #[cfg(feature = "pangolin")]
            ping_on_web: prev.is_some_and(|p| p.ping_on_web),
            #[cfg(feature = "pangolin")]
            traefik_api_enabled: prev.is_some_and(|p| p.traefik_api_enabled),
            #[cfg(feature = "pangolin")]
            traefik_api_snapshot: prev.and_then(|p| p.traefik_api_snapshot.clone()),
            #[cfg(feature = "pangolin")]
            acme_manager: prev.and_then(|p| p.acme_manager.clone()),
        })
    }

    /// Build a Pangolin-mode `GatewayState` with compiled Traefik rules, Badger/rewrite/sticky
    /// per-endpoint extensions, shared ACME HTTP-01 challenge store, and optional per-host mTLS.
    #[cfg(feature = "pangolin")]
    #[allow(clippy::too_many_arguments)]
    pub fn from_pangolin(
        cfg: &GatewayConfig,
        pangolin_extras: Vec<Option<crate::config::compiled::CompiledPangolinEndpoint>>,
        route_specs: Vec<(
            String,
            crate::pangolin::rule::TraefikRule,
            i64,
            Option<crate::config::ListenerProtocol>,
        )>,
        prev: Option<&GatewayState>,
        acme_challenges: Option<Arc<crate::acme::challenge::AcmeChallengeStore>>,
        per_host_tls: Option<Arc<arc_swap::ArcSwap<Option<Arc<crate::tls::PerHostTlsConfig>>>>>,
    ) -> Result<Self, ConfigError> {
        let metrics = match prev {
            Some(p) => Arc::clone(&p.metrics),
            None => Arc::new(Metrics::with_latency_buckets(&cfg.metrics.latency_buckets)),
        };
        let mut state = Self::build_state(cfg, metrics, prev, true, None)?;
        // Drop the temporary radix-tree router built inside `build_state` first so each
        // `Arc<CompiledEndpoint>` has strong_count == 1 and `attach_pangolin_extras` mutates in-place.
        state.router = Router::build_traefik(Vec::new());
        state.config.attach_pangolin_extras(pangolin_extras)?;
        let mut traefik_routes = Vec::with_capacity(route_specs.len());
        for ((name, rule, priority, proto), ep) in
            route_specs.into_iter().zip(state.config.endpoints.iter())
        {
            traefik_routes.push(crate::router::CompiledTraefikRoute {
                name,
                rule,
                priority,
                listener_protocol: proto,
                endpoint: Arc::clone(ep),
            });
        }
        state.router = Router::build_traefik(traefik_routes);
        state.acme_challenges = acme_challenges;
        state.per_host_tls = per_host_tls;
        Ok(state)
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
struct InFlightGuard<'a>(Option<&'a Metrics>);

impl Drop for InFlightGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(m) = self.0 {
            m.dec_in_flight();
        }
    }
}

/// RAII guard ensuring client-aborted requests (when hyper drops the service future before a
/// response is produced) still emit a `499` entry in access logs and metrics with the matched
/// route metadata. Zero overhead when `start.is_none()` (all metrics and access logs disabled).
struct RequestFinishGuard<'a> {
    state: &'a GatewayState,
    start: Option<Instant>,
    endpoint: Option<&'a CompiledEndpoint>,
    peer_addr: SocketAddr,
    client_ip: IpAddr,
    is_tls: bool,
    parts: &'a http::request::Parts,
    request_id: &'a HeaderValue,
    finished: bool,
}

impl<'a> RequestFinishGuard<'a> {
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn new(
        state: &'a GatewayState,
        start: Option<Instant>,
        peer_addr: SocketAddr,
        client_ip: IpAddr,
        is_tls: bool,
        parts: &'a http::request::Parts,
        request_id: &'a HeaderValue,
    ) -> Self {
        Self {
            state,
            start,
            endpoint: None,
            peer_addr,
            client_ip,
            is_tls,
            parts,
            request_id,
            finished: false,
        }
    }

    #[inline]
    fn abort_endpoint_slot(&mut self) -> Option<&mut Option<&'a CompiledEndpoint>> {
        self.start.is_some().then_some(&mut self.endpoint)
    }

    #[inline]
    fn finish_early(
        &mut self,
        mut resp: Response<ProxyBody>,
        ep: Option<&CompiledEndpoint>,
    ) -> Response<ProxyBody> {
        self.finished = true;
        let req_id_header = &self.state.config.request_id_header;
        if !resp.headers().contains_key(req_id_header) {
            let _ = resp
                .headers_mut()
                .try_insert(req_id_header.clone(), self.request_id.clone());
        }
        finish_request(
            self.state,
            resp.status().as_u16(),
            resp.headers(),
            self.start,
            ep,
            self.peer_addr,
            self.client_ip,
            self.is_tls,
            self.parts,
            self.request_id,
        );
        resp
    }

    #[inline]
    fn finish(
        mut self,
        status: u16,
        resp_headers: &HeaderMap,
        endpoint: Option<&CompiledEndpoint>,
    ) {
        self.finished = true;
        finish_request(
            self.state,
            status,
            resp_headers,
            self.start,
            endpoint,
            self.peer_addr,
            self.client_ip,
            self.is_tls,
            self.parts,
            self.request_id,
        );
    }
}

impl Drop for RequestFinishGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if !self.finished && self.start.is_some() {
            drop_finish_aborted(self);
        }
    }
}

#[cold]
#[inline(never)]
fn drop_finish_aborted(g: &RequestFinishGuard<'_>) {
    static EMPTY_HEADERS: std::sync::OnceLock<HeaderMap> = std::sync::OnceLock::new();
    let empty = EMPTY_HEADERS.get_or_init(HeaderMap::new);
    finish_request(
        g.state,
        499,
        empty,
        g.start,
        g.endpoint,
        g.peer_addr,
        g.client_ip,
        g.is_tls,
        g.parts,
        g.request_id,
    );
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
        if delay >= endpoint_deadline.saturating_duration_since(now) {
            None
        } else {
            Some(delay)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_request_with_conn_ctx_and_policy(
    state: &GatewayState,
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    peer_ip_header: &HeaderValue,
    is_tls: bool,
    handshake_listener_mtls_policy: u64,
    client_cert: Option<&ClientCertIdentity>,
    serve_ops: bool,
    allow_l7_proxy_trust: bool,
    ws_tracker: Option<&WsTunnelTracker>,
    check_ws_upgrade: bool,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    handle_request_impl(
        state,
        req,
        peer_addr,
        peer_ip_header,
        is_tls,
        #[cfg(feature = "pangolin")]
        None,
        #[cfg(feature = "pangolin")]
        crate::tls::DEFAULT_MTLS_POLICY_HASH,
        handshake_listener_mtls_policy,
        client_cert,
        serve_ops,
        allow_l7_proxy_trust,
        ws_tracker,
        check_ws_upgrade,
    )
    .await
}

/// Request entry point carrying the TLS handshake's negotiated SNI hostname and mTLS policy
/// fingerprint so per-host mTLS enforcement rejects both SNI/Host fronting and stale keep-alive
/// connections across live CA rotations with `421 Misdirected Request`.
#[cfg(feature = "pangolin")]
#[allow(clippy::too_many_arguments)]
pub async fn handle_request_with_tls_sni(
    state: &GatewayState,
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    peer_ip_header: &HeaderValue,
    is_tls: bool,
    negotiated_sni: Option<&str>,
    handshake_mtls_policy: u64,
    handshake_listener_mtls_policy: u64,
    client_cert: Option<&ClientCertIdentity>,
    serve_ops: bool,
    allow_l7_proxy_trust: bool,
    ws_tracker: Option<&WsTunnelTracker>,
    check_ws_upgrade: bool,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    handle_request_impl(
        state,
        req,
        peer_addr,
        peer_ip_header,
        is_tls,
        negotiated_sni,
        handshake_mtls_policy,
        handshake_listener_mtls_policy,
        client_cert,
        serve_ops,
        allow_l7_proxy_trust,
        ws_tracker,
        check_ws_upgrade,
    )
    .await
}

/// Incoming request body abstraction unifying HTTP/1.1 & HTTP/2 (`Incoming`),
/// pre-buffered bodies (e.g. WAF-inspected or bodyless HTTP/3 requests), and
/// streaming HTTP/3 QUIC request bodies (`Channel`).
pub enum IncomingReqBody {
    Incoming(Incoming),
    Buffered(Bytes),
    Channel(passthrough::BodyFrameRx),
    PrefixedStream(Box<(Bytes, Incoming)>),
    PrefixedChannel(Box<(Bytes, passthrough::BodyFrameRx)>),
}

impl IncomingReqBody {
    #[inline]
    pub fn is_end_stream(&self) -> bool {
        match self {
            Self::Incoming(i) => i.is_end_stream(),
            Self::Buffered(b) => b.is_empty(),
            Self::Channel(_) | Self::PrefixedStream(_) | Self::PrefixedChannel(_) => false,
        }
    }

    #[inline]
    pub fn into_passthrough(self) -> PassthroughReqBody {
        match self {
            Self::Incoming(i) => PassthroughReqBody::Stream(i),
            Self::Buffered(b) if b.is_empty() => PassthroughReqBody::Empty,
            Self::Buffered(b) => PassthroughReqBody::Buffered(b),
            Self::Channel(rx) => PassthroughReqBody::Channel(rx),
            Self::PrefixedStream(b) => PassthroughReqBody::PrefixedStream(b),
            Self::PrefixedChannel(b) => PassthroughReqBody::PrefixedChannel(b),
        }
    }
}

/// Request entry point for HTTP/3 (QUIC) streams. Shares the exact same L7 routing, auth,
/// middleware, passthrough, aggregation, caching, and metrics pipeline as HTTP/1.1 & HTTP/2.
#[allow(clippy::too_many_arguments)]
pub async fn handle_h3_request(
    state: &GatewayState,
    parts: http::request::Parts,
    body: IncomingReqBody,
    peer_addr: SocketAddr,
    peer_ip_header: &HeaderValue,
    #[cfg(feature = "pangolin")] negotiated_sni: Option<&str>,
    #[cfg(feature = "pangolin")] handshake_mtls_policy: u64,
    handshake_listener_mtls_policy: u64,
    client_cert: Option<&ClientCertIdentity>,
    serve_ops: bool,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    handle_request_parts(
        state,
        parts,
        body,
        peer_addr,
        peer_ip_header,
        true,
        true,
        #[cfg(feature = "pangolin")]
        negotiated_sni,
        #[cfg(feature = "pangolin")]
        handshake_mtls_policy,
        handshake_listener_mtls_policy,
        client_cert,
        serve_ops,
        true,
        None,
        WsUpgradeMode::None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_request_impl(
    state: &GatewayState,
    mut req: Request<Incoming>,
    peer_addr: SocketAddr,
    peer_ip_header: &HeaderValue,
    is_tls: bool,
    #[cfg(feature = "pangolin")] negotiated_sni: Option<&str>,
    #[cfg(feature = "pangolin")] handshake_mtls_policy: u64,
    handshake_listener_mtls_policy: u64,
    client_cert: Option<&ClientCertIdentity>,
    serve_ops: bool,
    allow_l7_proxy_trust: bool,
    ws_tracker: Option<&WsTunnelTracker>,
    check_ws_upgrade: bool,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    // Capture WebSocket upgrade handle on HTTP/1.1 GET upgrades (RFC 6455) OR HTTP/2 Extended
    // CONNECT with `:protocol = websocket` (RFC 8441).
    let (client_upgrade, ws_mode) = if check_ws_upgrade {
        if req.method() == Method::GET
            && req.version() == http::Version::HTTP_11
            && is_websocket_upgrade(req.headers())
        {
            (Some(hyper::upgrade::on(&mut req)), WsUpgradeMode::Http1)
        } else if is_h2_websocket_connect(req.method(), req.version(), req.extensions()) {
            (
                Some(hyper::upgrade::on(&mut req)),
                WsUpgradeMode::Http2Connect,
            )
        } else {
            (None, WsUpgradeMode::None)
        }
    } else {
        (None, WsUpgradeMode::None)
    };

    let (parts, body) = req.into_parts();
    handle_request_parts(
        state,
        parts,
        IncomingReqBody::Incoming(body),
        peer_addr,
        peer_ip_header,
        is_tls,
        false,
        #[cfg(feature = "pangolin")]
        negotiated_sni,
        #[cfg(feature = "pangolin")]
        handshake_mtls_policy,
        handshake_listener_mtls_policy,
        client_cert,
        serve_ops,
        allow_l7_proxy_trust,
        client_upgrade,
        ws_mode,
        ws_tracker,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_request_parts(
    state: &GatewayState,
    parts: http::request::Parts,
    body: IncomingReqBody,
    peer_addr: SocketAddr,
    peer_ip_header: &HeaderValue,
    is_tls: bool,
    is_h3: bool,
    #[cfg(feature = "pangolin")] negotiated_sni: Option<&str>,
    #[cfg(feature = "pangolin")] handshake_mtls_policy: u64,
    handshake_listener_mtls_policy: u64,
    client_cert: Option<&ClientCertIdentity>,
    serve_ops: bool,
    allow_l7_proxy_trust: bool,
    client_upgrade: Option<OnUpgrade>,
    ws_mode: WsUpgradeMode,
    ws_tracker: Option<&WsTunnelTracker>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    let metrics_enabled = state.config.server.metrics_enabled;
    #[cfg(feature = "pangolin")]
    let has_pangolin_log = state.pangolin_access_log.is_some();
    #[cfg(not(feature = "pangolin"))]
    let has_pangolin_log = false;
    #[cfg(feature = "pangolin")]
    let has_traefik_metrics = state.metrics.has_traefik_metrics();
    #[cfg(not(feature = "pangolin"))]
    let has_traefik_metrics = false;
    let start = if metrics_enabled
        || has_traefik_metrics
        || state.config.any_access_log
        || has_pangolin_log
    {
        Some(Instant::now())
    } else {
        None
    };

    // Built-in operational endpoints are served on the public listener only when no dedicated
    // admin listener was started, never over plain HTTP when required listener mTLS is active,
    // and never over stale/CRL-revoked or SNI-mismatched TLS connections whose handshake policy
    // hash no longer matches the live listener or per-host TLS policy (they fall through to the
    // 400/421 guards below). Short-circuit on `/__` so normal traffic pays zero extra overhead.
    if serve_ops
        && parts.uri.path().starts_with("/__")
        && (is_tls || !state.config.active_mtls_required)
        && (!is_tls || state.config.listener_mtls_policy_hash == handshake_listener_mtls_policy)
    {
        #[cfg(feature = "pangolin")]
        let per_host_ok = !is_tls
            || state.per_host_tls.as_ref().is_none_or(|ph_holder| {
                ph_holder.load().as_ref().as_ref().is_none_or(|ph| {
                    !ph.has_mtls_hosts()
                        || extract_validated_request_host(&parts)
                            .ok()
                            .is_some_and(|vh| {
                                ph.verify_host_policy(negotiated_sni, vh, handshake_mtls_policy)
                            })
                })
            });
        #[cfg(not(feature = "pangolin"))]
        let per_host_ok = true;

        if per_host_ok {
            if let Some(resp) = try_serve_operational(state, &parts.method, parts.uri.path()) {
                return Ok(resp);
            }
        }
    }

    // Opt-in Traefik-compatible `GET`/`HEAD /ping` on plain-HTTP listener (`--ping-on-web`)
    // intercepted before route dispatch and HTTPS redirects so it never leaks to upstream.
    #[cfg(feature = "pangolin")]
    if !is_tls
        && state.ping_on_web
        && parts.uri.path() == "/ping"
        && (parts.method == Method::GET || parts.method == Method::HEAD)
    {
        return Ok(ping_response(state, parts.method == Method::HEAD));
    }

    let _in_flight_guard = if metrics_enabled {
        state.metrics.inc_request_start();
        InFlightGuard(Some(&state.metrics))
    } else {
        InFlightGuard(None)
    };

    // Resolve real client IP honoring trusted_proxies (disabled on PROXY protocol LOCAL/UNKNOWN)
    let peer_ip = peer_addr.ip().to_canonical();
    let is_l7_trusted = allow_l7_proxy_trust && state.config.trusted_proxies.is_trusted(peer_ip);
    let client_ip = if is_l7_trusted {
        state
            .config
            .trusted_proxies
            .resolve_client_ip(peer_ip, &parts.headers)
    } else {
        peer_ip
    };

    // Extract or generate correlation Request ID
    let req_id_header = &state.config.request_id_header;
    let request_id_val = match parts.headers.get(req_id_header) {
        Some(existing) => existing.clone(),
        None => generate_request_id_header(),
    };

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

    let mut finish_guard = RequestFinishGuard::new(
        state,
        start,
        peer_addr,
        client_ip,
        is_tls,
        &parts,
        &request_id_val,
    );

    #[cfg(feature = "pangolin")]
    let allow_encoded_slash = state.config.allow_encoded_slash;
    #[cfg(not(feature = "pangolin"))]
    let allow_encoded_slash = false;

    if (!is_tls && (https_redirect_cfg.is_some() || listener_mtls_required))
        && validate_request_path_with_options(path, allow_encoded_slash).is_err()
    {
        return Ok(finish_guard.finish_early(
            error_json(StatusCode::BAD_REQUEST, "invalid request path"),
            None,
        ));
    }

    // Always validate Host / :authority upfront (RFC 9112 §3.2 / RFC 9113 §8.3.1) BEFORE serving
    // ACME HTTP-01 challenges or redirects, so malformed/duplicate hosts always return 400.
    let validated_host = match extract_validated_request_host(&parts) {
        Ok(h) => h,
        Err(msg) => {
            return Ok(finish_guard.finish_early(error_json(StatusCode::BAD_REQUEST, msg), None));
        }
    };

    // Enforce standalone listener mTLS policy consistency across live SIGHUP rotations (CRL
    // revocations, CA rotations, or `optional` -> `required` upgrades): force persistent
    // HTTP/1.1, HTTP/2, and HTTP/3 sessions to re-handshake with `421 Misdirected Request`.
    // Must execute BEFORE ACME HTTP-01 over HTTPS so stale/mismatched TLS sessions never bypass mTLS.
    if is_tls && state.config.listener_mtls_policy_hash != handshake_listener_mtls_policy {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        state.metrics.record_tls_policy_rejection();
        let mut resp = error_json(
            StatusCode::MISDIRECTED_REQUEST,
            "TLS client certificate policy changed; please reconnect",
        );
        if parts.version <= http::Version::HTTP_11 {
            resp.headers_mut()
                .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        }
        return Ok(finish_guard.finish_early(resp, None));
    }

    // Enforce per-host mTLS SNI/Host binding and live CA policy match: reject TLS connection
    // coalescing, domain fronting, or stale keep-alive connections across live CA rotations (RFC 9110 §15.5.22).
    #[cfg(feature = "pangolin")]
    if is_tls {
        if let Some(ph_holder) = &state.per_host_tls {
            if let Some(ph) = ph_holder.load().as_ref() {
                if ph.has_mtls_hosts()
                    && !ph.verify_host_policy(negotiated_sni, validated_host, handshake_mtls_policy)
                {
                    state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                    state.metrics.record_tls_policy_rejection();
                    let mut resp = error_json(
                        StatusCode::MISDIRECTED_REQUEST,
                        "TLS SNI or mTLS policy does not match Host header",
                    );
                    if parts.version <= http::Version::HTTP_11 {
                        resp.headers_mut()
                            .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                    }
                    return Ok(finish_guard.finish_early(resp, None));
                }
            }
        }
    }

    // Serve active ACME HTTP-01 challenge responses on both HTTP and HTTPS before redirects or
    // routing, bound to the validated request Host and strict RFC 8555 token syntax. Supporting
    // HTTPS as well handles RFC 8555 §8.3 HTTP->HTTPS redirects and CDNs (e.g. Cloudflare SSL
    // Full) that forward `/.well-known/acme-challenge/*` to origin port 443.
    #[cfg(feature = "pangolin")]
    if parts.method == Method::GET || parts.method == Method::HEAD {
        if let Some(store) = &state.acme_challenges {
            if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
                if crate::acme::challenge::is_valid_acme_token_syntax(token) {
                    let key_auth_opt = validated_host.and_then(|raw_host| {
                        crate::router::with_normalized_host(raw_host, |norm| {
                            store.get_for_domain(norm, token)
                        })
                    });
                    if let Some(key_auth) = key_auth_opt {
                        let content_len = key_auth.len();
                        let body = if parts.method == Method::HEAD {
                            Bytes::new()
                        } else {
                            Bytes::from(key_auth)
                        };
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"))
                            .header(
                                "x-content-type-options",
                                HeaderValue::from_static("nosniff"),
                            )
                            .header(CONTENT_LENGTH, HeaderValue::from(content_len))
                            .body(full_body(body))
                            .unwrap();
                        return Ok(finish_guard.finish_early(resp, None));
                    }
                }
            }
        }
    }

    let https_redirect = https_redirect_cfg.filter(|hr| hr.should_redirect(path));

    // Validate request paths before Traefik rule matching so dot-segment traversal (`/public/../admin`),
    // repeated slashes (`//admin`), backslashes, and non-'/' paths (`OPTIONS *`) cannot bypass
    // `PathPrefix` / `Path` rules or Badger auth and reach upstream path normalization.
    #[cfg(feature = "pangolin")]
    if state.router.has_traefik_routes() {
        if let Err(msg) = validate_request_path_with_options(path, allow_encoded_slash) {
            return Ok(finish_guard.finish_early(error_json(StatusCode::BAD_REQUEST, msg), None));
        }
    }

    if let Some(hr) = https_redirect {
        // Apply global pre-auth rate limit to HTTP->HTTPS redirects to prevent unthrottled floods
        if let Some(rl) = &state.config.global_rate_limit {
            if let Some(resp) =
                enforce_pre_auth_rate_limit(rl, client_ip, &parts.headers, &state.metrics, None)
                    .await
            {
                return Ok(finish_guard.finish_early(resp, None));
            }
        }

        // Prevent open redirects when all configured routes are host-scoped: only redirect known hosts
        if state.router.has_host_routes() && !state.router.has_unscoped_routes() {
            let known_host = validated_host.is_some_and(|h| state.router.host_is_configured(h));
            if !known_host {
                return Ok(finish_guard.finish_early(
                    error_json(StatusCode::NOT_FOUND, "endpoint not found"),
                    None,
                ));
            }
        }

        let Some(location) =
            validated_host.and_then(|h| hr.build_location(h, path, parts.uri.query()))
        else {
            return Ok(finish_guard.finish_early(
                error_json(StatusCode::BAD_REQUEST, "missing or invalid Host header"),
                None,
            ));
        };
        let resp = Response::builder()
            .status(hr.status)
            .header(LOCATION, location)
            .body(full_body(Bytes::new()))
            .unwrap();
        return Ok(finish_guard.finish_early(resp, None));
    }

    // Hard defense-in-depth guard: if listener mTLS is `required`, never allow non-redirected
    // plain-HTTP requests through except validated ACME HTTP-01 challenge paths.
    if !is_tls && listener_mtls_required && !path.starts_with("/.well-known/acme-challenge/") {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return Ok(finish_guard.finish_early(
            error_json(StatusCode::FORBIDDEN, "client TLS certificate required"),
            None,
        ));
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
        #[cfg(feature = "pangolin")]
        let has_traefik = state.router.has_traefik_routes();
        #[cfg(not(feature = "pangolin"))]
        let has_traefik = false;

        let is_browser_preflight = req_method.is_some()
            || (!has_traefik
                && state
                    .router
                    .find_for_request(
                        is_tls,
                        req_host,
                        &Method::OPTIONS,
                        path,
                        &parts.headers,
                        parts.uri.query(),
                    )
                    .is_none());
        if is_browser_preflight {
            let preflight_ep = {
                #[cfg(feature = "pangolin")]
                if has_traefik {
                    state
                        .router
                        .find_traefik_route(
                            is_tls,
                            req_host,
                            req_method.as_ref().unwrap_or(&Method::OPTIONS),
                            path,
                            &parts.headers,
                            parts.uri.query(),
                            client_ip,
                        )
                        .map(|m| m.endpoint)
                } else {
                    state.router.find_for_preflight_protocol(
                        is_tls,
                        req_host,
                        path,
                        req_method.as_ref(),
                    )
                }
                #[cfg(not(feature = "pangolin"))]
                state.router.find_for_preflight_protocol(
                    is_tls,
                    req_host,
                    path,
                    req_method.as_ref(),
                )
            };
            let effective_cors = match preflight_ep {
                Some(ep) if ep.static_status.is_some() => None,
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
                    if let Some(mut resp) = enforce_pre_auth_rate_limit(
                        rl,
                        client_ip,
                        &parts.headers,
                        &state.metrics,
                        None,
                    )
                    .await
                    {
                        cors.apply_headers(&parts.headers, resp.headers_mut(), false);
                        return Ok(finish_guard.finish_early(resp, preflight_ep.map(Arc::as_ref)));
                    }
                }

                let mut resp = Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(full_body(Bytes::new()))
                    .unwrap();
                cors.apply_headers(&parts.headers, resp.headers_mut(), true);
                return Ok(finish_guard.finish_early(resp, preflight_ep.map(Arc::as_ref)));
            }
        }
    }

    let (mut resp, matched_ep) = if state.config.tracing_enabled {
        // Resolve route once when tracing is enabled and pass into dispatch_request (no double lookup).
        let req_host = if state.router.has_host_routes() {
            validated_host
        } else {
            None
        };
        let routing_method = if ws_mode == WsUpgradeMode::Http2Connect {
            &Method::GET
        } else {
            &parts.method
        };
        let pre_matched = {
            #[cfg(feature = "pangolin")]
            if state.router.has_traefik_routes() {
                state.router.find_traefik_route(
                    is_tls,
                    req_host,
                    routing_method,
                    path,
                    &parts.headers,
                    parts.uri.query(),
                    client_ip,
                )
            } else {
                state.router.find_for_request(
                    is_tls,
                    req_host,
                    routing_method,
                    path,
                    &parts.headers,
                    parts.uri.query(),
                )
            }
            #[cfg(not(feature = "pangolin"))]
            state.router.find_for_request(
                is_tls,
                req_host,
                routing_method,
                path,
                &parts.headers,
                parts.uri.query(),
            )
        };
        let parent_cx = crate::telemetry::extract_parent_context(
            &parts.headers,
            state.config.trust_incoming_trace,
        );
        let rid_raw = request_id_val.to_str().unwrap_or("-");
        let rid = if rid_raw.len() <= 128 && rid_raw.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            rid_raw
        } else {
            "-"
        };
        let client_ip_str = client_ip.to_string();
        let server_addr_owned: Option<String> = validated_host.and_then(|raw| {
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
        let safe_method = otel_normalized_method(&parts.method);
        let span_name = match route_template {
            Some(route) => format!("{safe_method} {route}"),
            None => safe_method.to_string(),
        };
        let server_span = match route_template {
            Some(route) => tracing::info_span!(
                "http_request",
                otel.name = span_name.as_str(),
                otel.kind = "server",
                http.request.method = safe_method,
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
                http.request.method = safe_method,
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
            ws_mode,
            ws_tracker,
            req_id_header,
            &request_id_val,
            start,
            finish_guard.abort_endpoint_slot(),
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
            ws_mode,
            ws_tracker,
            req_id_header,
            &request_id_val,
            start,
            finish_guard.abort_endpoint_slot(),
        )
        .await
    };

    // Attach correlation ID, Alt-Svc (when HTTP/3 is active on HTTPS TCP), & effective CORS headers
    if !resp.headers().contains_key(req_id_header) {
        let _ = resp
            .headers_mut()
            .try_insert(req_id_header.clone(), request_id_val.clone());
    }
    if is_tls && !is_h3 {
        // Suppress Alt-Svc only for hosts with a distinct per-host mTLS policy (different from
        // the listener's default policy already enforced by QUIC) so clients stay on HTTP/2 TCP
        // instead of hitting 421 Misdirected Request over H3.
        #[cfg(feature = "pangolin")]
        let host_has_per_host_mtls = state.per_host_tls.as_ref().is_some_and(|ph_holder| {
            let guard = ph_holder.load();
            guard.as_ref().as_ref().is_some_and(|ph| {
                ph.has_mtls_hosts()
                    && ph.policy_hash_for_host(validated_host) != ph.default_policy_hash()
            })
        });
        #[cfg(not(feature = "pangolin"))]
        let host_has_per_host_mtls = false;

        if !host_has_per_host_mtls && !resp.headers().contains_key(ALT_SVC) {
            let bound_guard = state.bound_http3_alt_svc.load();
            let effective_alt_svc = bound_guard
                .as_ref()
                .as_ref()
                .or(state.config.alt_svc_header.as_ref());
            if let Some(alt_svc) = effective_alt_svc {
                let _ = resp.headers_mut().try_insert(ALT_SVC, alt_svc.clone());
            }
        }
    }
    let effective_cors = match &matched_ep {
        Some(ep) => ep.cors.as_ref(),
        None => {
            let req_host = if state.router.has_host_routes() {
                validated_host
            } else {
                None
            };
            #[cfg(feature = "pangolin")]
            let fallback_ep = if state.router.has_traefik_routes() {
                state
                    .router
                    .find_traefik_route(
                        is_tls,
                        req_host,
                        &parts.method,
                        path,
                        &parts.headers,
                        parts.uri.query(),
                        client_ip,
                    )
                    .map(|m| m.endpoint)
            } else {
                state
                    .router
                    .find_for_preflight_protocol(is_tls, req_host, path, None)
            };
            #[cfg(not(feature = "pangolin"))]
            let fallback_ep = state
                .router
                .find_for_preflight_protocol(is_tls, req_host, path, None);
            match fallback_ep {
                Some(ep) => ep.cors.as_ref(),
                None => state.config.cors.as_ref(),
            }
        }
    };
    if let Some(cors) = effective_cors {
        cors.apply_headers(&parts.headers, resp.headers_mut(), false);
    }

    finish_guard.finish(resp.status().as_u16(), resp.headers(), matched_ep);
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

/// Fast single-pass RFC 9112 §3.2 / RFC 9113 §8.3.1 `Host` / `:authority` validation returning
/// the validated `&str` directly from raw bytes without a redundant UTF-8 pre-scan.
#[inline]
fn extract_validated_request_host(
    parts: &http::request::Parts,
) -> Result<Option<&str>, &'static str> {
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

    match raw {
        Some(r) => crate::router::validate_request_host_bytes_str(r)
            .map(Some)
            .ok_or("invalid Host header"),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn finish_request(
    state: &GatewayState,
    status: u16,
    resp_headers: &HeaderMap,
    start: Option<Instant>,
    endpoint: Option<&CompiledEndpoint>,
    peer_addr: SocketAddr,
    client_ip: IpAddr,
    is_tls: bool,
    parts: &http::request::Parts,
    request_id: &HeaderValue,
) {
    let metrics_enabled = state.config.server.metrics_enabled;
    let log_enabled = endpoint
        .map(|e| e.access_log)
        .unwrap_or(state.config.server.access_log);
    #[cfg(feature = "pangolin")]
    let pangolin_log = state.pangolin_access_log.as_deref();
    #[cfg(not(feature = "pangolin"))]
    let pangolin_log: Option<()> = None;
    #[cfg(feature = "pangolin")]
    let has_traefik_metrics = state.metrics.has_traefik_metrics();
    #[cfg(not(feature = "pangolin"))]
    let has_traefik_metrics = false;
    if !metrics_enabled && !has_traefik_metrics && !log_enabled && pangolin_log.is_none() {
        return;
    }
    let elapsed_ns = start.map_or(0, |s| s.elapsed().as_nanos() as u64);
    let elapsed_us = elapsed_ns / 1_000;
    if metrics_enabled {
        state
            .metrics
            .record_response(status, elapsed_us, endpoint.map(|e| e.metrics.as_ref()));
    }
    #[cfg(feature = "pangolin")]
    if has_traefik_metrics {
        let pg = endpoint.and_then(|e| e.pangolin.as_deref());
        state.metrics.record_traefik_request(
            is_tls,
            status,
            &parts.method,
            elapsed_us,
            pg.map(|p| &p.router_label),
            pg.map(|p| &p.service_label),
        );
    }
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
    #[cfg(feature = "pangolin")]
    if let Some(pg_log) = pangolin_log {
        let router_name = endpoint
            .and_then(|e| e.pangolin.as_deref())
            .map(|p| p.router_name.as_str());
        pg_log.record(
            peer_addr,
            client_ip,
            is_tls,
            parts,
            status,
            resp_headers,
            elapsed_ns,
            router_name,
        );
    }
    #[cfg(not(feature = "pangolin"))]
    let _ = (resp_headers, peer_addr, is_tls);
}

#[inline]
pub fn ip_to_header_value(ip: IpAddr) -> HeaderValue {
    let mut buf = crate::util::StackBuf::<48>::new();
    let _ = write!(&mut buf, "{ip}");
    HeaderValue::from_bytes(buf.as_bytes()).unwrap()
}

#[inline]
fn extract_trusted_xf_host(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all("x-forwarded-host")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && crate::router::is_valid_request_host(s))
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
                    let mut stack = crate::util::StackBuf::<256>::new();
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
        extract_trusted_xf_host(&parts.headers).and_then(|s| HeaderValue::from_str(s).ok())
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

#[inline]
fn ensure_endpoint_deadline(
    slot: &mut Option<tokio::time::Instant>,
    req_start: Option<Instant>,
    timeout: Duration,
) -> tokio::time::Instant {
    *slot.get_or_insert_with(|| {
        let base = req_start
            .map(tokio::time::Instant::from_std)
            .unwrap_or_else(tokio::time::Instant::now);
        upstream::deadline_after(base, timeout)
    })
}

/// Enforce a pre-auth rate limiter (`global`, `ip`, `header`) keeping cluster `Exact` Redis I/O
/// boxed out-of-line so `dispatch_request` keeps a compact Future frame on local/batched fast paths.
#[inline]
async fn enforce_pre_auth_rate_limit(
    rl: &EffectiveRateLimiter,
    client_ip: IpAddr,
    headers: &HeaderMap,
    metrics: &Metrics,
    deadline_slot: Option<(&mut Option<tokio::time::Instant>, Option<Instant>, Duration)>,
) -> Option<Response<ProxyBody>> {
    let decision = match rl {
        EffectiveRateLimiter::Local(l) => l.check_pre_auth(client_ip, headers),
        EffectiveRateLimiter::Cluster(c) => match c.try_check_pre_auth_sync(client_ip, headers) {
            Some(d) => d,
            None => {
                if let Some((slot, req_start, timeout)) = deadline_slot {
                    ensure_endpoint_deadline(slot, req_start, timeout);
                }
                Box::pin(c.check_exact_pre_auth(client_ip, headers)).await
            }
        },
    };
    if !decision.allowed {
        metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
        Some(rate_limit_response(decision))
    } else {
        None
    }
}

#[inline]
fn auth_error_response(metrics: &Metrics, err: AuthError) -> Response<ProxyBody> {
    metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
    match err {
        AuthError::Unauthorized(reason) => error_json(StatusCode::UNAUTHORIZED, reason),
        AuthError::Forbidden {
            message,
            www_authenticate,
        } => {
            let mut resp = error_json(StatusCode::FORBIDDEN, message);
            if let Some(hdr) = www_authenticate {
                resp.headers_mut().insert(WWW_AUTHENTICATE, hdr);
            }
            resp
        }
        AuthError::ServiceUnavailable(reason) => {
            error_json(StatusCode::SERVICE_UNAVAILABLE, reason)
        }
    }
}

#[inline]
fn finalize_buffered_response(
    status: StatusCode,
    mut headers: HeaderMap,
    out_bytes: Bytes,
    is_head: bool,
) -> Response<ProxyBody> {
    let resp_body = if is_head {
        if !out_bytes.is_empty() || !headers.contains_key(CONTENT_LENGTH) {
            headers.remove(CONTENT_LENGTH);
            let _ = headers.try_insert(CONTENT_LENGTH, HeaderValue::from(out_bytes.len()));
        }
        full_body(Bytes::new())
    } else {
        full_body(out_bytes)
    };
    let mut resp = Response::new(resp_body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

async fn read_channel_body(
    mut rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, String>>,
    max_body: usize,
) -> Result<Bytes, StatusCode> {
    let mut out = Vec::new();
    while let Some(frame_res) = rx.recv().await {
        let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_body {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

#[inline]
async fn read_incoming_body_bounded(
    incoming_body: IncomingReqBody,
    max_body: usize,
    endpoint_deadline: tokio::time::Instant,
) -> Result<Bytes, Response<ProxyBody>> {
    match incoming_body {
        IncomingReqBody::Buffered(b) => {
            if b.len() > max_body {
                Err(error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ))
            } else {
                Ok(b)
            }
        }
        IncomingReqBody::Incoming(inc) => {
            match tokio::time::timeout_at(endpoint_deadline, read_incoming_body(inc, max_body))
                .await
            {
                Ok(Ok(b)) => Ok(b),
                Ok(Err(status)) => Err(error_json(status, "request body too large or unreadable")),
                Err(_) => Err(error_json(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                )),
            }
        }
        IncomingReqBody::Channel(rx) => {
            match tokio::time::timeout_at(endpoint_deadline, read_channel_body(rx, max_body)).await
            {
                Ok(Ok(b)) => Ok(b),
                Ok(Err(status)) => Err(error_json(status, "request body too large or unreadable")),
                Err(_) => Err(error_json(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                )),
            }
        }
        IncomingReqBody::PrefixedStream(boxed) => {
            let (prefix, inc) = *boxed;
            if prefix.len() > max_body {
                return Err(error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ));
            }
            let remaining = max_body - prefix.len();
            match tokio::time::timeout_at(endpoint_deadline, read_incoming_body(inc, remaining))
                .await
            {
                Ok(Ok(rest)) => {
                    let mut out = Vec::with_capacity(prefix.len() + rest.len());
                    out.extend_from_slice(&prefix);
                    out.extend_from_slice(&rest);
                    Ok(Bytes::from(out))
                }
                Ok(Err(status)) => Err(error_json(status, "request body too large or unreadable")),
                Err(_) => Err(error_json(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                )),
            }
        }
        IncomingReqBody::PrefixedChannel(boxed) => {
            let (prefix, rx) = *boxed;
            if prefix.len() > max_body {
                return Err(error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ));
            }
            let remaining = max_body - prefix.len();
            match tokio::time::timeout_at(endpoint_deadline, read_channel_body(rx, remaining)).await
            {
                Ok(Ok(rest)) => {
                    let mut out = Vec::with_capacity(prefix.len() + rest.len());
                    out.extend_from_slice(&prefix);
                    out.extend_from_slice(&rest);
                    Ok(Bytes::from(out))
                }
                Ok(Err(status)) => Err(error_json(status, "request body too large or unreadable")),
                Err(_) => Err(error_json(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                )),
            }
        }
    }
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
    #[allow(unused_mut)] mut incoming_body: IncomingReqBody,
    peer_ip: IpAddr,
    peer_ip_header: &HeaderValue,
    client_ip: IpAddr,
    is_l7_trusted: bool,
    validated_host: Option<&'a str>,
    is_tls: bool,
    client_cert: Option<&ClientCertIdentity>,
    client_upgrade: Option<OnUpgrade>,
    ws_mode: WsUpgradeMode,
    ws_tracker: Option<&WsTunnelTracker>,
    req_id_header: &HeaderName,
    request_id_val: &HeaderValue,
    req_start: Option<Instant>,
    abort_endpoint: Option<&mut Option<&'a CompiledEndpoint>>,
) -> (Response<ProxyBody>, Option<&'a CompiledEndpoint>) {
    // 1. Route matching (reuses pre-resolved match when tracing is enabled; zero extra state when disabled)
    let path = parts.uri.path();
    let routing_method = if ws_mode == WsUpgradeMode::Http2Connect {
        &Method::GET
    } else {
        &parts.method
    };
    let matched_opt = match pre_match {
        PreMatch::Resolved(m) => m,
        PreMatch::Unresolved => {
            let req_host = if state.router.has_host_routes() {
                validated_host
            } else {
                None
            };
            #[cfg(feature = "pangolin")]
            if state.router.has_traefik_routes() {
                state.router.find_traefik_route(
                    is_tls,
                    req_host,
                    routing_method,
                    path,
                    &parts.headers,
                    parts.uri.query(),
                    client_ip,
                )
            } else {
                state.router.find_for_request(
                    is_tls,
                    req_host,
                    routing_method,
                    path,
                    &parts.headers,
                    parts.uri.query(),
                )
            }
            #[cfg(not(feature = "pangolin"))]
            state.router.find_for_request(
                is_tls,
                req_host,
                routing_method,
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
                validated_host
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
                    if let Some(resp) = enforce_pre_auth_rate_limit(
                        rl,
                        client_ip,
                        &parts.headers,
                        &state.metrics,
                        None,
                    )
                    .await
                    {
                        return (resp, None);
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
                    if let Some(resp) = enforce_pre_auth_rate_limit(
                        rl,
                        client_ip,
                        &parts.headers,
                        &state.metrics,
                        None,
                    )
                    .await
                    {
                        return (resp, None);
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
    let matched_ep = Some(endpoint.as_ref());
    if let Some(slot) = abort_endpoint {
        *slot = matched_ep;
    }
    if ws_mode == WsUpgradeMode::Http2Connect
        && endpoint.output_encoding != crate::config::OutputEncoding::NoOp
    {
        return (
            error_json(
                StatusCode::METHOD_NOT_ALLOWED,
                "WebSocket over HTTP/2 requires output_encoding: no-op",
            ),
            matched_ep,
        );
    }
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
        #[cfg(feature = "pangolin")]
        let allow_encoded_slash = state.config.allow_encoded_slash;
        #[cfg(not(feature = "pangolin"))]
        let allow_encoded_slash = false;
        if let Err(msg) = validate_request_path_with_options(path, allow_encoded_slash) {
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
            #[cfg(feature = "pangolin")]
            let rl_client_ip = endpoint
                .pangolin
                .as_ref()
                .and_then(|pg| pg.rate_limit_ip_strategy.as_ref())
                .and_then(|strat| {
                    strat.extract_ip(peer_ip, client_ip, is_l7_trusted, &parts.headers)
                })
                .unwrap_or(client_ip);
            #[cfg(not(feature = "pangolin"))]
            let rl_client_ip = client_ip;

            #[cfg(feature = "pangolin")]
            let rl_host_override = endpoint
                .pangolin
                .as_ref()
                .is_some_and(|pg| pg.rate_limit_use_host);
            #[cfg(not(feature = "pangolin"))]
            let rl_host_override = false;

            let rl_resp = if rl_host_override {
                let key = validated_host
                    .and_then(|h| {
                        crate::router::with_normalized_host(h, |norm| {
                            Some(IdentityBucketKey::from_identity_bytes(norm.as_bytes()))
                        })
                    })
                    .unwrap_or_else(|| IdentityBucketKey::from_identity_bytes(b""));
                let decision = match rl {
                    EffectiveRateLimiter::Local(l) => l.check_with_identity(key),
                    EffectiveRateLimiter::Cluster(c) => match c.try_check_identity_sync(key) {
                        Some(d) => d,
                        None => {
                            ensure_endpoint_deadline(
                                &mut endpoint_deadline,
                                req_start,
                                endpoint.timeout,
                            );
                            Box::pin(c.check_exact_identity(key)).await
                        }
                    },
                };
                if !decision.allowed {
                    state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                    Some(rate_limit_response(decision))
                } else {
                    None
                }
            } else {
                enforce_pre_auth_rate_limit(
                    rl,
                    rl_client_ip,
                    &parts.headers,
                    &state.metrics,
                    Some((&mut endpoint_deadline, req_start, endpoint.timeout)),
                )
                .await
            };
            if let Some(resp) = rl_resp {
                return (resp, matched_ep);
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
                    ensure_endpoint_deadline(&mut endpoint_deadline, req_start, endpoint.timeout)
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
                    Ok(Err(err)) => return (auth_error_response(&state.metrics, err), matched_ep),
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
                    Err(err) => return (auth_error_response(&state.metrics, err), matched_ep),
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
                                ensure_endpoint_deadline(
                                    &mut endpoint_deadline,
                                    req_start,
                                    endpoint.timeout,
                                );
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

    // 4d. Per-endpoint built-in static file / SPA server
    if let Some(static_files) = &endpoint.static_files {
        if ws_mode != WsUpgradeMode::None {
            let mut resp = error_json(
                StatusCode::METHOD_NOT_ALLOWED,
                "WebSocket upgrades are not supported on static_files endpoints",
            );
            resp.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            endpoint.apply_response_headers(resp.headers_mut());
            return (resp, matched_ep);
        }
        let mut resp = if let Some(hit) = static_files.try_serve_hot_hit(
            &parts.method,
            path,
            &parts.headers,
            endpoint.compression.as_ref(),
        ) {
            hit
        } else {
            Box::pin(static_files.serve(
                &parts.method,
                path,
                &parts.headers,
                endpoint.compression.as_ref(),
            ))
            .await
        };
        endpoint.apply_response_headers(resp.headers_mut());
        return (resp, matched_ep);
    }

    // 4e. Per-endpoint built-in HTTP redirect (Gateway API `RequestRedirect` / Traefik `redirectScheme`)
    if let Some(redirect) = &endpoint.redirect {
        let incoming_scheme = resolve_effective_scheme(parts, is_tls, is_l7_trusted);
        if redirect.is_scheme_only_self_redirect(incoming_scheme, validated_host) {
            if endpoint.backends.is_empty() {
                return (
                    error_json(
                        StatusCode::LOOP_DETECTED,
                        "redirect loop prevented: request already uses target scheme",
                    ),
                    matched_ep,
                );
            }
        } else {
            let need_incoming_host = redirect.hostname.is_none()
                || (redirect.port.is_none()
                    && redirect
                        .scheme
                        .as_deref()
                        .is_none_or(|s| s.eq_ignore_ascii_case(incoming_scheme)));
            let req_host = if need_incoming_host {
                if let Some(h) = validated_host {
                    Some(h)
                } else if redirect.hostname.is_none() {
                    return (
                        error_json(StatusCode::BAD_REQUEST, "missing Host header for redirect"),
                        matched_ep,
                    );
                } else {
                    None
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
    }

    // 4f. Optional Pangolin middleware chain boxed out-of-line so non-Pangolin endpoints pay zero
    //     Future-frame overhead.
    #[cfg(feature = "pangolin")]
    let (pangolin_ov, _in_flight_guards) = if let Some(pg) = &endpoint.pangolin {
        match Box::pin(pangolin_chain::execute_pangolin_chain(
            pangolin_chain::PangolinChainCtx {
                state,
                endpoint,
                parts,
                path,
                validated_host,
                peer_ip,
                client_ip,
                is_l7_trusted,
                is_tls,
                client_cert,
                req_start,
            },
            pg,
            incoming_body,
            &mut endpoint_deadline,
            &mut propagated_headers,
        ))
        .await
        {
            pangolin_chain::PangolinChainOutcome::Continue {
                incoming_body: next_body,
                overrides,
                in_flight_guards,
            } => {
                incoming_body = next_body;
                (overrides, in_flight_guards)
            }
            pangolin_chain::PangolinChainOutcome::Respond(resp) => return (resp, matched_ep),
        }
    } else {
        (None, SmallVec::new())
    };

    #[cfg(feature = "pangolin")]
    let base_req_headers: &HeaderMap =
        pangolin_chain::PangolinOverrides::current_headers(&pangolin_ov, &parts.headers);
    #[cfg(not(feature = "pangolin"))]
    let base_req_headers: &HeaderMap = &parts.headers;

    // RFC 9110 §14.2: `Range` is only defined for `GET`. When a `HEAD` request falls back to a
    // `GET` route (`head_fallback_to_get`, sending `GET` upstream), strip `Range` and `If-Range`
    // so neither the cache key nor the synthesized upstream `GET` can elicit `206 Partial Content`.
    let head_range_stripped_headers: Option<Box<HeaderMap>> = if matched.head_fallback_to_get
        && (base_req_headers.contains_key(RANGE) || base_req_headers.contains_key(IF_RANGE))
    {
        let mut h = base_req_headers.clone();
        h.remove(RANGE);
        h.remove(IF_RANGE);
        Some(Box::new(h))
    } else {
        None
    };
    let effective_req_headers: &HeaderMap = head_range_stripped_headers
        .as_deref()
        .unwrap_or(base_req_headers);

    #[cfg(feature = "pangolin")]
    let effective_path: &str = pangolin_ov
        .as_deref()
        .and_then(|o| o.path.as_deref())
        .unwrap_or(path);
    #[cfg(not(feature = "pangolin"))]
    let effective_path: &str = path;

    // 5. Filtered query string & cache key
    // Bypass cache when endpoint has auth or a verified client cert (prevent cross-identity leaks)
    // or wildcard input_headers "*" (prevent unbounded cache cardinality).
    #[cfg(feature = "pangolin")]
    let raw_query_for_filter = match pangolin_ov.as_deref().and_then(|o| o.query.as_ref()) {
        Some(opt) => opt.as_deref(),
        None => parts.uri.query(),
    };
    #[cfg(not(feature = "pangolin"))]
    let raw_query_for_filter = parts.uri.query();
    let filtered_query = endpoint
        .input_query_strings
        .filter_query(raw_query_for_filter);
    #[cfg(feature = "pangolin")]
    let has_pangolin_auth = endpoint.pangolin.as_ref().is_some_and(|pg| {
        !pg.basic_auths.is_empty()
            || !pg.digest_auths.is_empty()
            || !pg.forward_auths.is_empty()
            || !pg.badgers.is_empty()
            || !pg.crowdsecs.is_empty()
    });
    #[cfg(not(feature = "pangolin"))]
    let has_pangolin_auth = false;
    let is_cacheable = endpoint.cache.is_some()
        && endpoint.auth.is_none()
        && !has_pangolin_auth
        && client_cert.is_none()
        && !matches!(endpoint.input_headers, HeaderFilter::All)
        && !(endpoint.cache_forwards_range
            && (effective_req_headers.contains_key(RANGE)
                || effective_req_headers.contains_key(IF_RANGE)))
        && client_upgrade.is_none()
        && (parts.method == Method::GET || parts.method == Method::HEAD);
    let req_has_authorization = is_cacheable && effective_req_headers.contains_key(AUTHORIZATION);

    let cache_key = if is_cacheable {
        Some(build_cache_key(
            endpoint,
            upstream_method,
            parts,
            effective_req_headers,
            filtered_query.as_deref(),
            req_id_header,
            is_l7_trusted,
            is_tls,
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
        if req_has_authorization {
            // RFC 9111 §3.5: when a request carries `Authorization`, only serve an existing
            // cached entry if the stored response explicitly opted into shared caching
            // (`public`, `s-maxage`, or `must-revalidate`). Never coalesce authenticated misses
            // with unauthenticated singleflight waiters or capture credentials in SWR tasks.
            if let CacheLookup::Fresh(cached) = cache.lookup(key) {
                if cached.allow_shared_with_auth {
                    state.metrics.inc_cache_hit();
                    let resp = build_cached_response(
                        endpoint,
                        effective_req_headers,
                        is_head,
                        &cached,
                        "HIT",
                    )
                    .await;
                    return (resp, matched_ep);
                }
            }
        } else {
            match cache.lookup(key) {
                CacheLookup::Fresh(cached) => {
                    state.metrics.inc_cache_hit();
                    let resp = build_cached_response(
                        endpoint,
                        effective_req_headers,
                        is_head,
                        &cached,
                        "HIT",
                    )
                    .await;
                    return (resp, matched_ep);
                }
                initial_miss_or_stale => {
                    let dl = ensure_endpoint_deadline(
                        &mut endpoint_deadline,
                        req_start,
                        endpoint.timeout,
                    );
                    match Box::pin(resolve_cache_miss_or_stale(
                        state,
                        endpoint,
                        cache,
                        key,
                        initial_miss_or_stale,
                        parts,
                        effective_path,
                        effective_req_headers,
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
            .and_then(|s| s.trim().parse::<u64>().ok())
    } else {
        None
    };

    // Always enforce fast pre-flight 413 BEFORE deciding whether to buffer for mirroring
    if let Some(cl) = parsed_content_length {
        if cl > max_body as u64 {
            return (
                error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ),
                matched_ep,
            );
        }
    }

    let endpoint_deadline = endpoint_deadline.unwrap_or_else(|| {
        let base = req_start
            .map(tokio::time::Instant::from_std)
            .unwrap_or_else(tokio::time::Instant::now);
        upstream::deadline_after(base, endpoint.timeout)
    });

    // Never pre-buffer streaming gRPC requests without Content-Length (prevents bidi stream deadlock)
    // or request bodies larger than MAX_MIRROR_BODY_BYTES (prevents mirror RAM amplification).
    // Only inspect Content-Type and mirror permits when the endpoint actually configures a mirror.
    let mut mirror_targets: SmallVec<[(Arc<crate::config::compiled::CompiledMirror>, usize); 2]> =
        SmallVec::new();
    let is_unbounded_grpc_stream = (endpoint.mirror.is_some()
        || !endpoint.extra_mirrors.is_empty()
        || !endpoint.fallback_backends.is_empty())
        && has_incoming_body
        && parsed_content_length.is_none()
        && is_grpc_content_type(&parts.headers);
    if (endpoint.mirror.is_some() || !endpoint.extra_mirrors.is_empty())
        && client_upgrade.is_none()
        && !is_unbounded_grpc_stream
        && state.mirror_semaphore.available_permits() > 0
    {
        for mirror in endpoint.mirror.iter().chain(endpoint.extra_mirrors.iter()) {
            let cap = mirror
                .max_body_size
                .map_or(MAX_MIRROR_BODY_BYTES, |s| s.min(MAX_MIRROR_BODY_BYTES));
            let too_large = parsed_content_length.is_some_and(|cl| cl > cap as u64);
            if !too_large && mirror.should_mirror() {
                mirror_targets.push((Arc::clone(mirror), cap));
            }
        }
    }
    let max_selected_mirror_cap = mirror_targets.iter().map(|(_, c)| *c).max().unwrap_or(0);
    let can_buffer_for_failover = !endpoint.fallback_backends.is_empty()
        && client_upgrade.is_none()
        && !is_unbounded_grpc_stream
        && parsed_content_length.is_none_or(|cl| cl <= MAX_MIRROR_BODY_BYTES as u64)
        && (max_body <= MAX_MIRROR_BODY_BYTES || parsed_content_length.is_some());
    // Pre-buffer small retry-eligible `no-op` bodies (<= 64 KiB with explicit Content-Length and
    // no `Expect: 100-continue`) so retries and `fast_http1` keep-alive replay work seamlessly.
    let can_buffer_for_retry = client_upgrade.is_none()
        && !is_unbounded_grpc_stream
        && endpoint.backends.first().is_some_and(|b| {
            if b.retries == 0 {
                return false;
            }
            let effective_method = b.method_override.as_ref().unwrap_or(upstream_method);
            b.can_retry_method(effective_method)
        })
        && parsed_content_length.is_some_and(|cl| cl <= MAX_RETRY_BODY_BYTES as u64)
        && !parts.headers.contains_key(EXPECT);

    enum PreparedReqBody {
        Buffered(Bytes),
        Passthrough(PassthroughReqBody),
    }

    let mut mirror_body: Option<Bytes> = None;
    let prepared_body = match endpoint.output_encoding {
        OutputEncoding::NoOp => {
            if client_upgrade.is_some() || incoming_body.is_end_stream() {
                if !mirror_targets.is_empty() {
                    mirror_body = Some(Bytes::new());
                }
                PreparedReqBody::Passthrough(PassthroughReqBody::Empty)
            } else {
                let need_mirror_buffer = !mirror_targets.is_empty()
                    && (max_body <= max_selected_mirror_cap || parsed_content_length.is_some());
                if need_mirror_buffer || can_buffer_for_failover || can_buffer_for_retry {
                    let read_cap = if !need_mirror_buffer && !can_buffer_for_failover {
                        max_body.min(MAX_RETRY_BODY_BYTES)
                    } else {
                        max_body
                    };
                    let req_body = match read_incoming_body_bounded(
                        incoming_body,
                        read_cap,
                        endpoint_deadline,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(resp) => return (resp, matched_ep),
                    };
                    if !mirror_targets.is_empty() && req_body.len() <= max_selected_mirror_cap {
                        mirror_body = Some(req_body.clone());
                    }
                    PreparedReqBody::Passthrough(PassthroughReqBody::Buffered(req_body))
                } else {
                    PreparedReqBody::Passthrough(incoming_body.into_passthrough())
                }
            }
        }
        OutputEncoding::Json => {
            let req_body = if client_upgrade.is_some() || incoming_body.is_end_stream() {
                Bytes::new()
            } else {
                match read_incoming_body_bounded(incoming_body, max_body, endpoint_deadline).await {
                    Ok(b) => b,
                    Err(resp) => return (resp, matched_ep),
                }
            };
            if !mirror_targets.is_empty() && req_body.len() <= max_selected_mirror_cap {
                mirror_body = Some(req_body.clone());
            }
            PreparedReqBody::Buffered(req_body)
        }
    };

    // 8. Build gateway-controlled forwarding headers (client-supplied ones are always stripped)
    let normalize_xf_host = is_cacheable && !endpoint.has_preserve_host;
    let forwarding_headers = build_forwarding_headers(
        parts,
        peer_ip,
        peer_ip_header,
        client_ip,
        is_l7_trusted,
        is_tls,
        normalize_xf_host,
    );

    // 8b. Acquire bounded permit AFTER body readiness (prevents slow-loris permit starvation) and spawn mirror(s)
    if let Some(m_body) = mirror_body {
        for (mirror, cap) in mirror_targets {
            if m_body.len() > cap {
                continue;
            }
            if let Ok(permit) = state.mirror_semaphore.clone().try_acquire_owned() {
                spawn_mirror_request(
                    state,
                    endpoint,
                    mirror,
                    permit,
                    upstream_method,
                    effective_path,
                    effective_req_headers,
                    parts.uri.authority(),
                    &forwarding_headers,
                    &propagated_headers,
                    &matched.params,
                    filtered_query.as_deref(),
                    m_body.clone(),
                );
            }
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
            upstream_cache_policy: UpstreamCachePolicy,
        },
        Stream {
            status: StatusCode,
            headers: HeaderMap,
            body: ProxyBody,
        },
    }

    let outer_safety_deadline =
        upstream::deadline_after(endpoint_deadline, Duration::from_millis(50));
    let exec_result = tokio::time::timeout_at(outer_safety_deadline, async {
        match prepared_body {
            PreparedReqBody::Passthrough(req_body) => {
                let res = if endpoint.fallback_backends.is_empty() {
                    let Some(first_backend) = endpoint.backends.first() else {
                        return Err(aggregate::BackendCallError {
                            status: StatusCode::SERVICE_UNAVAILABLE,
                            message: "no upstream backends configured".into(),
                        });
                    };
                    let is_h1_ws_upstream = client_upgrade.is_some()
                        && !first_backend.http2_only
                        && (ws_mode == WsUpgradeMode::Http2Connect
                            || (ws_mode == WsUpgradeMode::Http1
                                && is_websocket_upgrade(effective_req_headers)));
                    let upstream_client = if is_h1_ws_upstream {
                        first_backend.select_ws_client(&state.h1_client)
                    } else {
                        first_backend.select_client(&state.client, &state.h2_client)
                    };
                    execute_passthrough(
                        upstream_client,
                        Some(&state.fast_pool),
                        Some(&state.fast_http2_pool),
                        &state.metrics,
                        state.config.server.metrics_enabled,
                        endpoint,
                        upstream_method,
                        effective_path,
                        effective_req_headers,
                        parts.uri.authority(),
                        &forwarding_headers,
                        &propagated_headers,
                        &matched.params,
                        filtered_query.as_deref(),
                        req_body,
                        client_upgrade,
                        ws_mode,
                        ws_tracker,
                        is_cacheable,
                        is_head && !(is_cacheable && matched.head_fallback_to_get),
                        max_body,
                        endpoint_deadline,
                        state.config.tracing_enabled,
                    )
                    .await?
                } else {
                    let Some(first_backend) = endpoint.backends.first() else {
                        return Err(aggregate::BackendCallError {
                            status: StatusCode::SERVICE_UNAVAILABLE,
                            message: "no upstream backends configured".into(),
                        });
                    };
                    let total_candidates = 1 + endpoint.fallback_backends.len();
                    let replay_bytes = match &req_body {
                        PassthroughReqBody::Empty => Some(Bytes::new()),
                        PassthroughReqBody::Buffered(b) => Some(b.clone()),
                        _ => None,
                    };
                    let mut initial_body = Some(req_body);
                    let mut pending_upgrade = client_upgrade;
                    let mut final_res: Option<
                        Result<passthrough::PassthroughResponse, aggregate::BackendCallError>,
                    > = None;

                    for (idx, candidate) in std::iter::once(first_backend)
                        .chain(endpoint.fallback_backends.iter())
                        .enumerate()
                    {
                        let has_more = idx + 1 < total_candidates;
                        if has_more && !candidate.has_available_host() {
                            tracing::debug!(
                                candidate_idx = idx,
                                "failover backend has no available hosts; failing over to fallback"
                            );
                            continue;
                        }
                        if has_more && candidate.is_circuit_open() {
                            state
                                .metrics
                                .circuit_open_rejections
                                .fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(
                                candidate_idx = idx,
                                "failover backend circuit breaker open; failing over to fallback"
                            );
                            continue;
                        }
                        let attempt_body = if let Some(b) = initial_body.take() {
                            b
                        } else if let Some(ref rb) = replay_bytes {
                            if rb.is_empty() {
                                PassthroughReqBody::Empty
                            } else {
                                PassthroughReqBody::Buffered(rb.clone())
                            }
                        } else {
                            break;
                        };
                        let is_ws_req = pending_upgrade.is_some();
                        let is_h1_ws_upstream = is_ws_req
                            && !candidate.http2_only
                            && (ws_mode == WsUpgradeMode::Http2Connect
                                || (ws_mode == WsUpgradeMode::Http1
                                    && is_websocket_upgrade(effective_req_headers)));
                        let upstream_client = if is_h1_ws_upstream {
                            candidate.select_ws_client(&state.h1_client)
                        } else {
                            candidate.select_client(&state.client, &state.h2_client)
                        };
                        let attempt_upgrade = pending_upgrade.take();
                        let res = execute_passthrough_backend(
                            upstream_client,
                            Some(&state.fast_pool),
                            Some(&state.fast_http2_pool),
                            &state.metrics,
                            state.config.server.metrics_enabled,
                            endpoint,
                            candidate,
                            idx == 0,
                            upstream_method,
                            effective_path,
                            effective_req_headers,
                            parts.uri.authority(),
                            &forwarding_headers,
                            &propagated_headers,
                            &matched.params,
                            filtered_query.as_deref(),
                            attempt_body,
                            attempt_upgrade,
                            ws_mode,
                            ws_tracker,
                            is_cacheable,
                            is_head && !(is_cacheable && matched.head_fallback_to_get),
                            max_body,
                            endpoint_deadline,
                            state.config.tracing_enabled,
                        )
                        .await;
                        let effective_method = candidate
                            .method_override
                            .as_ref()
                            .unwrap_or(upstream_method);
                        let method_safe_to_failover = candidate.retry_non_idempotent
                            || matches!(
                                *effective_method,
                                Method::GET
                                    | Method::HEAD
                                    | Method::PUT
                                    | Method::DELETE
                                    | Method::OPTIONS
                            );
                        let can_failover_replay = has_more
                            && !is_ws_req
                            && replay_bytes.is_some()
                            && method_safe_to_failover;
                        match res {
                            Ok(r) => {
                                if can_failover_replay && r.status.is_server_error() {
                                    tracing::debug!(
                                        candidate_idx = idx,
                                        status = r.status.as_u16(),
                                        "failover primary returned 5xx; failing over to fallback"
                                    );
                                    // Drop primary response immediately so its socket & HostInFlightGuard
                                    // are released before attempting the fallback backend.
                                    drop(r);
                                    continue;
                                }
                                final_res = Some(Ok(r));
                                break;
                            }
                            Err(err) => {
                                let is_client_err = matches!(
                                    err.status,
                                    StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE
                                );
                                if can_failover_replay && !is_client_err {
                                    tracing::debug!(
                                        candidate_idx = idx,
                                        status = err.status.as_u16(),
                                        error = %err.message,
                                        "failover primary failed; failing over to fallback"
                                    );
                                    final_res = Some(Err(err));
                                    continue;
                                }
                                final_res = Some(Err(err));
                                break;
                            }
                        }
                    }

                    final_res.unwrap_or_else(|| {
                        Err(aggregate::BackendCallError {
                            status: StatusCode::SERVICE_UNAVAILABLE,
                            message: "all failover backends unavailable".into(),
                        })
                    })?
                };
                match res.body {
                    PassthroughBody::Buffered(body) => {
                        let upstream_cache_policy = evaluate_response_cache_policy_for_endpoint(
                            res.status,
                            &res.headers,
                            endpoint,
                            req_id_header,
                            effective_req_headers,
                        );
                        Ok::<_, aggregate::BackendCallError>(ExecOutput::Buffered {
                            status: res.status,
                            headers: res.headers,
                            body,
                            upstream_cache_policy,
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
                    Some(&state.fast_pool),
                    &state.metrics,
                    state.config.server.metrics_enabled,
                    endpoint,
                    upstream_method,
                    effective_path,
                    effective_req_headers,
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
                let cap = endpoint
                    .response_headers
                    .len()
                    .saturating_add(endpoint.set_response_headers.len())
                    .saturating_add(3)
                    .min(1024);
                let mut headers = HeaderMap::with_capacity(cap);
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                Ok(ExecOutput::Buffered {
                    status: res.status,
                    headers,
                    body: res.body,
                    upstream_cache_policy: res.upstream_cache_policy,
                })
            }
        }
    })
    .await;

    // 9b. Traefik `errors` middleware: intercept matching error status codes (from upstream
    //     responses or backend errors) and serve custom error page from the configured service.
    #[cfg(feature = "pangolin")]
    if let Some(pg) = &endpoint.pangolin {
        if !pg.errors.is_empty()
            && !crate::middleware::traefik_http::errors::CompiledErrors::has_recursion_guard(
                &parts.headers,
            )
        {
            let maybe_status = match &exec_result {
                Ok(Ok(ExecOutput::Buffered { status, .. })) => Some(*status),
                Ok(Ok(ExecOutput::Stream { status, .. })) => Some(*status),
                Ok(Err(err)) => Some(err.status),
                Err(_) => Some(StatusCode::GATEWAY_TIMEOUT),
            };
            if let Some(orig_status) = maybe_status {
                if let Some(err_mw) = pg.errors.iter().find(|e| e.matches_status(orig_status)) {
                    let err_deadline = upstream::deadline_after(
                        tokio::time::Instant::now(),
                        Duration::from_secs(5),
                    );
                    if let Some(mut custom_resp) = Box::pin(err_mw.fetch_error_page(
                        orig_status,
                        validated_host,
                        &forwarding_headers,
                        &state.client,
                        err_deadline,
                    ))
                    .await
                    {
                        if let Some(leader) = coalesce_leader.take() {
                            leader.complete_uncacheable();
                        }
                        if let Some(ov) = &pangolin_ov {
                            for (k, v) in &ov.resp_headers {
                                let _ = custom_resp.headers_mut().try_append(k.clone(), v.clone());
                            }
                        }
                        endpoint.apply_response_headers(custom_resp.headers_mut());
                        if is_head {
                            let len = custom_resp.body().size_hint().exact().unwrap_or(0);
                            custom_resp.headers_mut().remove(CONTENT_LENGTH);
                            let _ = custom_resp
                                .headers_mut()
                                .try_insert(CONTENT_LENGTH, HeaderValue::from(len));
                            *custom_resp.body_mut() = full_body(Bytes::new());
                        }
                        return (custom_resp, matched_ep);
                    }
                }
            }
        }
    }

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
            #[cfg(feature = "pangolin")]
            if let Some(ov) = &pangolin_ov {
                for (k, v) in &ov.resp_headers {
                    let _ = headers.try_append(k.clone(), v.clone());
                }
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
            upstream_cache_policy,
        } => {
            #[cfg(feature = "pangolin")]
            if let Some(ov) = &pangolin_ov {
                for (k, v) in &ov.resp_headers {
                    let _ = headers.try_append(k.clone(), v.clone());
                }
            }
            endpoint.apply_response_headers(&mut headers);

            // Store uncompressed response in cache only when status is 2xx and neither upstream
            // nor endpoint response headers forbid caching (Set-Cookie, Cache-Control: no-store/private,
            // RFC 9111 §3.5 Authorization rules, and s-maxage/max-age TTL clamping).
            let stored_entry = match (&endpoint.cache, cache_key) {
                (Some(cache), Some(key)) => try_store_cache_entry(
                    endpoint,
                    cache,
                    key,
                    status,
                    CachePayload::Borrowed(&headers, &body),
                    upstream_cache_policy,
                    req_id_header,
                    effective_req_headers,
                    req_has_authorization,
                ),
                _ => None,
            };
            let stored_ok = stored_entry.is_some();
            if let Some(leader) = coalesce_leader.take() {
                complete_coalesce_leader(*leader, stored_entry);
            }

            let cache_status = if is_cacheable {
                let cs = if req_has_authorization && !stored_ok {
                    "BYPASS"
                } else {
                    "MISS"
                };
                headers.remove("x-axle-cache");
                let _ = headers.try_insert(
                    HeaderName::from_static("x-axle-cache"),
                    HeaderValue::from_static(cs),
                );
                Some(cs)
            } else {
                None
            };

            #[cfg(feature = "pangolin")]
            if endpoint
                .pangolin
                .as_ref()
                .is_some_and(|p| p.content_type_auto_detect == Some(true))
                && !headers.contains_key(CONTENT_TYPE)
                && !body.is_empty()
            {
                let detected = detect_basic_content_type(&body);
                let _ = headers.try_insert(CONTENT_TYPE, HeaderValue::from_static(detected));
            }

            // Only slice byte ranges and advertise `Accept-Ranges: bytes` on a cold MISS when the
            // full `200 OK` representation was actually stored in `ResponseCache`; uncacheable
            // (`no-store`/`private`/`Set-Cookie`/`BYPASS`/oversized) responses must not advertise
            // synthetic range support that would amplify parallel client chunks into full fetches.
            if stored_ok {
                if let Some(range_resp) = try_build_buffered_byte_range_response(
                    endpoint,
                    effective_req_headers,
                    &mut headers,
                    status,
                    &body,
                    is_head,
                    cache_status,
                ) {
                    return (range_resp, matched_ep);
                }
            }

            let out_bytes = maybe_compress_async(
                endpoint.compression.as_ref(),
                status,
                effective_req_headers,
                &mut headers,
                body,
            )
            .await;
            if stored_ok {
                maybe_advertise_accept_ranges(endpoint, status, &mut headers);
            }
            (
                finalize_buffered_response(status, headers, out_bytes, is_head),
                matched_ep,
            )
        }
    }
}

async fn read_incoming_body(body: Incoming, max_bytes: usize) -> Result<Bytes, StatusCode> {
    upstream::read_limited_body_mapped(
        body,
        max_bytes,
        || StatusCode::PAYLOAD_TOO_LARGE,
        |_| StatusCode::BAD_REQUEST,
    )
    .await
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
pub(crate) fn error_json(status: StatusCode, msg: &str) -> Response<ProxyBody> {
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

/// Normalize HTTP method names per OpenTelemetry HTTP semantic conventions so attacker-supplied
/// custom HTTP methods cannot cause unbounded span-name cardinality.
#[inline]
pub(crate) fn otel_normalized_method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::CONNECT => "CONNECT",
        Method::OPTIONS => "OPTIONS",
        Method::TRACE => "TRACE",
        Method::PATCH => "PATCH",
        _ => "_OTHER",
    }
}

#[inline]
pub(crate) fn is_grpc_content_type(headers: &HeaderMap) -> bool {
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
    use http::header::{AGE, CACHE_CONTROL};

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

    #[test]
    fn parse_response_cache_control_honors_rfc9111_directives() {
        let eval = |cc: Option<&str>, age: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(c) = cc {
                h.insert(CACHE_CONTROL, HeaderValue::from_str(c).unwrap());
            }
            if let Some(a) = age {
                h.insert(AGE, HeaderValue::from_str(a).unwrap());
            }
            parse_response_cache_control(&h)
        };

        // No directives -> cacheable with endpoint TTL, not authorized for Authorization requests
        let p0 = eval(None, None);
        assert!(p0.cacheable);
        assert_eq!(p0.max_age, None);
        assert!(!p0.allow_shared_with_auth);

        // s-maxage takes precedence over max-age and permits shared auth caching
        let p1 = eval(Some("max-age=60, s-maxage=15"), None);
        assert!(p1.cacheable);
        assert_eq!(p1.max_age, Some(Duration::from_secs(15)));
        assert!(p1.allow_shared_with_auth);

        // s-maxage=60 overrides max-age=0 for shared caches; s-maxage=0 overrides max-age=60
        let p2 = eval(Some("max-age=0, s-maxage=60"), None);
        assert!(p2.cacheable);
        assert_eq!(p2.max_age, Some(Duration::from_secs(60)));
        assert!(!eval(Some("s-maxage=0, max-age=60"), None).cacheable);

        // Incoming Age is subtracted from max-age; already-expired responses are uncacheable
        let p3 = eval(Some("public, max-age=30"), Some("12"));
        assert!(p3.cacheable);
        assert_eq!(p3.max_age, Some(Duration::from_secs(18)));
        assert_eq!(p3.initial_age_secs, 12);
        assert!(p3.allow_shared_with_auth);
        assert!(!eval(Some("public, max-age=10"), Some("10")).cacheable);
        assert!(!eval(Some("public, max-age=10"), Some("25")).cacheable);

        // Quote-aware parsing: no-cache="Set-Cookie, Authorization" and private="X-Secret" forbid caching
        assert!(!eval(Some("public, no-cache=\"Set-Cookie, Authorization\""), None).cacheable);
        assert!(!eval(Some("private=\"X-Token\", max-age=60"), None).cacheable);
        assert!(!eval(Some("no-store, public, max-age=60"), None).cacheable);

        // Duplicate max-age picks conservative minimum
        let p4 = eval(Some("max-age=120, max-age=10"), None);
        assert_eq!(p4.max_age, Some(Duration::from_secs(10)));
        assert!(!p4.must_revalidate);

        // Fail-closed on unterminated quote, negative/malformed max-age/s-maxage, and malformed Age
        assert!(!eval(Some("ext=\"foo, no-store, private"), None).cacheable);
        assert!(!eval(Some("max-age=-1"), None).cacheable);
        assert!(!eval(Some("s-maxage=-5, max-age=60"), None).cacheable);
        assert!(!eval(Some("max-age=0s"), None).cacheable);
        assert!(!eval(Some("max-age"), None).cacheable);
        assert!(!eval(Some("public, max-age=30"), Some("not-a-number")).cacheable);
        // Comma-folded Age takes conservative maximum
        let p_folded = eval(Some("public, max-age=30"), Some("5, 12"));
        assert!(p_folded.cacheable);
        assert_eq!(p_folded.initial_age_secs, 12);
        assert_eq!(p_folded.max_age, Some(Duration::from_secs(18)));

        // must-revalidate / proxy-revalidate / s-maxage enforce must_revalidate (disable SWR);
        // bare must-revalidate without max-age must NOT authorize shared Authorization caching
        let p_mr_bare = eval(Some("must-revalidate"), None);
        assert!(p_mr_bare.cacheable);
        assert!(p_mr_bare.must_revalidate);
        assert!(!p_mr_bare.allow_shared_with_auth);

        let p_mr_fresh = eval(Some("must-revalidate, max-age=20"), None);
        assert!(p_mr_fresh.must_revalidate);
        assert!(p_mr_fresh.allow_shared_with_auth);

        let p_pr = eval(Some("proxy-revalidate, max-age=20"), None);
        assert!(p_pr.must_revalidate);
        assert!(!p_pr.allow_shared_with_auth);

        assert!(p1.must_revalidate); // s-maxage implies proxy-revalidate

        // combine_with_final_headers must NEVER allow gateway `Cache-Control: public` to widen a
        // non-public upstream response into shared auth caching
        let up_no_pub = eval(Some("max-age=30"), None);
        let gw_pub = eval(Some("public, max-age=60"), None);
        let combined = up_no_pub.combine_with_final_headers(gw_pub, true);
        assert!(!combined.allow_shared_with_auth);
        assert_eq!(combined.max_age, Some(Duration::from_secs(30)));
        // Conversely, stripping `public` in gateway Cache-Control narrows allow_shared_with_auth -> false
        let combined_strip = gw_pub.combine_with_final_headers(up_no_pub, true);
        assert!(!combined_strip.allow_shared_with_auth);
        // JSON aggregate fresh HeaderMap (no Cache-Control) preserves origin `public`
        let combined_json = gw_pub.combine_with_final_headers(eval(None, None), false);
        assert!(combined_json.allow_shared_with_auth);
    }
}
