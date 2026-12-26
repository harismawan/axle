use super::client::{self, ShardedUpstreamClient, UpstreamClient};
use super::fast_http1::{FastPoolConfig, FastPoolHandle};
use super::fast_http2::{FastHttp2Config, FastHttp2PoolHandle};
use crate::cluster::ClusterHandle;
use crate::config::compiled::{CompiledGateway, HostOverride, PoolConfigFingerprint};
use crate::config::{ConfigError, GatewayConfig};
use crate::metrics::Metrics;
use crate::middleware::health::{
    spawn_dns_discovery_task, spawn_health_check_task, BackgroundTaskGuard,
};
use crate::net::client_auth::ClientConnections;
#[cfg(any(feature = "k8s", feature = "pangolin"))]
use crate::net::tls::PerHostTlsConfig;
use crate::proxy::l7::upstream::UpstreamRuntime;
use crate::router::Router;
use http::header::HeaderValue;
use std::sync::Arc;
use tracing::info;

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
pub(super) struct SwrLifecycle {
    cancel_tx: tokio::sync::watch::Sender<bool>,
}

impl SwrLifecycle {
    fn new() -> Self {
        let (cancel_tx, _) = tokio::sync::watch::channel(false);
        Self { cancel_tx }
    }

    #[inline]
    pub(super) fn subscribe(&self) -> tokio::sync::watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }
}

impl Drop for SwrLifecycle {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
    }
}

/// Where a state has the TLS policies of hostnames.
#[cfg(any(feature = "k8s", feature = "pangolin"))]
#[derive(Clone)]
pub enum HostTlsTable {
    /// Replaced independently of states.
    #[cfg(feature = "pangolin")]
    Shared(Arc<arc_swap::ArcSwap<Option<Arc<PerHostTlsConfig>>>>),
    /// Part of a state, so that routes are never served with the policies of others.
    #[cfg(feature = "k8s")]
    Own(Arc<PerHostTlsConfig>),
    /// Of the state that a request came in with. It does not keep the table, which has the certificate
    /// authorities of all hostnames.
    #[cfg(feature = "k8s")]
    OfState(std::sync::Weak<PerHostTlsConfig>),
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
impl HostTlsTable {
    /// Ask the table something, if there is one. `replaced` is the answer if its state was replaced.
    #[inline]
    pub(crate) fn ask<T>(
        &self,
        #[cfg_attr(not(feature = "k8s"), allow(unused_variables))] replaced: T,
        question: impl FnOnce(&PerHostTlsConfig) -> T,
    ) -> Option<T> {
        match self {
            #[cfg(feature = "pangolin")]
            Self::Shared(table) => table.load().as_ref().as_ref().map(|table| question(table)),
            #[cfg(feature = "k8s")]
            Self::Own(table) => Some(question(table)),
            #[cfg(feature = "k8s")]
            Self::OfState(table) => {
                Some(table.upgrade().map_or(replaced, |table| question(&table)))
            }
        }
    }

    /// The table for a handshake, if any hostname has a policy.
    pub(crate) fn load(&self) -> Option<Arc<PerHostTlsConfig>> {
        let has_policies = |table: &&Arc<PerHostTlsConfig>| table.has_mtls_hosts();
        match self {
            #[cfg(feature = "pangolin")]
            Self::Shared(table) => table.load().as_ref().as_ref().filter(has_policies).cloned(),
            #[cfg(feature = "k8s")]
            Self::Own(table) => Some(table).filter(has_policies).cloned(),
            #[cfg(feature = "k8s")]
            Self::OfState(table) => table.upgrade().filter(|table| has_policies(&table)),
        }
    }

    #[cfg(feature = "k8s")]
    pub(crate) fn without_keeping_it(&self) -> Self {
        match self {
            Self::Own(table) => Self::OfState(Arc::downgrade(table)),
            other => other.clone(),
        }
    }
}

pub struct GatewayState {
    pub config: CompiledGateway,
    pub router: Router,
    pub client: UpstreamClient,
    pub h1_client: UpstreamClient,
    pub h2_client: ShardedUpstreamClient,
    pub(crate) fast_pool: FastPoolHandle,
    pub(crate) fast_http2_pool: FastHttp2PoolHandle,
    pub metrics: Arc<Metrics>,
    /// Connections whose handshake asked for a client certificate.
    pub(crate) client_connections: Arc<ClientConnections>,
    pub cluster: Option<Arc<ClusterHandle>>,
    pub(super) mirror_limits: Arc<super::mirror::MirrorLimits>,
    pool_fingerprint: PoolConfigFingerprint,
    pool_bg_tasks: std::collections::HashMap<PoolBgTaskKey, Arc<BackgroundTaskGuard>>,
    pub(super) swr_lifecycle: SwrLifecycle,
    #[cfg(feature = "k8s")]
    single_routes: Option<Box<SingleRoutes>>,
    /// Runtime `Alt-Svc` header populated when the HTTP/3 UDP listener binds (supports `:0` ports).
    pub bound_http3_alt_svc: Arc<arc_swap::ArcSwap<Option<HeaderValue>>>,
    #[cfg(feature = "pangolin")]
    pub acme_challenges: Option<Arc<crate::acme::challenge::AcmeChallengeStore>>,
    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    pub per_host_tls: Option<HostTlsTable>,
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

/// Lets a request keep only its own route in memory.
///
/// A request holds the state it is handled with until it is answered. Where any user can cause new
/// states and slow requests, as with `axle kube`, waiting requests would otherwise keep all routes of
/// many replaced states.
#[cfg(feature = "k8s")]
struct SingleRoutes {
    /// The state without its routes.
    shared: Arc<GatewayState>,
    /// A router for each endpoint alone, by the address of the endpoint, built by its first request.
    routers: std::collections::HashMap<usize, std::sync::OnceLock<Option<Arc<Router>>>>,
    /// Rate limiters from this one on belong to a later state.
    newer_limiters: crate::middleware::rate_limit::LimiterId,
}

/// What a request keeps in memory until it is answered. Chosen for each connection, so that
/// [`OwnRoute`] costs nothing where it is not used.
pub(crate) trait RequestState: Send + Sync + 'static {
    /// Whether to load the state before the body of an HTTP/3 request is read, which can take longer than
    /// any route, and not afterwards.
    const KEEP_WHILE_READING: bool;
    /// How much of an HTTP/1.1 connection may be buffered, instead of 400 KiB. Headers up to this size
    /// are accepted, and from twice this size on a request gets a `431`. They are held until the answer,
    /// once as read and once as sent to the backend.
    const MAX_HTTP1_BUFFER: Option<usize>;

    /// `method` is the one to find the route with, see [`routing_method`](super::ws::routing_method).
    fn new(
        state: Arc<GatewayState>,
        is_tls: bool,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
    ) -> Self;
    fn state(&self) -> &GatewayState;
    fn router(&self) -> &Router;
}

impl RequestState for Arc<GatewayState> {
    const KEEP_WHILE_READING: bool = true;
    const MAX_HTTP1_BUFFER: Option<usize> = None;

    #[inline(always)]
    fn new(
        state: Arc<GatewayState>,
        _is_tls: bool,
        _method: &http::Method,
        _uri: &http::Uri,
        _headers: &http::HeaderMap,
    ) -> Self {
        state
    }

    #[inline(always)]
    fn state(&self) -> &GatewayState {
        self
    }

    #[inline(always)]
    fn router(&self) -> &Router {
        &self.router
    }
}

/// A state and, if that has no routes, a router for this request.
#[cfg(feature = "k8s")]
pub(crate) struct OwnRoute {
    state: Arc<GatewayState>,
    router: Option<Arc<Router>>,
}

#[cfg(feature = "k8s")]
impl RequestState for OwnRoute {
    const KEEP_WHILE_READING: bool = false;
    const MAX_HTTP1_BUFFER: Option<usize> = Some(128 * 1024);

    /// Match the request, and drop all routes that it does not need. The router that is left gives the
    /// same answers for this request. One that matches no route is answered at once, and keeps them.
    fn new(
        state: Arc<GatewayState>,
        is_tls: bool,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
    ) -> Self {
        let single = state.single_routes.as_deref().and_then(|single| {
            let router = state.single_router(single, is_tls, method, uri, headers)?;
            Some((Arc::clone(&single.shared), router))
        });
        match single {
            Some((state, router)) => Self {
                state,
                router: Some(router),
            },
            None => Self {
                state,
                router: None,
            },
        }
    }

    fn state(&self) -> &GatewayState {
        &self.state
    }

    fn router(&self) -> &Router {
        self.router.as_deref().unwrap_or(&self.state.router)
    }
}

#[cfg(feature = "k8s")]
impl GatewayState {
    /// Prepare for [`OwnRoute`].
    pub(crate) fn separate_routes(&mut self) {
        let endpoints = self.config.all_endpoints();
        self.single_routes = Some(Box::new(SingleRoutes {
            routers: endpoints
                .map(|ep| (Arc::as_ptr(ep) as usize, Default::default()))
                .collect(),
            shared: Arc::new(self.without_routes()),
            newer_limiters: crate::middleware::rate_limit::LimiterId::next(),
        }));
    }

    /// Forget clients whose rate limit has recovered, or was replaced. A later state can be in use already.
    pub(crate) fn clean_rate_limiters(&self) {
        let Some(newer) = self.single_routes.as_ref().map(|s| s.newer_limiters) else {
            return;
        };
        use std::collections::{HashMap, HashSet};
        let limiters = self.config.all_endpoints().map(|ep| &ep.rate_limit);
        let tables = self.config.reload_state.client_tables();
        let mut groups: HashMap<_, (_, HashSet<u64>)> = tables
            .map(|table| (Arc::as_ptr(table), (table, HashSet::new())))
            .collect();
        for (table, limiter) in limiters.flatten().filter_map(|l| l.local().group()) {
            let group = groups.entry(Arc::as_ptr(table));
            let group = group.or_insert_with(|| (table, HashSet::new()));
            group.1.insert(limiter);
        }
        for (table, limiters) in groups.values() {
            table.remove_recovered(limiters, newer);
        }
    }

    pub(crate) fn has_separate_routes(&self) -> bool {
        self.single_routes.is_some()
    }

    fn single_router(
        &self,
        single: &SingleRoutes,
        is_tls: bool,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
    ) -> Option<Arc<Router>> {
        use http::header::{ACCESS_CONTROL_REQUEST_METHOD, ORIGIN};
        let host = super::headers::validated_request_host(headers, uri).ok()?;
        let (path, query) = (uri.path(), uri.query());
        let matched = self
            .router
            .find_for_request(is_tls, host, method, path, headers, query);
        let is_default = matched.is_none();
        let endpoint = match matched {
            Some(matched) => matched.endpoint,
            None => {
                let default = self.router.default_backend_for(is_tls, host)?;
                let methods = self
                    .router
                    .allowed_methods_for_request(is_tls, host, path, headers, query);
                methods.is_empty().then_some(default)?
            }
        };
        let default = || is_default.then(|| Arc::clone(endpoint));
        if *method == http::Method::OPTIONS && headers.contains_key(ORIGIN) {
            // The settings for a preflight request can be those of another route, for another host
            // pattern. Both keep their patterns, which decide between them.
            let requested = headers.get(ACCESS_CONTROL_REQUEST_METHOD);
            let requested = requested.and_then(|v| http::Method::from_bytes(v.as_bytes()).ok());
            let preflight =
                self.router
                    .find_for_preflight_protocol(is_tls, host, path, requested.as_ref());
            if let Some(preflight) = preflight.filter(|ep| !Arc::ptr_eq(ep, endpoint)) {
                let own = (!is_default).then_some(endpoint);
                let both: Vec<_> = [preflight].into_iter().chain(own).cloned().collect();
                let router = Router::build_with_default_backend(&both, default());
                return router.ok().map(Arc::new);
            }
        }
        let router = single.routers.get(&(Arc::as_ptr(endpoint) as usize))?;
        let build = || {
            let own = (!is_default).then_some(endpoint);
            let router = Router::for_any_host(own, default());
            router.ok().map(Arc::new)
        };
        router.get_or_init(build).clone()
    }

    fn without_routes(&self) -> Self {
        Self {
            config: self.config.without_endpoints(),
            router: Router::empty(),
            client: self.client.clone(),
            h1_client: self.h1_client.clone(),
            h2_client: self.h2_client.clone(),
            fast_pool: self.fast_pool.clone(),
            fast_http2_pool: self.fast_http2_pool.clone(),
            metrics: Arc::clone(&self.metrics),
            client_connections: Arc::clone(&self.client_connections),
            cluster: self.cluster.clone(),
            mirror_limits: Arc::clone(&self.mirror_limits),
            pool_fingerprint: self.pool_fingerprint.clone(),
            pool_bg_tasks: Default::default(),
            swr_lifecycle: SwrLifecycle::new(),
            single_routes: None,
            bound_http3_alt_svc: Arc::clone(&self.bound_http3_alt_svc),
            #[cfg(feature = "pangolin")]
            acme_challenges: self.acme_challenges.clone(),
            #[cfg(any(feature = "k8s", feature = "pangolin"))]
            per_host_tls: self
                .per_host_tls
                .as_ref()
                .map(HostTlsTable::without_keeping_it),
            #[cfg(feature = "pangolin")]
            pangolin_access_log: self.pangolin_access_log.clone(),
            #[cfg(feature = "pangolin")]
            https_tcp_passthrough: Arc::clone(&self.https_tcp_passthrough),
            #[cfg(feature = "pangolin")]
            ping_on_web: self.ping_on_web,
            #[cfg(feature = "pangolin")]
            traefik_api_enabled: self.traefik_api_enabled,
            #[cfg(feature = "pangolin")]
            traefik_api_snapshot: self.traefik_api_snapshot.clone(),
            #[cfg(feature = "pangolin")]
            acme_manager: self.acme_manager.clone(),
        }
    }
}

impl GatewayState {
    #[inline]
    pub(super) fn upstream_runtime(&self) -> UpstreamRuntime<'_> {
        UpstreamRuntime {
            client: &self.client,
            h2_client: &self.h2_client,
            fast_pool: Some(&self.fast_pool),
            fast_http2_pool: Some(&self.fast_http2_pool),
            metrics: &self.metrics,
            metrics_enabled: self.config.server.metrics_enabled,
        }
    }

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
                    Some(prev_cluster) if prev_cluster.is_current(new_cluster_cfg)? => {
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
            // Not used, but it tells whether it could be, also by the file with the CAs of Redis.
            if let Some(cluster_cfg) = active_cluster_cfg {
                ClusterHandle::prepare(cluster_cfg, Arc::clone(&metrics))?;
            }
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
        let router = Router::build_scoped(
            &compiled.endpoints,
            compiled.default_backend.clone(),
            cfg.host_scopes.as_ref(),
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
                http2_windows: compiled.server.upstream_http2_windows,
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
            let active_endpoints: std::collections::HashSet<Arc<str>> = compiled
                .all_endpoints()
                .map(|ep| ep.metrics_key.clone())
                .collect();
            let active_backends: std::collections::HashSet<(
                Arc<str>,
                crate::metrics::BackendSlot,
            )> = compiled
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
                    // All upstreams of a split count as the first backend.
                    (0..ep.backends.len().max(usize::from(ep.split.is_some())))
                        .map(move |idx| (key.clone(), crate::metrics::BackendSlot::Primary(idx)))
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
                            let custom_client = backend
                                .grpc_probe_client
                                .as_ref()
                                .or(backend.client.as_ref());
                            let probe_client = match custom_client {
                                Some(c) => c.first().clone(),
                                None if backend.http2_only
                                    || hc.mode == crate::config::HealthCheckMode::Grpc =>
                                {
                                    h2_client.first().clone()
                                }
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
            client_connections: prev
                .map(|prev| Arc::clone(&prev.client_connections))
                .unwrap_or_default(),
            cluster,
            mirror_limits: prev
                .map(|prev| Arc::clone(&prev.mirror_limits))
                .unwrap_or_default(),
            pool_fingerprint,
            pool_bg_tasks,
            swr_lifecycle: SwrLifecycle::new(),
            #[cfg(feature = "k8s")]
            single_routes: None,
            bound_http3_alt_svc: prev
                .map(|p| Arc::clone(&p.bound_http3_alt_svc))
                .unwrap_or_else(|| Arc::new(arc_swap::ArcSwap::from_pointee(None))),
            #[cfg(feature = "pangolin")]
            acme_challenges: prev.and_then(|p| p.acme_challenges.clone()),
            #[cfg(any(feature = "k8s", feature = "pangolin"))]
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
        per_host_tls: Option<Arc<arc_swap::ArcSwap<Option<Arc<PerHostTlsConfig>>>>>,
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
        state.per_host_tls = per_host_tls.map(HostTlsTable::Shared);
        Ok(state)
    }
}

#[cfg(all(test, feature = "k8s"))]
mod tests {
    use super::*;
    use crate::config::compiled::CompiledEndpoint;
    use http::{HeaderMap, HeaderValue, Method, Uri};

    /// Everything that is asked about one request, as addresses of endpoints.
    fn answers(router: &Router, method: &Method, uri: &Uri, headers: &HeaderMap) -> [usize; 4] {
        let address =
            |ep: Option<&Arc<CompiledEndpoint>>| ep.map_or(0, |ep| Arc::as_ptr(ep) as usize);
        let host = super::super::headers::validated_request_host(headers, uri).unwrap();
        let host = host.filter(|_| router.has_host_routes());
        let (path, query) = (uri.path(), uri.query());
        let found = router.find_for_request(false, host, method, path, headers, query);
        let found = address(found.map(|found| found.endpoint));
        let requested = headers.get("access-control-request-method");
        let requested = requested.map(|v| Method::from_bytes(v.as_bytes()).unwrap());
        let preflight = match headers.contains_key("origin") && *method == Method::OPTIONS {
            true => router.find_for_preflight_protocol(false, host, path, requested.as_ref()),
            false => None,
        };
        let allowed = router.allowed_methods_for_request(false, host, path, headers, query);
        let is_unmatched = found == 0 && allowed.is_empty();
        let default = router
            .default_backend_for(false, host)
            .filter(|_| is_unmatched);
        [
            found,
            address(preflight),
            address(default),
            usize::from(found == 0 && !is_unmatched),
        ]
    }

    fn check_all_requests(yaml: &str) -> usize {
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let mut state = GatewayState::from_config_for_check(&cfg).unwrap();
        state.separate_routes();
        let state = Arc::new(state);

        let methods = [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::OPTIONS,
            Method::CONNECT,
        ];
        let origins = [
            None,
            Some(None),
            Some(Some("GET")),
            Some(Some("POST")),
            Some(Some("PUT")),
        ];
        let requests = methods
            .iter()
            .flat_map(|m| origins.iter().map(move |o| (m, o)));
        let mut separate = 0;
        for host in ["a.example.com", "b.example.com", "c.org"] {
            for path in ["/", "/api/1", "/x", "/any"] {
                for ((method, origin), version) in
                    requests.clone().flat_map(|r| [(r, "1"), (r, "2")])
                {
                    let uri: Uri = path.parse().unwrap();
                    let mut headers = HeaderMap::new();
                    headers.insert("host", HeaderValue::from_static(host));
                    headers.insert("x-v", HeaderValue::from_static(version));
                    if let Some(requested) = origin {
                        headers.insert("origin", HeaderValue::from_static("http://o"));
                        if let Some(requested) = requested {
                            let requested = HeaderValue::from_static(requested);
                            headers.insert("access-control-request-method", requested);
                        }
                    }
                    let own = OwnRoute::new(Arc::clone(&state), false, method, &uri, &headers);
                    let expected = answers(&state.router, method, &uri, &headers);
                    let context = format!("{method} {host}{path} {headers:?}\n{yaml}");
                    assert_eq!(
                        answers(own.router(), method, &uri, &headers),
                        expected,
                        "{context}"
                    );
                    // Only what is answered at once keeps the other routes.
                    let [found, _, default, _] = expected;
                    let is_separate = !std::ptr::eq(own.state(), &*state);
                    assert_eq!(is_separate, found != 0 || default != 0, "{context}");
                    assert!(!is_separate || own.state().config.endpoints.is_empty());
                    separate += usize::from(is_separate);
                }
            }
        }
        separate
    }

    #[test]
    fn rate_limiters_of_a_group_share_a_limit_for_clients() {
        use std::net::{IpAddr, Ipv4Addr};
        crate::tls::ensure_crypto_provider();
        let route = |path: &str, group: &str| crate::config::EndpointConfig {
            path: path.into(),
            static_status: Some(204),
            rate_limit: Some(crate::config::RateLimitConfig {
                per_second: if path == "/slow" { 0.001 } else { 1e6 },
                burst: Some(1),
                strategy: crate::config::RateLimitStrategy::Ip,
                ..Default::default()
            }),
            rate_limit_group: Some(group.into()),
            ..Default::default()
        };
        let cfg = GatewayConfig {
            endpoints: vec![route("/a", "x"), route("/slow", "x"), route("/c", "y")],
            ..GatewayConfig::from_yaml_str("endpoints: [{ path: /x, static_status: 404 }]").unwrap()
        };
        let mut state = GatewayState::from_config(&cfg).unwrap();
        state.separate_routes();
        let check = |state: &GatewayState, route: usize, client: u32| {
            let ip = IpAddr::V4(Ipv4Addr::from_bits(client));
            let limiter = state.config.endpoints[route].rate_limit.as_ref().unwrap();
            limiter.local().check(ip)
        };
        let overflows = |state: &GatewayState| {
            let counter = state.metrics.rate_limit_overflow_counter();
            counter.load(std::sync::atomic::Ordering::Relaxed)
        };
        assert!(check(&state, 1, 1));
        assert!(!check(&state, 1, 1));
        for client in 0..99_999 {
            check(&state, 0, client);
        }
        assert_eq!(overflows(&state), 0);
        check(&state, 1, 2);
        assert_eq!(
            overflows(&state),
            1,
            "the other route of the group is full too"
        );
        check(&state, 2, 2);
        assert_eq!(overflows(&state), 1);

        // It stays full after a reload, until the clients have recovered.
        let mut state = GatewayState::from_config_reloading(&cfg, &state).unwrap();
        state.separate_routes();
        check(&state, 1, 3);
        assert_eq!(overflows(&state), 2);
        std::thread::sleep(std::time::Duration::from_millis(5));
        state.clean_rate_limiters();
        assert!(check(&state, 1, 4));
        assert_eq!(overflows(&state), 2);
        assert!(!check(&state, 1, 1), "this one has not recovered");

        // A cleanup that started with the state before a reload leaves the clients of new limiters.
        let mut changed = cfg.clone();
        let limit = changed.endpoints[1].rate_limit.as_mut().unwrap();
        limit.per_second = 0.002;
        let mut later = GatewayState::from_config_reloading(&changed, &state).unwrap();
        later.separate_routes();
        assert!(check(&later, 1, 1), "it starts again with another limit");
        state.clean_rate_limiters();
        assert!(!check(&later, 1, 1));
        later.clean_rate_limiters();
        assert!(!check(&later, 1, 1));
        assert!(
            check(&state, 1, 1),
            "those of the replaced limiter are gone"
        );

        // Requests of earlier versions keep the table when the last limiter of its group is removed.
        let table = |state: &GatewayState, route: usize| {
            let limiter = state.config.endpoints[route].rate_limit.as_ref().unwrap();
            Arc::clone(limiter.local().group().unwrap().0)
        };
        let old = table(&later, 1);
        let mut unlimited = changed.clone();
        unlimited.endpoints.iter_mut().for_each(|ep| {
            ep.rate_limit = None;
            ep.rate_limit_group = None;
        });
        let mut without = GatewayState::from_config_reloading(&unlimited, &later).unwrap();
        without.separate_routes();
        assert!(!old.is_empty());
        let limited_again = GatewayState::from_config_reloading(&changed, &without).unwrap();
        assert!(Arc::ptr_eq(&old, &table(&limited_again, 1)));
        without.clean_rate_limiters();
        assert!(old.is_empty());
        let next = GatewayState::from_config_reloading(&unlimited, &without).unwrap();
        assert_eq!(next.config.reload_state.client_tables().count(), 0);
    }

    #[test]
    fn reloads_share_what_did_not_change_and_waiting_requests_keep_little_of_the_rest() {
        use crate::config::{BackendConfig, CorsConfig, EndpointConfig, HostEntry, SharedSettings};
        crate::tls::ensure_crypto_provider();
        let route = |origin: &str, hosts: usize| {
            let hosts = (0..hosts).map(|i| HostEntry::Url(format!("http://10.0.0.1:{}", 1 + i)));
            let cors = CorsConfig {
                allow_origins: vec![origin.into()],
                ..Default::default()
            };
            EndpointConfig {
                path: "/a".into(),
                output_encoding: crate::config::OutputEncoding::NoOp,
                backends: vec![BackendConfig {
                    hosts: hosts.collect(),
                    max_kept_hosts: Some(1000),
                    ..Default::default()
                }],
                shared: Some(Arc::new(SharedSettings {
                    cors: Some(cors),
                    ..Default::default()
                })),
                ..Default::default()
            }
        };
        let base = "endpoints: [{ path: /x, static_status: 404 }]";
        let config = |origin: &str, hosts: usize| GatewayConfig {
            endpoints: vec![route(origin, hosts)],
            ..GatewayConfig::from_yaml_str(base).unwrap()
        };
        let next = |endpoint: &CompiledEndpoint| {
            let backend = &endpoint.backends[0];
            let start = backend.next_host_index();
            let resolved = backend.resolve_uri_with_slot(start, 0, "/a", &[], None, None);
            resolved.unwrap().0.port_u16().unwrap()
        };
        // Retries go on from the first choice, which has a large weight here.
        let mut weighted = config("http://w", 1500);
        let hosts = weighted.endpoints[0].backends[0].hosts.iter();
        let hosts = hosts.enumerate().map(|(i, host)| HostEntry::Weighted {
            url: host.url().into(),
            weight: if i == 0 { 10_000 } else { 1 },
        });
        let hosts = hosts.collect();
        weighted.endpoints[0].backends[0].hosts = hosts;
        let state = GatewayState::from_config(&weighted).unwrap();
        let endpoint = Arc::clone(&state.config.endpoints[0]);
        let attempts = || {
            let backend = &endpoint.backends[0];
            let start = backend.next_host_index();
            let of = |attempt| backend.resolve_uri_with_slot(start, attempt, "/a", &[], None, None);
            let hosts = (0..4).map(|attempt| of(attempt).unwrap().0.port_u16().unwrap());
            hosts.collect::<std::collections::HashSet<_>>().len()
        };
        assert!((0..100).all(|_| attempts() == 4));
        drop(state);
        assert!((0..100).all(|_| attempts() == 4));

        let state = GatewayState::from_config(&config("http://a", 1500)).unwrap();
        let first = Arc::clone(&state.config.endpoints[0]);
        let seen: std::collections::HashSet<u16> = (0..1500).map(|_| next(&first)).collect();
        assert_eq!(seen.len(), 1500, "all hosts are used");

        let same = GatewayState::from_config_reloading(&config("http://a", 1500), &state).unwrap();
        let cors = |endpoint: &CompiledEndpoint| endpoint.cors.clone().unwrap();
        assert!(Arc::ptr_eq(&cors(&first), &cors(&same.config.endpoints[0])));
        drop(state);
        let seen: std::collections::HashSet<u16> = (0..1500).map(|_| next(&first)).collect();
        assert_eq!(seen.len(), 1500, "the list is still in use");

        let other = GatewayState::from_config_reloading(&config("http://b", 1400), &same).unwrap();
        assert!(!Arc::ptr_eq(
            &cors(&first),
            &cors(&other.config.endpoints[0])
        ));
        drop(same);
        let seen: std::collections::HashSet<u16> = (0..1500).map(|_| next(&first)).collect();
        assert!((32..=33).contains(&seen.len()), "{}", seen.len());
        assert_eq!(next(&other.config.endpoints[0]), 1);
    }

    #[test]
    fn a_request_gets_the_same_answers_from_its_own_route_alone() {
        crate::tls::ensure_crypto_provider();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let mut separate = 0;
        for _ in 0..150 {
            let mut routes = std::collections::BTreeMap::new();
            for _ in 0..8 {
                let host = ["a.example.com", "b.example.com", "*.example.com", ""][below(4)];
                let path = ["/", "/api", "/api/1", "/x"][below(4)];
                let path_type = ["exact", "prefix"][below(2)];
                let method = ["ANY", "GET", "POST", "PUT", "OPTIONS"][below(5)];
                let header = below(3) == 0;
                routes.insert((host, path, path_type, method, header), ());
            }
            let backends = r#"backends: [{ hosts: ["http://127.0.0.1:9000"] }]"#;
            let mut yaml = String::new();
            if below(2) == 0 {
                yaml.push_str("default_backend: { hosts: [\"http://127.0.0.1:9000\"] }\n");
            }
            yaml.push_str("endpoints:\n");
            for (host, path, path_type, method, header) in routes.keys() {
                let hosts = match host.is_empty() {
                    true => String::new(),
                    false => format!("hosts: [\"{host}\"], "),
                };
                let headers = match header {
                    true => "match_headers: [{ name: x-v, value: \"2\" }], ",
                    false => "",
                };
                yaml.push_str(&format!(
                    "  - {{ {hosts}path: {path}, path_type: {path_type}, method: {method}, {headers}{backends} }}\n"
                ));
            }
            separate += check_all_requests(&yaml);
        }
        assert!(separate > 30_000, "{separate}");
    }
}
