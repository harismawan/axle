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

const MAX_INFLIGHT_MIRROR_REQUESTS: usize = 256;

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
    pub(super) mirror_semaphore: Arc<tokio::sync::Semaphore>,
    pool_fingerprint: PoolConfigFingerprint,
    pool_bg_tasks: std::collections::HashMap<PoolBgTaskKey, Arc<BackgroundTaskGuard>>,
    pub(super) swr_lifecycle: SwrLifecycle,
    #[cfg(feature = "k8s")]
    slow_routes: Option<Box<SlowRoutes>>,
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

/// Endpoints whose requests may take long, by their address, each with a state that only has this one.
///
/// A request keeps the state it was routed with alive. Where any user can cause new states and slow
/// requests, as with `axle kube`, waiting requests would otherwise keep all routes of many past
/// states in memory.
#[cfg(feature = "k8s")]
struct SlowRoutes(std::collections::HashMap<usize, std::sync::OnceLock<Option<Arc<GatewayState>>>>);

/// Requests of endpoints with at most this timeout may keep the whole state.
#[cfg(feature = "k8s")]
const SLOW_ROUTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(feature = "k8s")]
impl GatewayState {
    /// Prepare for [`Self::for_request`].
    pub(crate) fn separate_slow_routes(&mut self) {
        let slow: std::collections::HashMap<_, _> = self
            .config
            .endpoints
            .iter()
            .filter(|ep| ep.timeout > SLOW_ROUTE_TIMEOUT)
            .map(|ep| (Arc::as_ptr(ep) as usize, Default::default()))
            .collect();
        self.slow_routes = (!slow.is_empty()).then(|| Box::new(SlowRoutes(slow)));
    }

    /// The state to serve a request with, which is a small one if its route may be slow.
    #[inline]
    pub(crate) fn for_request(
        self: Arc<Self>,
        is_tls: bool,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
    ) -> Arc<Self> {
        match &self.slow_routes {
            None => self,
            Some(slow) => match self.slow_route(slow, is_tls, method, uri, headers) {
                Some(small) => small,
                None => self,
            },
        }
    }

    fn slow_route(
        &self,
        slow: &SlowRoutes,
        is_tls: bool,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
    ) -> Option<Arc<Self>> {
        // Preflight requests look for the route of another method.
        if *method == http::Method::OPTIONS {
            return None;
        }
        let method = match *method == http::Method::CONNECT {
            true => &http::Method::GET,
            false => method,
        };
        let host = super::headers::validated_request_host(headers, uri).ok()?;
        let matched =
            self.router
                .find_for_request(is_tls, host, method, uri.path(), headers, uri.query())?;
        let endpoint = matched.endpoint;
        let small = slow.0.get(&(Arc::as_ptr(endpoint) as usize))?;
        small
            .get_or_init(|| self.with_only(endpoint).ok().map(Arc::new))
            .clone()
    }

    fn with_only(
        &self,
        endpoint: &Arc<crate::config::compiled::CompiledEndpoint>,
    ) -> Result<Self, ConfigError> {
        let config = self.config.with_only(endpoint);
        Ok(Self {
            router: Router::build(&config.endpoints)?,
            config,
            client: self.client.clone(),
            h1_client: self.h1_client.clone(),
            h2_client: self.h2_client.clone(),
            fast_pool: self.fast_pool.clone(),
            fast_http2_pool: self.fast_http2_pool.clone(),
            metrics: Arc::clone(&self.metrics),
            client_connections: Arc::clone(&self.client_connections),
            cluster: self.cluster.clone(),
            mirror_semaphore: Arc::clone(&self.mirror_semaphore),
            pool_fingerprint: self.pool_fingerprint.clone(),
            pool_bg_tasks: Default::default(),
            swr_lifecycle: SwrLifecycle::new(),
            slow_routes: None,
            bound_http3_alt_svc: Arc::clone(&self.bound_http3_alt_svc),
            #[cfg(feature = "pangolin")]
            acme_challenges: self.acme_challenges.clone(),
            #[cfg(feature = "pangolin")]
            per_host_tls: self.per_host_tls.clone(),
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
        })
    }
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
            mirror_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_MIRROR_REQUESTS)),
            pool_fingerprint,
            pool_bg_tasks,
            swr_lifecycle: SwrLifecycle::new(),
            #[cfg(feature = "k8s")]
            slow_routes: None,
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
