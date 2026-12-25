mod backend;
mod endpoint;
mod fingerprint;
#[cfg(feature = "pangolin")]
mod pangolin;
mod path_security;
mod redirect;
mod split;
#[cfg(test)]
mod tests;
mod url_template;

pub use backend::{
    BackendCompileCtx, ClientReplaced, CompiledBackend, ResolveUriError, ResolvedTarget,
    UriResolveReq,
};
use endpoint::{
    compile_auth_with_carryover, extend_unique_header_names, insert_header_map,
    merge_lowercase_list, merge_lowercase_map, reuse_or_init_dedup, reuse_or_init_fingerprinted,
    GlobalDefaults,
};
pub use endpoint::{
    CarryoverState, CompiledEndpoint, CompiledHeaderMatch, CompiledMirror, CompiledQueryParamMatch,
    EndpointId, PrecompiledParts, ReloadStateRegistry, StaticHeaders,
};
pub use fingerprint::{FileStamps, PoolConfigFingerprint};
#[cfg(feature = "pangolin")]
pub use pangolin::{
    CompiledPangolinEndpoint, CompiledPathOp, CompiledRedirectRegex, CompiledStickyCookie,
    CookieSameSite, RouterObservability, StickyCookieSpec,
};
pub use path_security::{
    validate_request_path, validate_request_path_with_options, validate_route_param,
};
pub(crate) use redirect::normalize_k8s_prefix;
pub use redirect::{CompiledHttpsRedirect, CompiledRedirect};
pub use split::{EndpointSplit, SplitPart};
pub use url_template::{CompiledUrlTemplate, ParamPosition, TemplateSegment};

use fingerprint::*;
use redirect::*;
use url_template::*;

use super::{
    normalize_route_host, AuthConfig, BackendConfig, BackendTlsConfig, CircuitBreakerConfig,
    CompressionConfig, ConfigError, DiscoveryConfig, EndpointConfig, ErrorStrategy, GatewayConfig,
    HealthCheckConfig, HttpsRedirectConfig, IntrospectionAuthConfig, IntrospectionClientAuth,
    LbStrategy, ListenerProtocol, LoggingConfig, OutlierDetectionConfig, OutputEncoding, PathType,
    RateLimitConfig, RateLimitStrategy, RedirectConfig, RetryBudgetConfig, ServerConfig,
    TracingConfig,
};
use crate::cluster::{
    rate_limit as cluster_rate_limit, ClusterCache, ClusterHandle, ClusterIntrospectionCache,
    ClusterRateLimiter,
};
use crate::metrics::{BackendMetrics, EndpointMetrics, Metrics};
use crate::middleware::auth::{CompiledAuth, CompiledAuthorization, IntrospectionCache, JwksCache};
use crate::middleware::cache::{GlobalCacheBudget, ResponseCache};
use crate::middleware::circuit_breaker::CircuitBreaker;
use crate::middleware::compression::CompiledCompression;
use crate::middleware::cors::CompiledCors;
use crate::middleware::health::{HostHealthPool, HostInFlightGuard, HostSlot, WeightedSchedule};
use crate::middleware::rate_limit::{ClientTable, EffectiveRateLimiter, RateLimiter};
use crate::middleware::trusted_proxy::TrustedProxies;
use crate::proxy::l7::client::{
    build_custom_sharded_upstream_client_with_mode, ShardedUpstreamClient, UpstreamClient,
    UpstreamProtocolMode,
};
use http::header::{HeaderName, HeaderValue, ACCEPT_RANGES, IF_RANGE, RANGE};
use http::{Method, StatusCode, Uri};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Pre-compiled prefix tree for dot-separated nested field paths (`allow` / `deny`).
#[derive(Debug, Default, Clone)]
pub struct FieldTree {
    /// If true, this entire node and all its descendants are matched.
    pub whole: bool,
    pub children: HashMap<String, FieldTree>,
}

impl FieldTree {
    pub fn compile(paths: &[String]) -> Option<Self> {
        if paths.is_empty() {
            return None;
        }
        let mut root = Self::default();
        for path in paths {
            root.insert_path(path);
        }
        Some(root)
    }

    fn insert_path(&mut self, path: &str) {
        let mut curr = self;
        for seg in path.split('.') {
            if curr.whole {
                // Ancestor already matched completely
                return;
            }
            curr = curr.children.entry(seg.to_string()).or_default();
        }
        curr.whole = true;
        curr.children.clear();
    }
}

/// Pre-compiled dot-separated source & destination paths for JSON field mapping.
#[derive(Debug, Clone)]
pub struct CompiledMapping {
    pub from: Vec<String>,
    pub to: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum HeaderFilter {
    None,
    All,
    AllowList {
        set: HashSet<HeaderName>,
        sorted: Vec<HeaderName>,
    },
}

impl HeaderFilter {
    pub fn compile(list: &[String]) -> Result<Self, ConfigError> {
        if list.is_empty() {
            return Ok(Self::None);
        }
        if list.iter().any(|s| s == "*") {
            return Ok(Self::All);
        }
        let mut set = HashSet::with_capacity(list.len());
        for raw in list {
            let hn = HeaderName::from_bytes(raw.as_bytes()).map_err(|e| {
                ConfigError::Compile(format!("invalid input_headers entry '{raw}': {e}"))
            })?;
            set.insert(hn);
        }
        let mut sorted: Vec<HeaderName> = set.iter().cloned().collect();
        sorted.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        Ok(Self::AllowList { set, sorted })
    }

    #[inline]
    pub fn allows(&self, name: &HeaderName) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::AllowList { set, .. } => set.contains(name),
        }
    }

    #[inline]
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

#[derive(Debug, Clone)]
pub enum QueryFilter {
    None,
    All,
    AllowList(HashSet<String>),
}

impl QueryFilter {
    pub fn compile(list: &[String]) -> Self {
        if list.is_empty() {
            return Self::None;
        }
        if list.iter().any(|s| s == "*") {
            return Self::All;
        }
        Self::AllowList(list.iter().cloned().collect())
    }

    pub fn filter_query(&self, raw_query: Option<&str>) -> Option<String> {
        let q = raw_query?;
        if q.is_empty() {
            return None;
        }
        match self {
            Self::None => None,
            Self::All => Some(q.to_string()),
            Self::AllowList(allowed) => {
                let mut parts = Vec::new();
                for pair in q.split('&') {
                    let key = pair.split('=').next().unwrap_or("");
                    if allowed.contains(key) {
                        parts.push(pair);
                    }
                }
                if parts.is_empty() {
                    None
                } else {
                    Some(parts.join("&"))
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum HostOverride {
    /// Default: hyper derives `Host` from the upstream backend URL.
    Default,
    /// Send a fixed `Host` header value.
    Fixed(HeaderValue),
    /// Forward the incoming client's `Host` / `:authority`.
    Preserve,
}

/// Lock-free retry budget capping retry amplification during partial upstream outages.
///
/// Primary requests deposit `ratio * 1000` millitokens (capped at `max_balance`), while
/// each retry attempt withdraws `1000` millitokens. If the ratio balance is depleted, a
/// lock-free GCRA floor of `min_retries_per_sec` still permits low-traffic retries.
pub struct RetryBudget {
    deposit_milli: i64,
    max_balance_milli: i64,
    balance_milli: AtomicI64,
    floor_epoch: Instant,
    floor_interval_ns: u64,
    floor_burst_window_ns: u64,
    floor_tat_ns: AtomicU64,
}

impl RetryBudget {
    pub fn from_config(cfg: &RetryBudgetConfig) -> Self {
        let deposit_milli = (cfg.ratio * 1000.0).round().clamp(1.0, 1000.0) as i64;
        let max_retries_burst = (cfg.min_retries_per_sec.max(10) as i64).saturating_mul(1000);
        let (floor_interval_ns, floor_burst_window_ns) = if cfg.min_retries_per_sec > 0 {
            let interval = (1_000_000_000u64 / cfg.min_retries_per_sec as u64).max(1);
            let burst_win = interval.saturating_mul(cfg.min_retries_per_sec as u64);
            (interval, burst_win)
        } else {
            (0, 0)
        };
        Self {
            deposit_milli,
            max_balance_milli: max_retries_burst,
            balance_milli: AtomicI64::new(0),
            floor_epoch: Instant::now(),
            floor_interval_ns,
            floor_burst_window_ns,
            floor_tat_ns: AtomicU64::new(0),
        }
    }

    /// Credit one primary request toward the retry budget (lock-free, bounded).
    #[inline]
    pub fn record_request(&self) {
        let mut cur = self.balance_milli.load(Ordering::Relaxed);
        loop {
            if cur >= self.max_balance_milli {
                return;
            }
            let next = cur
                .saturating_add(self.deposit_milli)
                .min(self.max_balance_milli);
            match self.balance_milli.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Try to acquire budget for one retry attempt. Returns `false` if both the ratio balance
    /// and the `min_retries_per_sec` floor are exhausted.
    ///
    /// When a retry is funded by `balance_milli`, `floor_tat_ns` is also advanced (clamped to
    /// `now + burst_window`) so the effective cap is `max(ratio * RPS, min_retries_per_sec)`
    /// rather than additive `ratio * RPS + min_retries_per_sec`.
    #[inline]
    pub fn try_acquire_retry(&self) -> bool {
        let mut cur = self.balance_milli.load(Ordering::Relaxed);
        while cur >= 1000 {
            match self.balance_milli.compare_exchange_weak(
                cur,
                cur - 1000,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if self.floor_interval_ns > 0 {
                        let now_ns =
                            self.floor_epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
                        let limit_ns = now_ns.saturating_add(self.floor_burst_window_ns);
                        let mut tat = self.floor_tat_ns.load(Ordering::Relaxed);
                        loop {
                            let new_tat = tat
                                .max(now_ns)
                                .saturating_add(self.floor_interval_ns)
                                .min(limit_ns);
                            if new_tat <= tat {
                                break;
                            }
                            match self.floor_tat_ns.compare_exchange_weak(
                                tat,
                                new_tat,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            ) {
                                Ok(_) => break,
                                Err(actual) => tat = actual,
                            }
                        }
                    }
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }

        if self.floor_interval_ns == 0 {
            return false;
        }
        let now_ns = self.floor_epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let limit_ns = now_ns.saturating_add(self.floor_burst_window_ns);
        let mut tat = self.floor_tat_ns.load(Ordering::Relaxed);
        loop {
            let base = tat.max(now_ns);
            let new_tat = base.saturating_add(self.floor_interval_ns);
            if new_tat > limit_ns {
                return false;
            }
            match self.floor_tat_ns.compare_exchange_weak(
                tat,
                new_tat,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => tat = actual,
            }
        }
    }
}

#[cfg(feature = "pangolin")]
impl CompiledGateway {
    /// Attach compiled Pangolin per-endpoint extensions (Badger, regex path rewrites, sticky
    /// cookies, mTLS header pass-through, noop service) to each freshly compiled endpoint.
    /// Fails closed if lengths mismatch or any endpoint `Arc` is already shared.
    pub fn attach_pangolin_extras(
        &mut self,
        extras: Vec<Option<CompiledPangolinEndpoint>>,
    ) -> Result<(), ConfigError> {
        if self.endpoints.len() != extras.len() {
            return Err(ConfigError::Compile(format!(
                "Pangolin extras count ({}) does not match compiled endpoints ({})",
                extras.len(),
                self.endpoints.len()
            )));
        }
        for (ep_arc, extra) in self.endpoints.iter_mut().zip(extras) {
            if let Some(p) = extra {
                let ep = Arc::get_mut(ep_arc).ok_or_else(|| {
                    ConfigError::Compile(
                        "cannot attach Pangolin middleware to shared CompiledEndpoint Arc"
                            .to_string(),
                    )
                })?;
                ep.pangolin = Some(Box::new(p));
            }
        }
        Ok(())
    }
}

fn get_or_create_jwks_cache(
    url: &str,
    refresh_interval: Duration,
    prev_state: Option<&ReloadStateRegistry>,
    next_state: &mut ReloadStateRegistry,
    resets: &mut Vec<String>,
) -> Arc<JwksCache> {
    let key = JwksCacheKey {
        url: url.to_string(),
        refresh_interval,
    };
    reuse_or_init_dedup(
        key,
        prev_state.map(|p| &p.jwks_caches),
        &mut next_state.jwks_caches,
        resets,
        || format!("jwks_cache({url})"),
        || Ok(Arc::new(JwksCache::new(url.to_string(), refresh_interval))),
    )
    .expect("infallible JwksCache::new")
}

fn get_or_create_introspection_cache(
    cfg: &IntrospectionAuthConfig,
    prev_state: Option<&ReloadStateRegistry>,
    next_state: &mut ReloadStateRegistry,
    resets: &mut Vec<String>,
) -> Arc<IntrospectionCache> {
    let key = IntrospectionCacheKey::from_cfg(cfg);
    reuse_or_init_dedup(
        key,
        prev_state.map(|p| &p.introspection_caches),
        &mut next_state.introspection_caches,
        resets,
        || format!("introspection_cache({})", cfg.url),
        || {
            Ok(Arc::new(IntrospectionCache::new(
                cfg.cache_max_entries,
                cfg.circuit_breaker.as_ref(),
            )))
        },
    )
    .expect("infallible IntrospectionCache::new")
}

fn build_cluster_introspection(
    cfg: &IntrospectionAuthConfig,
    cluster: Option<&Arc<ClusterHandle>>,
) -> Option<Arc<ClusterIntrospectionCache>> {
    cluster.and_then(|handle| {
        if handle.cfg.introspection.enabled {
            Some(ClusterIntrospectionCache::new(handle, cfg))
        } else {
            None
        }
    })
}

fn wrap_rate_limit(
    local: Arc<RateLimiter>,
    cluster: Option<&Arc<ClusterHandle>>,
    hosts: &[String],
    method: &str,
    path: Option<&str>,
    cfg: &RateLimitConfig,
) -> EffectiveRateLimiter {
    if let Some(handle) = cluster {
        if handle.cfg.rate_limit.enabled {
            let mode = cfg.cluster_mode.unwrap_or(handle.cfg.rate_limit.mode);
            if mode == crate::config::ClusterRateLimitMode::Local {
                return EffectiveRateLimiter::Local(local);
            }
            let scope_id = cluster_rate_limit::scope_id_with_hosts(hosts, method, path, cfg);
            return EffectiveRateLimiter::Cluster(ClusterRateLimiter::new_unregistered(
                local, handle, scope_id, cfg, mode,
            ));
        }
    }
    EffectiveRateLimiter::Local(local)
}

pub struct CompiledGateway {
    pub name: String,
    pub server: ServerConfig,
    pub logging: LoggingConfig,
    pub startup_tls_enabled: bool,
    pub active_mtls_required: bool,
    pub listener_mtls_policy_hash: u64,
    /// Precomputed `Alt-Svc` header value (e.g. `h3=":443"; ma=2592000`) when HTTP/3 is enabled.
    pub alt_svc_header: Option<HeaderValue>,
    pub metrics_latency_buckets: Vec<f64>,
    pub tracing: TracingConfig,
    pub tracing_enabled: bool,
    pub trust_incoming_trace: bool,
    pub trusted_proxies: TrustedProxies,
    pub proxy_protocol_trusted_proxies: TrustedProxies,
    pub https_redirect: Option<CompiledHttpsRedirect>,
    pub compression: Option<CompiledCompression>,
    pub request_id_header: HeaderName,
    pub cors: Option<Arc<CompiledCors>>,
    pub global_rate_limit: Option<EffectiveRateLimiter>,
    pub global_cache_budget: Arc<GlobalCacheBudget>,
    pub default_backend: Option<Arc<CompiledEndpoint>>,
    pub endpoints: Vec<Arc<CompiledEndpoint>>,
    pub l4: super::L4Config,
    pub any_access_log: bool,
    #[cfg(feature = "pangolin")]
    pub allow_encoded_slash: bool,
    pub reload_state: ReloadStateRegistry,
}

impl CompiledGateway {
    pub fn compile(cfg: &GatewayConfig, metrics: &Metrics) -> Result<Self, ConfigError> {
        let (compiled, _) = Self::compile_with_carryover(cfg, metrics, None, None)?;
        Ok(compiled)
    }

    pub fn compile_with_carryover(
        cfg: &GatewayConfig,
        metrics: &Metrics,
        prev_state: Option<&ReloadStateRegistry>,
        cluster: Option<&Arc<ClusterHandle>>,
    ) -> Result<(Self, Vec<String>), ConfigError> {
        let mut next_state = ReloadStateRegistry::default();
        let mut resets = Vec::new();

        let trusted_proxies = TrustedProxies::compile(&cfg.server.trusted_proxies)?;
        let proxy_protocol_trusted_proxies = if cfg.server.proxy_protocol_trusted_proxies.is_empty()
        {
            trusted_proxies.clone()
        } else {
            TrustedProxies::compile(&cfg.server.proxy_protocol_trusted_proxies)?
        };
        let https_redirect = match &cfg.server.https_redirect {
            Some(hr) if hr.enabled => Some(CompiledHttpsRedirect::compile(hr)?),
            _ => None,
        };
        let compression = cfg
            .server
            .compression
            .as_ref()
            .filter(|c| c.enabled)
            .map(CompiledCompression::compile);
        let request_id_header = HeaderName::from_bytes(cfg.server.request_id_header.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid request_id_header: {e}")))?;
        let cors = match &cfg.cors {
            Some(c) if !c.disabled => Some(Arc::new(CompiledCors::compile(c)?)),
            _ => None,
        };

        let mut carryover = CarryoverState {
            prev: prev_state,
            next: &mut next_state,
            resets: &mut resets,
            file_stamps: Default::default(),
            host_lists: HashMap::new(),
            shared_settings: HashMap::new(),
            splits: HashMap::new(),
        };

        let global_rate_limit = match &cfg.rate_limit {
            Some(rl) if !rl.disabled => {
                let fp = RateLimitFingerprint::from_cfg(rl, None);
                let reused = carryover
                    .prev
                    .and_then(|p| p.global_rate_limit.as_ref())
                    .filter(|(prev_fp, _)| *prev_fp == fp)
                    .map(|(_, l)| Arc::clone(l));
                let limiter = match reused {
                    Some(l) => l,
                    None => {
                        if carryover.prev.is_some() {
                            carryover.resets.push("global rate_limit".to_string());
                        }
                        Arc::new(RateLimiter::from_config_with_overflow_counter(
                            rl,
                            metrics.rate_limit_overflow_counter(),
                        ))
                    }
                };
                carryover.next.global_rate_limit = Some((fp, Arc::clone(&limiter)));
                Some(wrap_rate_limit(limiter, cluster, &[], "", None, rl))
            }
            _ => None,
        };

        let global_auth = match &cfg.auth {
            Some(a) if !a.disabled => {
                Some(compile_auth_with_carryover(a, &mut carryover, cluster)?)
            }
            _ => None,
        };

        let (global_cache_budget, cache_budget_reused) = match carryover
            .prev
            .and_then(|p| p.global_cache_budget.as_ref())
            .filter(|(prev_max, _)| *prev_max == cfg.server.cache_total_max_bytes)
        {
            Some((_, budget)) => {
                budget.prune_dropped();
                (Arc::clone(budget), true)
            }
            None => {
                if carryover.prev.is_some() {
                    carryover
                        .resets
                        .push("global cache_total_max_bytes".to_string());
                }
                (
                    GlobalCacheBudget::new(cfg.server.cache_total_max_bytes),
                    false,
                )
            }
        };
        carryover.next.global_cache_budget = Some((
            cfg.server.cache_total_max_bytes,
            Arc::clone(&global_cache_budget),
        ));

        let defaults = GlobalDefaults {
            server: &cfg.server,
            timeout: cfg.server.timeout,
            max_body_bytes: cfg.server.max_body_bytes,
            cache_max_bytes: cfg.server.cache_max_bytes,
            cache_stale_while_revalidate: cfg.server.cache_stale_while_revalidate,
            global_cache_budget: &global_cache_budget,
            cache_budget_reused,
            access_log: cfg.server.access_log,
            compression: compression.as_ref(),
            compression_cfg: cfg.server.compression.as_ref(),
            cors: cors.as_ref(),
            rate_limit: global_rate_limit.as_ref(),
            auth: global_auth.as_ref(),
            auth_cfg: cfg.auth.as_ref(),
            input_headers: &cfg.input_headers,
            input_query_strings: &cfg.input_query_strings,
            request_headers: &cfg.request_headers,
            remove_request_headers: &cfg.remove_request_headers,
            response_headers: &cfg.response_headers,
            set_response_headers: &cfg.set_response_headers,
            remove_response_headers: &cfg.remove_response_headers,
            cluster,
        };

        let mut endpoints = Vec::with_capacity(cfg.endpoints.len());
        for ep in &cfg.endpoints {
            endpoints.push(Arc::new(CompiledEndpoint::compile(
                ep,
                &defaults,
                metrics,
                &mut carryover,
                false,
            )?));
        }

        let synthesized = cfg.default_backend.as_ref().map(|backend| EndpointConfig {
            path: "/".to_string(),
            path_type: PathType::Prefix,
            method: "ANY".to_string(),
            output_encoding: OutputEncoding::NoOp,
            backends: vec![backend.clone()],
            ..Default::default()
        });
        let default_endpoint = cfg.default_endpoint.as_deref().or(synthesized.as_ref());
        let default_backend = if let Some(default_endpoint) = default_endpoint {
            Some(Arc::new(CompiledEndpoint::compile(
                default_endpoint,
                &defaults,
                metrics,
                &mut carryover,
                true,
            )?))
        } else {
            None
        };

        carryover.keep_client_tables();

        let any_access_log = cfg.server.access_log
            || endpoints.iter().any(|e| e.access_log)
            || default_backend.as_ref().is_some_and(|e| e.access_log);

        let alt_svc_header = if cfg.server.is_http3_enabled() && !cfg.server.proxy_protocol {
            let port = cfg.server.effective_http3_advertised_port().or_else(|| {
                cfg.server
                    .listen
                    .parse::<std::net::SocketAddr>()
                    .ok()
                    .map(|a| a.port())
                    .filter(|&p| p > 0)
            });
            let ma = cfg.server.http3_alt_svc_max_age;
            port.and_then(|p| HeaderValue::from_str(&format!("h3=\":{p}\"; ma={ma}")).ok())
        } else {
            None
        };

        Ok((
            Self {
                name: cfg.name.clone(),
                server: cfg.server.clone(),
                logging: cfg.logging.clone(),
                startup_tls_enabled: cfg.server.tls.is_some(),
                active_mtls_required: cfg
                    .server
                    .tls
                    .as_ref()
                    .and_then(|t| t.client_auth.as_ref())
                    .is_some_and(|ca| ca.mode == crate::config::ClientAuthMode::Required),
                listener_mtls_policy_hash: crate::tls::compute_listener_mtls_policy_hash(
                    cfg.server.tls.as_ref().and_then(|t| t.client_auth.as_ref()),
                ),
                alt_svc_header,
                metrics_latency_buckets: cfg.metrics.latency_buckets.clone(),
                tracing_enabled: cfg.tracing.enabled,
                trust_incoming_trace: cfg.tracing.trust_incoming_trace,
                tracing: cfg.tracing.clone(),
                trusted_proxies,
                proxy_protocol_trusted_proxies,
                https_redirect,
                compression,
                request_id_header,
                cors,
                global_rate_limit,
                global_cache_budget,
                default_backend,
                endpoints,
                l4: cfg.l4.clone(),
                any_access_log,
                #[cfg(feature = "pangolin")]
                allow_encoded_slash: false,
                reload_state: next_state,
            },
            resets,
        ))
    }

    /// The same settings without any endpoint or state to carry over.
    #[cfg(feature = "k8s")]
    pub(crate) fn without_endpoints(&self) -> Self {
        Self {
            name: self.name.clone(),
            server: self.server.clone(),
            logging: self.logging.clone(),
            startup_tls_enabled: self.startup_tls_enabled,
            active_mtls_required: self.active_mtls_required,
            listener_mtls_policy_hash: self.listener_mtls_policy_hash,
            alt_svc_header: self.alt_svc_header.clone(),
            metrics_latency_buckets: self.metrics_latency_buckets.clone(),
            tracing: self.tracing.clone(),
            tracing_enabled: self.tracing_enabled,
            trust_incoming_trace: self.trust_incoming_trace,
            trusted_proxies: self.trusted_proxies.clone(),
            proxy_protocol_trusted_proxies: self.proxy_protocol_trusted_proxies.clone(),
            https_redirect: self.https_redirect.clone(),
            compression: self.compression.clone(),
            request_id_header: self.request_id_header.clone(),
            cors: self.cors.clone(),
            global_rate_limit: self.global_rate_limit.clone(),
            global_cache_budget: Arc::clone(&self.global_cache_budget),
            default_backend: None,
            endpoints: Vec::new(),
            l4: self.l4.clone(),
            any_access_log: self.any_access_log,
            #[cfg(feature = "pangolin")]
            allow_encoded_slash: self.allow_encoded_slash,
            reload_state: ReloadStateRegistry::default(),
        }
    }

    /// Iterate over all configured endpoints plus the optional `default_backend`.
    pub fn all_endpoints(&self) -> impl Iterator<Item = &Arc<CompiledEndpoint>> {
        self.endpoints.iter().chain(self.default_backend.iter())
    }

    /// Commit cluster wiring for a compiled gateway after all fallible compilation and router
    /// construction steps have succeeded.
    ///
    /// Attaches/detaches circuit-breaker and health-pool event sinks, updates `EventBus`
    /// registrations, activates/registers batched rate limiters on the settle loop, and disables
    /// batched tracking (clearing stale unreported/dirty counters) on carried-over limiters
    /// switched to `Local` or `Exact` mode.
    pub fn activate_cluster(&self, cluster: Option<&Arc<ClusterHandle>>) {
        let activate_rl = |rl: &EffectiveRateLimiter| match rl {
            EffectiveRateLimiter::Cluster(crl) => {
                if crl.mode() == crate::config::ClusterRateLimitMode::Batched {
                    if let Some(handle) = cluster {
                        handle.register_batched(crl);
                    } else {
                        crl.local().set_batched_active(false);
                    }
                } else {
                    crl.local().set_batched_active(false);
                }
            }
            EffectiveRateLimiter::Local(local) => {
                local.set_batched_active(false);
            }
        };

        if let Some(rl) = &self.global_rate_limit {
            activate_rl(rl);
        }

        for ep in self.all_endpoints() {
            if let Some(rl) = &ep.rate_limit {
                activate_rl(rl);
            }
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
                    if let (Some(handle), Some(pool_id)) = (
                        cluster.filter(|h| h.cfg.health.enabled),
                        &backend.cluster_health_pool_id,
                    ) {
                        pool.attach_cluster(
                            &handle.events,
                            pool_id.clone(),
                            handle.cfg.health.max_remote_ejection_percent,
                        );
                        handle.events.register_pool(pool_id.clone(), pool);
                    } else {
                        pool.detach_cluster();
                    }
                }
                if let Some(cb) = &backend.circuit_breaker {
                    if let (Some(handle), Some(cb_id)) = (
                        cluster.filter(|h| h.cfg.circuit_breaker.enabled),
                        &backend.cluster_cb_id,
                    ) {
                        cb.attach_cluster(&handle.events, cb_id.clone());
                        handle.events.register_breaker(cb_id.clone(), cb);
                    } else {
                        cb.detach_cluster();
                    }
                }
            }
        }
    }
}
