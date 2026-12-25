use super::backend::{CompiledHosts, KeptHosts};
use super::split::{CompiledSplit, EndpointSplit};
use super::*;
use crate::config::SharedSettings;

/// Canonical endpoint identity: `(sorted_normalized_hosts, uppercase_method, path)`.
pub type EndpointId = (Vec<String>, String, String);

fn endpoint_metrics_key(hosts: &[String], method: &str, path_type: PathType, path: &str) -> String {
    let prefix_tag = if path_type == PathType::Prefix {
        "prefix:"
    } else {
        ""
    };
    if hosts.is_empty() {
        format!("{method} {prefix_tag}{path}")
    } else {
        format!("{method} {prefix_tag}{}{path}", hosts.join(","))
    }
}

/// Pre-compiled exact HTTP header matcher for route selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledHeaderMatch {
    pub name: HeaderName,
    pub value: HeaderValue,
}

/// Pre-compiled exact URL query parameter matcher for route selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledQueryParamMatch {
    pub name: String,
    pub value: String,
}

/// Pre-compiled fire-and-forget traffic mirroring target with deterministic fractional sampling.
pub struct CompiledMirror {
    pub backend: Arc<CompiledBackend>,
    /// Fixed-point sampling rate in parts-per-million (`0..=1_000_000`, where `1_000_000` == `100%`).
    ppm: u32,
    counter: AtomicU64,
    /// Optional per-mirror maximum buffered request body bytes (always capped at 1 MiB at runtime).
    pub max_body_size: Option<usize>,
}

impl CompiledMirror {
    /// Deterministic evenly-spaced Bresenham sampler: for `10%` (`100_000` ppm), mirrors
    /// exactly 1 of every 10 requests with zero RNG overhead and full Gateway API Fraction precision.
    #[inline]
    pub fn should_mirror(&self) -> bool {
        match self.ppm {
            0 => false,
            1_000_000 => true,
            ppm => {
                let n = self.counter.fetch_add(1, Ordering::Relaxed) as u128;
                let ppm = ppm as u128;
                ((n + 1) * ppm) / 1_000_000 > (n * ppm) / 1_000_000
            }
        }
    }
}

pub struct CompiledEndpoint {
    /// Canonical sorted lowercase host/subdomain patterns (`[]` matches any host as default fallback).
    pub hosts: Vec<String>,
    /// Precomputed flag: true when response cache keys must vary by normalized incoming host
    /// (wildcard subdomain or multiple `hosts` entries).
    pub cache_varies_by_host: bool,
    /// Precomputed flag: true when any backend sets `preserve_host: true` (cache keys must vary by raw Host).
    pub has_preserve_host: bool,
    pub path: String,
    pub path_type: PathType,
    /// Precomputed flag: true when per-request `validate_request_path` must run
    /// (always for `PathType::Prefix`, never for `PathType::Template`, and only for
    /// `PathType::Exact` if the compiled path itself did not pass validation).
    pub needs_path_validation: bool,
    pub listener_protocol: Option<ListenerProtocol>,
    pub method: String,
    pub matching: crate::config::RouteMatching,
    /// Exact HTTP header matchers (sorted by header name for deterministic equality checks).
    pub match_headers: Vec<CompiledHeaderMatch>,
    /// Exact URL query parameter matchers (sorted by parameter name for deterministic equality checks).
    pub match_query_params: Vec<CompiledQueryParamMatch>,
    /// Stable Prometheus label key (e.g. `"GET /v1/users"` or `"GET api.example.com/v1/users"`).
    pub metrics_key: Arc<str>,
    pub timeout: Duration,
    pub max_body_bytes: usize,
    pub access_log: bool,
    pub compression: Option<CompiledCompression>,
    pub cors: Option<Arc<CompiledCors>>,
    pub output_encoding: OutputEncoding,
    pub input_headers: HeaderFilter,
    /// Precomputed flag: true when `input_headers` forwards `Range` or `If-Range` to upstream
    /// (and `remove_request_headers` does not strip it), in which case range requests bypass
    /// `ResponseCache` so the upstream handles ranges directly.
    pub cache_forwards_range: bool,
    /// Precomputed flag: true when `remove_response_headers` explicitly strips `Accept-Ranges`.
    pub removes_accept_ranges: bool,
    /// Precomputed flag: true when cached `200 OK` responses may advertise `Accept-Ranges: bytes`
    /// and serve RFC 9110 byte ranges directly from memory (`!cache_forwards_range && !removes_accept_ranges`).
    pub cache_serves_byte_ranges: bool,
    pub input_query_strings: QueryFilter,
    pub remove_request_headers: Arc<[HeaderName]>,
    pub response_headers: Arc<[(HeaderName, HeaderValue)]>,
    pub set_response_headers: Arc<[(HeaderName, HeaderValue)]>,
    pub remove_response_headers: Arc<[HeaderName]>,
    pub cache: Option<Arc<ResponseCache>>,
    pub cluster_cache: Option<Arc<ClusterCache>>,
    pub rate_limit: Option<EffectiveRateLimiter>,
    pub auth: Option<Arc<CompiledAuth>>,
    pub authorization: Option<CompiledAuthorization>,
    pub redirect: Option<CompiledRedirect>,
    pub static_status: Option<StatusCode>,
    pub static_files: Option<Arc<crate::proxy::l7::static_files::CompiledStaticFiles>>,
    pub mirror: Option<Arc<CompiledMirror>>,
    pub extra_mirrors: Vec<Arc<CompiledMirror>>,
    pub backends: Vec<CompiledBackend>,
    pub fallback_backends: Vec<CompiledBackend>,
    /// Used if there are no `backends`.
    pub split: Option<EndpointSplit>,
    pub metrics: Arc<EndpointMetrics>,
    #[cfg(feature = "pangolin")]
    pub pangolin: Option<Box<CompiledPangolinEndpoint>>,
    catch_all_params: HashSet<String>,
}

fn extract_catch_all_params(route_path: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let bytes = route_path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'*') {
                if let Some(end_rel) = route_path[i + 2..].find('}') {
                    let name = route_path[i + 2..i + 2 + end_rel].trim();
                    if !name.is_empty() {
                        set.insert(name.to_string());
                    }
                    i = i + 2 + end_rel + 1;
                    continue;
                }
            }
        } else if bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
            i += 2;
            continue;
        }
        i += 1;
    }
    set
}

impl CompiledEndpoint {
    #[inline]
    pub fn is_catch_all_param(&self, name: &str) -> bool {
        self.catch_all_params.contains(name)
    }

    #[inline]
    pub fn claim_header_names(&self) -> &[HeaderName] {
        match &self.auth {
            Some(a) => a.propagated_header_names(),
            None => &[],
        }
    }

    /// Apply configured response header manipulations in deterministic order:
    /// 1. `remove_response_headers` (strip unwanted upstream headers)
    /// 2. `set_response_headers` (set/overwrite headers)
    /// 3. `response_headers` (append static headers)
    #[inline]
    pub fn apply_response_headers(&self, headers: &mut http::HeaderMap) {
        if !self.remove_response_headers.is_empty() {
            for k in self.remove_response_headers.iter() {
                headers.remove(k);
            }
        }
        if !self.set_response_headers.is_empty() {
            for (k, v) in self.set_response_headers.iter() {
                headers.remove(k);
                let _ = headers.try_insert(k.clone(), v.clone());
            }
        }
        if !self.response_headers.is_empty() {
            for (k, v) in self.response_headers.iter() {
                let _ = headers.try_append(k.clone(), v.clone());
            }
        }
    }
}

/// Static header changes of an endpoint, shareable between endpoints.
#[derive(Default)]
pub struct StaticHeaders {
    pub set_request: Arc<[(HeaderName, HeaderValue)]>,
    pub add_request: Arc<[(HeaderName, HeaderValue)]>,
    pub remove_request: Arc<[HeaderName]>,
    pub set_response: Arc<[(HeaderName, HeaderValue)]>,
    pub add_response: Arc<[(HeaderName, HeaderValue)]>,
    pub remove_response: Arc<[HeaderName]>,
}

fn header_pairs<'a>(
    pairs: impl Iterator<Item = (&'a String, &'a String)>,
    label: &str,
) -> Result<Arc<[(HeaderName, HeaderValue)]>, ConfigError> {
    let compile = |(k, v): (&String, &String)| {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid {label} '{k}': {e}")))?;
        let value = HeaderValue::from_str(v)
            .map_err(|e| ConfigError::Compile(format!("invalid {label} value for '{k}': {e}")))?;
        Ok((name, value))
    };
    pairs.map(compile).collect()
}

/// Both lists after each other, without a copy if one of them is empty.
fn joined_pairs(
    first: Arc<[(HeaderName, HeaderValue)]>,
    second: Option<&Arc<[(HeaderName, HeaderValue)]>>,
) -> Arc<[(HeaderName, HeaderValue)]> {
    match second.filter(|second| !second.is_empty()) {
        None => first,
        Some(second) if first.is_empty() => Arc::clone(second),
        Some(second) => first.iter().chain(second.iter()).cloned().collect(),
    }
}

impl StaticHeaders {
    fn compile(cfg: &SharedSettings) -> Result<Self, ConfigError> {
        let pairs = |map: &HashMap<String, String>, label| {
            let mut headers = HashMap::with_capacity(map.len());
            insert_header_map(&mut headers, map, label)?;
            Ok::<_, ConfigError>(headers.into_iter().collect())
        };
        let list = |list: &[(String, String)], label| {
            header_pairs(list.iter().map(|(k, v)| (k, v)), label)
        };
        let names = |list, label| merge_header_names(list, &[], None, label);
        Ok(Self {
            set_request: pairs(&cfg.request_headers, "request header")?,
            add_request: list(&cfg.add_request_headers, "add_request_headers")?,
            remove_request: names(&cfg.remove_request_headers, "remove_request_headers")?,
            set_response: pairs(&cfg.set_response_headers, "set_response_headers")?,
            add_response: list(&cfg.add_response_headers, "response header")?,
            remove_response: names(&cfg.remove_response_headers, "remove_response_headers")?,
        })
    }
}

/// Endpoint settings compiled once by a control plane and shared by the endpoints that use them.
#[derive(Clone, Default)]
pub struct PrecompiledParts {
    pub headers: Option<Arc<StaticHeaders>>,
    pub cors: Option<Arc<CompiledCors>>,
    pub compression: Option<CompiledCompression>,
}

impl std::fmt::Debug for PrecompiledParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrecompiledParts")
            .field("headers", &self.headers.is_some())
            .field("cors", &self.cors.is_some())
            .field("compression", &self.compression.is_some())
            .finish()
    }
}

pub(super) struct GlobalDefaults<'a> {
    pub(super) server: &'a ServerConfig,
    pub(super) timeout: Duration,
    pub(super) max_body_bytes: usize,
    pub(super) cache_max_bytes: usize,
    pub(super) cache_stale_while_revalidate: Option<Duration>,
    pub(super) global_cache_budget: &'a Arc<GlobalCacheBudget>,
    pub(super) cache_budget_reused: bool,
    pub(super) access_log: bool,
    pub(super) compression: Option<&'a CompiledCompression>,
    pub(super) compression_cfg: Option<&'a CompressionConfig>,
    pub(super) cors: Option<&'a Arc<CompiledCors>>,
    pub(super) rate_limit: Option<&'a EffectiveRateLimiter>,
    pub(super) auth: Option<&'a Arc<CompiledAuth>>,
    pub(super) auth_cfg: Option<&'a AuthConfig>,
    pub(super) input_headers: &'a [String],
    pub(super) input_query_strings: &'a [String],
    pub(super) request_headers: &'a HashMap<String, String>,
    pub(super) remove_request_headers: &'a [String],
    pub(super) response_headers: &'a HashMap<String, String>,
    pub(super) set_response_headers: &'a HashMap<String, String>,
    pub(super) remove_response_headers: &'a [String],
    pub(super) cluster: Option<&'a Arc<ClusterHandle>>,
}

/// Reload state carryover cursor threaded through gateway, endpoint, and backend compilation.
pub struct CarryoverState<'a> {
    pub prev: Option<&'a ReloadStateRegistry>,
    pub next: &'a mut ReloadStateRegistry,
    pub resets: &'a mut Vec<String>,
    pub file_stamps: FileStamps,
    /// Compiled upstream lists by [`HostList::shared_id`](crate::config::HostList), whose config
    /// outlives this state.
    pub(super) host_lists: HashMap<(usize, bool), CompiledHosts>,
    /// The same for [`SharedSettings`], by their address.
    pub shared_settings: HashMap<usize, PrecompiledParts>,
    /// The same for [`SplitConfig`](crate::config::SplitConfig).
    pub(super) splits: HashMap<usize, Arc<CompiledSplit>>,
}

impl CarryoverState<'_> {
    /// The clients of all rate limiters in a group, which outlive a reload like those of each limiter.
    fn client_table(&mut self, group: &Arc<str>) -> Arc<ClientTable> {
        /// As many as a single limiter may have.
        const MAX_CLIENTS: usize = 100_000;
        let prev = self.prev.and_then(|prev| prev.client_tables.get(group));
        let table = self.next.client_tables.entry(Arc::clone(group));
        let table = table.or_insert_with(|| match prev {
            Some(table) => Arc::clone(table),
            None => Arc::new(ClientTable::new(MAX_CLIENTS)),
        });
        Arc::clone(table)
    }

    /// Keep the tables of groups that have no limiter any more until a cleanup has emptied them. Requests
    /// that wait since an earlier version have them, and nothing else would.
    pub(super) fn keep_client_tables(&mut self) {
        for (group, table) in self.prev.iter().flat_map(|prev| &prev.client_tables) {
            if !table.is_empty() {
                let next = self.next.client_tables.entry(Arc::clone(group));
                next.or_insert_with(|| Arc::clone(table));
            }
        }
    }

    fn shared_settings(
        &mut self,
        cfg: &Arc<SharedSettings>,
    ) -> Result<PrecompiledParts, ConfigError> {
        let id = Arc::as_ptr(cfg) as usize;
        if let Some(parts) = self.shared_settings.get(&id) {
            return Ok(parts.clone());
        }
        // Requests that wait since an earlier version have the same settings then.
        let digest = cfg.digest();
        let prev = self.prev.map(|prev| &prev.shared_settings);
        let known = self.next.shared_settings.get(&digest);
        let known = known.or_else(|| prev?.get(&digest));
        let parts = match known {
            Some(parts) => parts.clone(),
            None => {
                let cors = cfg.cors.as_ref().map(CompiledCors::compile).transpose()?;
                PrecompiledParts {
                    headers: Some(Arc::new(StaticHeaders::compile(cfg)?)),
                    cors: cors.map(Arc::new),
                    compression: None,
                }
            }
        };
        self.next.shared_settings.insert(digest, parts.clone());
        self.shared_settings.insert(id, parts.clone());
        Ok(parts)
    }

    pub(super) fn host_list(&mut self, cfg: &BackendConfig) -> CompiledHosts {
        let is_kept = cfg.max_kept_hosts.is_none_or(|max| cfg.hosts.len() <= max);
        let id = (cfg.hosts.shared_id(), is_kept);
        if let Some(list) = self.host_lists.get(&id) {
            return list.clone();
        }
        let list = match cfg.max_kept_hosts {
            None => CompiledHosts::compile(&cfg.hosts),
            Some(max) => {
                let key = (cfg.hosts.digest(), is_kept);
                let prev = self.prev.map(|prev| &prev.host_lists);
                let known = self.next.host_lists.get(&key);
                let known = known.or_else(|| prev?.get(&key)).cloned();
                let known = known.unwrap_or_else(|| KeptHosts::compile(&cfg.hosts, max));
                let list = known.list.clone();
                self.next.host_lists.insert(key, known);
                list
            }
        };
        self.host_lists.insert(id, list.clone());
        list
    }
}

/// Registry of stateful components owned by a `CompiledGateway`, used to carry unchanged
/// runtime state over across `SIGHUP` configuration reloads. Never read on the hot path.
#[derive(Default)]
pub struct ReloadStateRegistry {
    pub(super) global_rate_limit: Option<(RateLimitFingerprint, Arc<RateLimiter>)>,
    pub(super) endpoint_rate_limits: HashMap<EndpointId, (RateLimitFingerprint, Arc<RateLimiter>)>,
    pub(super) client_tables: HashMap<Arc<str>, Arc<ClientTable>>,
    /// By [`SharedSettings::digest`].
    shared_settings: HashMap<[u8; 32], PrecompiledParts>,
    /// By [`HostList::digest`](crate::config::HostList), of backends with `max_kept_hosts`, and whether
    /// requests may keep them.
    host_lists: HashMap<([u8; 32], bool), KeptHosts>,
    pub(super) circuit_breakers:
        HashMap<(EndpointId, usize), (CircuitBreakerFingerprint, Arc<CircuitBreaker>)>,
    pub(super) jwks_caches: HashMap<JwksCacheKey, Arc<JwksCache>>,
    pub(super) introspection_caches: HashMap<IntrospectionCacheKey, Arc<IntrospectionCache>>,
    pub(super) health_pools:
        HashMap<(EndpointId, usize), (HealthPoolFingerprint, Arc<HostHealthPool>)>,
    pub(super) global_cache_budget: Option<(usize, Arc<GlobalCacheBudget>)>,
    pub(super) response_caches: HashMap<EndpointId, (EndpointCacheFingerprint, Arc<ResponseCache>)>,
    pub(super) retry_budgets: HashMap<(EndpointId, usize), (RetryBudgetConfig, Arc<RetryBudget>)>,
    pub(super) custom_tls_clients: HashMap<CustomTlsClientKey, Arc<ShardedUpstreamClient>>,
}

impl ReloadStateRegistry {
    #[cfg(feature = "k8s")]
    pub(crate) fn client_tables(&self) -> impl Iterator<Item = &Arc<ClientTable>> {
        self.client_tables.values()
    }
}

pub(super) fn insert_header_map(
    dst: &mut HashMap<HeaderName, HeaderValue>,
    src: &HashMap<String, String>,
    label: &str,
) -> Result<(), ConfigError> {
    for (k, v) in src {
        let hn = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid {label} '{k}': {e}")))?;
        let hv = HeaderValue::from_str(v)
            .map_err(|e| ConfigError::Compile(format!("invalid {label} value: {e}")))?;
        dst.insert(hn, hv);
    }
    Ok(())
}

fn merge_header_maps(
    base: &HashMap<String, String>,
    override_map: &HashMap<String, String>,
    precompiled: Option<&Arc<[(HeaderName, HeaderValue)]>>,
    base_label: &str,
    override_label: &str,
) -> Result<Arc<[(HeaderName, HeaderValue)]>, ConfigError> {
    if let Some(shared) = precompiled.filter(|_| base.is_empty() && override_map.is_empty()) {
        return Ok(Arc::clone(shared));
    }
    let mut merged = HashMap::with_capacity(base.len() + override_map.len());
    insert_header_map(&mut merged, base, base_label)?;
    insert_header_map(&mut merged, override_map, override_label)?;
    merged.extend(precompiled.into_iter().flat_map(|h| h.iter().cloned()));
    Ok(merged.into_iter().collect())
}

pub(super) fn extend_unique_header_names(
    dst: &mut Vec<HeaderName>,
    src: &[String],
    label: &str,
) -> Result<(), ConfigError> {
    for raw in src {
        let hn = HeaderName::from_bytes(raw.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid {label} entry '{raw}': {e}")))?;
        if !dst.contains(&hn) {
            dst.push(hn);
        }
    }
    Ok(())
}

fn merge_header_names(
    base: &[String],
    extra: &[String],
    precompiled: Option<&Arc<[HeaderName]>>,
    label: &str,
) -> Result<Arc<[HeaderName]>, ConfigError> {
    if let Some(shared) = precompiled.filter(|_| base.is_empty() && extra.is_empty()) {
        return Ok(Arc::clone(shared));
    }
    let mut out = Vec::with_capacity(base.len() + extra.len());
    extend_unique_header_names(&mut out, base, label)?;
    extend_unique_header_names(&mut out, extra, label)?;
    for name in precompiled.into_iter().flat_map(|names| names.iter()) {
        if !out.contains(name) {
            out.push(name.clone());
        }
    }
    Ok(out.into())
}

pub(super) fn merge_lowercase_map(
    base: &HashMap<String, String>,
    override_map: &HashMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in base.iter().chain(override_map.iter()) {
        out.insert(k.to_ascii_lowercase(), v.clone());
    }
    out
}

pub(super) fn merge_lowercase_list(base: &[String], extra: &[String]) -> Vec<String> {
    let mut out: Vec<String> = base
        .iter()
        .chain(extra.iter())
        .map(|h| h.to_ascii_lowercase())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Carry over a fingerprinted stateful component from `prev_map` into `next_map`, or initialize
/// a fresh instance and push a reload reset entry into `resets` when `Some`.
pub(super) fn reuse_or_init_fingerprinted<K, F, V>(
    key: K,
    fp: F,
    prev_map: Option<&HashMap<K, (F, Arc<V>)>>,
    next_map: &mut HashMap<K, (F, Arc<V>)>,
    resets: Option<&mut Vec<String>>,
    reset_label: impl FnOnce() -> String,
    init: impl FnOnce() -> Arc<V>,
) -> Arc<V>
where
    K: Eq + std::hash::Hash,
    F: PartialEq,
{
    let val = match prev_map
        .and_then(|m| m.get(&key))
        .filter(|(prev_fp, _)| *prev_fp == fp)
        .map(|(_, v)| Arc::clone(v))
    {
        Some(reused) => reused,
        None => {
            if let Some(resets) = resets {
                resets.push(reset_label());
            }
            init()
        }
    };
    next_map.insert(key, (fp, Arc::clone(&val)));
    val
}

/// Carry over or deduplicate a keyed component across `next_map` and `prev_map`.
pub(super) fn reuse_or_init_dedup<K, V>(
    key: K,
    prev_map: Option<&HashMap<K, Arc<V>>>,
    next_map: &mut HashMap<K, Arc<V>>,
    resets: &mut Vec<String>,
    reset_label: impl FnOnce() -> String,
    init: impl FnOnce() -> Result<Arc<V>, ConfigError>,
) -> Result<Arc<V>, ConfigError>
where
    K: Eq + std::hash::Hash,
{
    if let Some(existing) = next_map.get(&key) {
        return Ok(Arc::clone(existing));
    }
    let val = if let Some(prev_val) = prev_map.and_then(|m| m.get(&key)) {
        Arc::clone(prev_val)
    } else {
        if prev_map.is_some() {
            resets.push(reset_label());
        }
        init()?
    };
    next_map.insert(key, Arc::clone(&val));
    Ok(val)
}

pub(super) fn compile_auth_with_carryover(
    auth: &AuthConfig,
    carryover: &mut CarryoverState<'_>,
    cluster: Option<&Arc<ClusterHandle>>,
) -> Result<Arc<CompiledAuth>, ConfigError> {
    let jwks = auth.jwt.as_ref().and_then(|j| {
        j.jwks_url.as_deref().map(|url| {
            get_or_create_jwks_cache(
                url,
                j.jwks_refresh_interval,
                carryover.prev,
                carryover.next,
                carryover.resets,
            )
        })
    });
    let intro = auth.introspection.as_ref().map(|ic| {
        get_or_create_introspection_cache(ic, carryover.prev, carryover.next, carryover.resets)
    });
    let cluster_intro = auth
        .introspection
        .as_ref()
        .and_then(|ic| build_cluster_introspection(ic, cluster));
    Ok(Arc::new(CompiledAuth::compile_with_caches_and_cluster(
        auth,
        jwks,
        intro,
        cluster_intro,
    )?))
}

impl CompiledEndpoint {
    pub(super) fn compile(
        cfg: &EndpointConfig,
        defaults: &GlobalDefaults<'_>,
        registry: &Metrics,
        carryover: &mut CarryoverState<'_>,
        is_default_backend: bool,
    ) -> Result<Self, ConfigError> {
        let mut hosts: Vec<String> = Vec::with_capacity(cfg.hosts.len());
        for raw_host in &cfg.hosts {
            let norm = normalize_route_host(raw_host).map_err(|msg| {
                ConfigError::Compile(format!("invalid endpoint host '{raw_host}': {msg}"))
            })?;
            hosts.push(norm);
        }
        hosts.sort();
        hosts.dedup();
        let has_variable_host =
            hosts.is_empty() || hosts.len() > 1 || hosts.iter().any(|h| h.starts_with("*."));

        let mut match_headers: Vec<CompiledHeaderMatch> =
            Vec::with_capacity(cfg.match_headers.len());
        for hm in &cfg.match_headers {
            let name = HeaderName::from_bytes(hm.name.as_bytes()).map_err(|e| {
                ConfigError::Compile(format!("invalid match_headers name '{}': {e}", hm.name))
            })?;
            let value = HeaderValue::from_str(&hm.value).map_err(|e| {
                ConfigError::Compile(format!(
                    "invalid match_headers value for '{}': {e}",
                    hm.name
                ))
            })?;
            match_headers.push(CompiledHeaderMatch { name, value });
        }
        match_headers.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));

        let mut match_query_params: Vec<CompiledQueryParamMatch> =
            Vec::with_capacity(cfg.match_query_params.len());
        for qm in &cfg.match_query_params {
            if qm.name.is_empty() {
                return Err(ConfigError::Compile(
                    "match_query_params name must not be empty".into(),
                ));
            }
            match_query_params.push(CompiledQueryParamMatch {
                name: qm.name.clone(),
                value: qm.value.clone(),
            });
        }
        match_query_params.sort_by(|a, b| a.name.cmp(&b.name));

        // Hash predicate names/values into a collision-resistant 16-hex tag so sensitive header
        // match values are never exposed on `/__metrics` and cannot collide on delimiter chars.
        let pred_suffix = if match_headers.is_empty() && match_query_params.is_empty() {
            String::new()
        } else {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(b"H:");
            hasher.update((match_headers.len() as u64).to_be_bytes());
            for h in &match_headers {
                let k = h.name.as_str().as_bytes();
                let v = h.value.as_bytes();
                hasher.update((k.len() as u64).to_be_bytes());
                hasher.update(k);
                hasher.update((v.len() as u64).to_be_bytes());
                hasher.update(v);
            }
            hasher.update(b"Q:");
            hasher.update((match_query_params.len() as u64).to_be_bytes());
            for q in &match_query_params {
                hasher.update((q.name.len() as u64).to_be_bytes());
                hasher.update(q.name.as_bytes());
                hasher.update((q.value.len() as u64).to_be_bytes());
                hasher.update(q.value.as_bytes());
            }
            let digest = hasher.finalize();
            let mut hex = String::with_capacity(24);
            hex.push_str(" [pred:");
            for b in &digest[..8] {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            hex.push(']');
            hex
        };

        let method = cfg.method.to_uppercase();
        let proto_prefix = match cfg.listener_protocol {
            Some(ListenerProtocol::Http) => "http:",
            Some(ListenerProtocol::Https) => "https:",
            None => "",
        };
        let (ep_id_path, metrics_key) = if is_default_backend {
            ("__default_backend__".to_string(), "DEFAULT".to_string())
        } else if cfg.path_type == PathType::Prefix {
            let norm = normalize_k8s_prefix(&cfg.path);
            let key = format!(
                "{proto_prefix}{}{pred_suffix}",
                endpoint_metrics_key(&hosts, &method, PathType::Prefix, &norm)
            );
            (format!("{proto_prefix}prefix:{norm}{pred_suffix}"), key)
        } else {
            let key = format!(
                "{proto_prefix}{}{pred_suffix}",
                endpoint_metrics_key(&hosts, &method, cfg.path_type, &cfg.path)
            );
            (format!("{proto_prefix}{}{pred_suffix}", cfg.path), key)
        };
        let metrics_key: Arc<str> = crate::metrics::bounded_label(&metrics_key).into();
        let ep_id: EndpointId = (hosts.clone(), method.clone(), ep_id_path);
        let ep_timeout = cfg.timeout.unwrap_or(defaults.timeout);
        let max_body_bytes = cfg.max_body_bytes.unwrap_or(defaults.max_body_bytes);
        let cache_max_bytes = cfg.cache_max_bytes.unwrap_or(defaults.cache_max_bytes);
        let access_log = cfg.access_log.unwrap_or(defaults.access_log);

        let shared = match &cfg.shared {
            Some(shared) => Some(carryover.shared_settings(shared)?),
            None => None,
        };
        let precompiled = shared.as_ref().unwrap_or(&cfg.precompiled);
        let precompiled_headers = precompiled.headers.as_deref();
        let compression = match &cfg.compression {
            None if precompiled.compression.is_some() => {
                precompiled.compression.clone().filter(|c| c.enabled)
            }
            Some(c) if c.enabled => Some(CompiledCompression::compile(c)),
            Some(_) => None, // explicitly disabled on endpoint
            None => defaults.compression.cloned(),
        };

        let cors = match &cfg.cors {
            None if precompiled.cors.is_some() => precompiled.cors.clone(),
            Some(c) if c.disabled => None,
            Some(c) => Some(Arc::new(CompiledCors::compile(c)?)),
            None => defaults.cors.cloned(),
        };

        let rate_limit = match &cfg.rate_limit {
            Some(rl) if rl.disabled => None,
            Some(rl) => {
                let group = cfg.rate_limit_group.as_ref();
                let group = group.filter(|_| rl.strategy == RateLimitStrategy::Ip);
                let fp = RateLimitFingerprint::from_cfg(rl, group);
                let table = group.map(|group| carryover.client_table(group));
                let limiter = reuse_or_init_fingerprinted(
                    ep_id.clone(),
                    fp,
                    carryover.prev.map(|p| &p.endpoint_rate_limits),
                    &mut carryover.next.endpoint_rate_limits,
                    carryover.prev.is_some().then_some(&mut *carryover.resets),
                    || format!("endpoint {metrics_key} rate_limit"),
                    || {
                        let overflow = registry.rate_limit_overflow_counter();
                        Arc::new(match table {
                            Some(table) => RateLimiter::for_group(rl, table, overflow),
                            None => RateLimiter::from_config_with_overflow_counter(rl, overflow),
                        })
                    },
                );
                Some(wrap_rate_limit(
                    limiter,
                    defaults.cluster,
                    &hosts,
                    &method,
                    Some(ep_id.2.as_str()),
                    rl,
                ))
            }
            None => defaults.rate_limit.cloned(),
        };

        let auth = match &cfg.auth {
            Some(a) if a.disabled => None,
            Some(a) => Some(compile_auth_with_carryover(a, carryover, defaults.cluster)?),
            None => defaults.auth.cloned(),
        };

        let authorization = cfg
            .authorization
            .as_ref()
            .map(CompiledAuthorization::compile);

        let input_headers = match &cfg.input_headers {
            Some(list) => HeaderFilter::compile(list)?,
            None => HeaderFilter::compile(defaults.input_headers)?,
        };

        let input_query_strings = match &cfg.input_query_strings {
            Some(list) => QueryFilter::compile(list),
            None => QueryFilter::compile(defaults.input_query_strings),
        };

        // Merge global request_headers with endpoint request_headers (endpoint wins on same key, case-insensitive)
        let merged_req_hdrs = merge_header_maps(
            defaults.request_headers,
            &cfg.request_headers,
            precompiled_headers.map(|h| &h.set_request),
            "global request header",
            "endpoint request header",
        )?;

        // Merge global + endpoint remove_request_headers (deduplicated)
        let remove_request_headers = merge_header_names(
            defaults.remove_request_headers,
            &cfg.remove_request_headers,
            precompiled_headers.map(|h| &h.remove_request),
            "remove_request_headers",
        )?;

        let add_request_headers = joined_pairs(
            header_pairs(cfg.add_request_headers.iter(), "add_request_headers")?,
            precompiled_headers.map(|h| &h.add_request),
        );

        // Merge global response_headers with endpoint response_headers (endpoint wins on same key, case-insensitive)
        let response_headers = merge_header_maps(
            defaults.response_headers,
            &cfg.response_headers,
            None,
            "global response header",
            "response header",
        )?;
        let response_headers = joined_pairs(
            response_headers,
            precompiled_headers.map(|h| &h.add_response),
        );

        // Merge global set_response_headers with endpoint set_response_headers (endpoint wins)
        let set_response_headers = merge_header_maps(
            defaults.set_response_headers,
            &cfg.set_response_headers,
            precompiled_headers.map(|h| &h.set_response),
            "global set_response_headers",
            "set_response_headers",
        )?;

        // Merge global + endpoint remove_response_headers (deduplicated)
        let remove_response_headers = merge_header_names(
            defaults.remove_response_headers,
            &cfg.remove_response_headers,
            precompiled_headers.map(|h| &h.remove_response),
            "remove_response_headers",
        )?;

        let backend_ctx = BackendCompileCtx {
            default_timeout: ep_timeout,
            server_cfg: defaults.server,
            ep_id: &ep_id,
            ep_metrics_key: &metrics_key,
            merged_ep_req_headers: &merged_req_hdrs,
            ep_add_req_headers: &add_request_headers,
            ep_remove_req_headers: &remove_request_headers,
            registry,
            is_unlisted: false,
            cluster: defaults.cluster,
        };

        let split = match &cfg.split {
            Some(split) => Some(EndpointSplit::compile(split, &backend_ctx, carryover)?),
            None => None,
        };
        let mut backends = Vec::with_capacity(cfg.backends.len());
        for (b_idx, b) in cfg.backends.iter().enumerate() {
            backends.push(CompiledBackend::compile(
                b,
                crate::metrics::BackendSlot::Primary(b_idx),
                &backend_ctx,
                carryover,
            )?);
        }

        let mut fallback_backends = Vec::with_capacity(cfg.fallback_backends.len());
        for (idx, fb_cfg) in cfg.fallback_backends.iter().enumerate() {
            fallback_backends.push(CompiledBackend::compile(
                fb_cfg,
                crate::metrics::BackendSlot::Fallback(idx),
                &backend_ctx,
                carryover,
            )?);
        }

        let mut compile_mirror = |m: &crate::config::MirrorConfig,
                                  slot: crate::metrics::BackendSlot|
         -> Result<Arc<CompiledMirror>, ConfigError> {
            if !m.percentage.is_finite() || !(0.0..=100.0).contains(&m.percentage) {
                return Err(ConfigError::Compile(format!(
                    "invalid mirror percentage {}",
                    m.percentage
                )));
            }
            let ppm = ((m.percentage * 10_000.0).round() as i64).clamp(0, 1_000_000) as u32;
            let backend = CompiledBackend::compile(&m.backend, slot, &backend_ctx, carryover)?;
            Ok(Arc::new(CompiledMirror {
                backend: Arc::new(backend),
                ppm,
                counter: AtomicU64::new(0),
                max_body_size: m.max_body_size,
            }))
        };

        let mirror = match &cfg.mirror {
            Some(m) => Some(compile_mirror(m, crate::metrics::BackendSlot::Mirror)?),
            None => None,
        };
        let mut extra_mirrors = Vec::with_capacity(cfg.extra_mirrors.len());
        for (idx, m) in cfg.extra_mirrors.iter().enumerate() {
            extra_mirrors.push(compile_mirror(
                m,
                crate::metrics::BackendSlot::ExtraMirror(idx),
            )?);
        }

        let (cache, cluster_cache) = match cfg.cache_ttl {
            Some(ttl) => {
                let swr = cfg
                    .cache_stale_while_revalidate
                    .or(defaults.cache_stale_while_revalidate)
                    .unwrap_or(Duration::ZERO);
                let fp = EndpointCacheFingerprint::from_effective(
                    &hosts,
                    &method,
                    cfg,
                    ttl,
                    swr,
                    cache_max_bytes,
                    defaults,
                );
                let cluster_cache = defaults.cluster.and_then(|handle| {
                    if handle.cfg.cache.enabled {
                        // Exclude per-replica local L1 `cache_max_bytes` so heterogeneous replicas
                        // share L2 Redis cache entries seamlessly.
                        let mut shared_fp = fp.clone();
                        shared_fp.cache_max_bytes = 0;
                        let fp_debug = format!("{shared_fp:?}");
                        Some(ClusterCache::new(
                            handle,
                            &fp_debug,
                            handle.cfg.cache.max_entry_bytes,
                        ))
                    } else {
                        None
                    }
                });
                let prev_caches = defaults
                    .cache_budget_reused
                    .then(|| carryover.prev.map(|p| &p.response_caches))
                    .flatten();
                let cache = reuse_or_init_fingerprinted(
                    ep_id,
                    fp,
                    prev_caches,
                    &mut carryover.next.response_caches,
                    carryover.prev.is_some().then_some(&mut *carryover.resets),
                    || format!("endpoint {metrics_key} response_cache"),
                    || {
                        ResponseCache::new_shared_with_swr(
                            ttl,
                            swr,
                            cache_max_bytes,
                            Arc::clone(defaults.global_cache_budget),
                        )
                    },
                );
                (Some(cache), cluster_cache)
            }
            None => (None, None),
        };

        let redirect = match &cfg.redirect {
            Some(r) => Some(CompiledRedirect::compile(r, &cfg.path)?),
            None => None,
        };
        let static_status = match cfg.static_status {
            Some(code) => Some(
                StatusCode::from_u16(code)
                    .map_err(|_| ConfigError::Compile(format!("invalid static_status {code}")))?,
            ),
            None => None,
        };
        let static_files = match &cfg.static_files {
            Some(sf) => Some(Arc::new(
                crate::proxy::l7::static_files::CompiledStaticFiles::compile(
                    sf,
                    &cfg.path,
                    cfg.path_type,
                )?,
            )),
            None => None,
        };

        let metrics = registry.register_endpoint_key(&metrics_key);
        let catch_all_params = if cfg.path_type == PathType::Template {
            extract_catch_all_params(&cfg.path)
        } else {
            HashSet::new()
        };
        let has_preserve_host = backends
            .iter()
            .chain(fallback_backends.iter())
            .any(|b| matches!(b.host_override, HostOverride::Preserve));
        let cache_varies_by_host = has_variable_host || has_preserve_host;
        let needs_path_validation = match cfg.path_type {
            PathType::Template => false,
            PathType::Prefix => true,
            PathType::Exact => validate_request_path(&cfg.path).is_err(),
        };

        let cache_forwards_range = (input_headers.allows(&RANGE)
            && !remove_request_headers.contains(&RANGE))
            || (input_headers.allows(&IF_RANGE) && !remove_request_headers.contains(&IF_RANGE));
        let removes_accept_ranges = remove_response_headers.contains(&ACCEPT_RANGES);
        let cache_serves_byte_ranges = !cache_forwards_range && !removes_accept_ranges;

        Ok(Self {
            hosts,
            cache_varies_by_host,
            has_preserve_host,
            path: cfg.path.clone(),
            path_type: cfg.path_type,
            needs_path_validation,
            listener_protocol: cfg.listener_protocol,
            method,
            matching: cfg.matching,
            match_headers,
            match_query_params,
            metrics_key,
            timeout: ep_timeout,
            max_body_bytes,
            access_log,
            compression,
            cors,
            output_encoding: cfg.output_encoding,
            input_headers,
            cache_forwards_range,
            removes_accept_ranges,
            cache_serves_byte_ranges,
            input_query_strings,
            remove_request_headers,
            response_headers,
            set_response_headers,
            remove_response_headers,
            cache,
            cluster_cache,
            rate_limit,
            auth,
            authorization,
            redirect,
            static_status,
            static_files,
            mirror,
            extra_mirrors,
            backends,
            fallback_backends,
            split,
            metrics,
            #[cfg(feature = "pangolin")]
            pangolin: None,
            catch_all_params,
        })
    }
}
