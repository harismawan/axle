use super::{
    AuthConfig, BackendConfig, BackendTlsConfig, CircuitBreakerConfig, CompressionConfig,
    ConfigError, DiscoveryConfig, EndpointConfig, ErrorStrategy, GatewayConfig, HealthCheckConfig,
    IntrospectionAuthConfig, IntrospectionClientAuth, OutlierDetectionConfig, OutputEncoding,
    RateLimitConfig, RateLimitStrategy, ServerConfig, TracingConfig,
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
use crate::middleware::health::{HostHealthPool, HostSlot};
use crate::middleware::rate_limit::{EffectiveRateLimiter, RateLimiter};
use crate::middleware::trusted_proxy::TrustedProxies;
use crate::proxy::client::{build_custom_upstream_client, UpstreamClient};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Uri};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamPosition {
    Path,
    Query,
}

#[derive(Debug, Clone)]
pub enum TemplateSegment {
    Literal(String),
    Param {
        name: String,
        position: ParamPosition,
    },
}

#[derive(Debug, Clone)]
pub struct CompiledUrlTemplate {
    segments: Vec<TemplateSegment>,
    has_query: bool,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode ASCII `%XX` sequences into raw bytes for security inspection.
fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn has_encoded_byte(input: &str, pred: impl Fn(u8) -> bool) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                if pred((hi << 4) | lo) {
                    return true;
                }
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// Detect `.` / `..` segments including percent-encoded forms (`%2e`, `%2E`, mixed)
/// and servlet matrix-parameter bypasses (`..;`, `.;`, `..;x`, `%2e%2e;`, `..%3b`).
fn is_dot_segment(seg: &str) -> bool {
    let decoded = percent_decode_bytes(seg);
    let base = match decoded.iter().position(|&b| b == b';') {
        Some(idx) => &decoded[..idx],
        None => decoded.as_slice(),
    };
    base == b"." || base == b".."
}

/// Validate a matched route parameter against path traversal and unsafe encodings.
/// - Single-segment params (`!is_catch_all`): reject `.` / `..` (raw or percent-encoded),
///   reject raw or percent-encoded `/` (`%2f`), `\` (`%5c`), and control/NUL bytes.
/// - Catch-all params (`{*rest}`): allow raw `/` segment separators, but reject any dot-segment
///   (`.`,`..`, raw or percent-encoded), raw or percent-encoded `\`, percent-encoded `/`, and control/NUL bytes.
pub fn validate_route_param(val: &str, is_catch_all: bool) -> Result<(), &'static str> {
    // Reject raw backslash and ASCII control bytes
    if val.bytes().any(|b| b == b'\\' || b < 0x20 || b == 0x7f) {
        return Err("invalid characters in route parameter");
    }

    // Reject percent-encoded backslash, NUL, or control characters
    if has_encoded_byte(val, |b| b == b'\\' || b < 0x20 || b == 0x7f) {
        return Err("invalid percent-encoded characters in route parameter");
    }

    if !is_catch_all {
        if val.contains('/') || has_encoded_byte(val, |b| b == b'/') {
            return Err("slash not permitted in single-segment route parameter");
        }
        if is_dot_segment(val) {
            return Err("dot-segment traversal not permitted in route parameter");
        }
        return Ok(());
    }

    // Catch-all: reject percent-encoded slashes and inspect every '/'-separated segment
    if has_encoded_byte(val, |b| b == b'/') {
        return Err("percent-encoded slash not permitted in route parameter");
    }
    for seg in val.split('/') {
        if is_dot_segment(seg) {
            return Err("dot-segment traversal not permitted in route parameter");
        }
    }
    Ok(())
}

fn push_percent_encoded(out: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0x0f) as usize] as char);
}

fn append_encoded_query_param(out: &mut String, val: &str) {
    for &b in val.as_bytes() {
        match b {
            b'&'
            | b'='
            | b'#'
            | b'+'
            | b'?'
            | b' '
            | b'"'
            | b'<'
            | b'>'
            | b'{'
            | b'}'
            | b'|'
            | b'\\'
            | b'^'
            | b'`'
            | 0x00..=0x1f
            | 0x7f => push_percent_encoded(out, b),
            _ => out.push(b as char),
        }
    }
}

fn append_encoded_path_param(out: &mut String, val: &str) {
    for &b in val.as_bytes() {
        match b {
            b'?'
            | b'#'
            | b' '
            | b'"'
            | b'<'
            | b'>'
            | b'{'
            | b'}'
            | b'|'
            | b'\\'
            | b'^'
            | b'`'
            | 0x00..=0x1f
            | 0x7f => push_percent_encoded(out, b),
            _ => out.push(b as char),
        }
    }
}

impl CompiledUrlTemplate {
    pub fn compile(pattern: &str) -> Self {
        let mut segments = Vec::new();
        let mut cursor = 0;
        let bytes = pattern.as_bytes();
        let mut i = 0;
        let mut in_query = false;

        while i < bytes.len() {
            if bytes[i] == b'?' {
                in_query = true;
            }
            if bytes[i] == b'{' {
                if let Some(end_rel) = pattern[i + 1..].find('}') {
                    if i > cursor {
                        segments.push(TemplateSegment::Literal(pattern[cursor..i].to_string()));
                    }
                    let param_name = pattern[i + 1..i + 1 + end_rel].trim().to_string();
                    segments.push(TemplateSegment::Param {
                        name: param_name,
                        position: if in_query {
                            ParamPosition::Query
                        } else {
                            ParamPosition::Path
                        },
                    });
                    i = i + 1 + end_rel + 1;
                    cursor = i;
                    continue;
                }
            }
            i += 1;
        }

        if cursor < pattern.len() {
            segments.push(TemplateSegment::Literal(pattern[cursor..].to_string()));
        }

        Self {
            has_query: pattern.contains('?'),
            segments,
        }
    }

    #[inline]
    pub fn has_params(&self) -> bool {
        self.segments
            .iter()
            .any(|s| matches!(s, TemplateSegment::Param { .. }))
    }

    pub fn render(
        &self,
        base_host: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> String {
        let mut out = String::with_capacity(base_host.len() + 64);
        out.push_str(base_host);

        for seg in &self.segments {
            match seg {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::Param { name, position } => {
                    if let Some((_, val)) = params.iter().find(|(k, _)| *k == name.as_str()) {
                        match position {
                            ParamPosition::Path => append_encoded_path_param(&mut out, val),
                            ParamPosition::Query => append_encoded_query_param(&mut out, val),
                        }
                    }
                }
            }
        }

        if let Some(q) = extra_query {
            if !q.is_empty() {
                if self.has_query || out.contains('?') {
                    out.push('&');
                } else {
                    out.push('?');
                }
                out.push_str(q);
            }
        }

        out
    }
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

pub struct CompiledBackend {
    pub hosts: Vec<String>,
    /// Pre-parsed URIs per host when `url_template` has no `{param}` segments (zero-alloc hot path).
    static_uris: Option<Vec<Uri>>,
    rr_counter: AtomicUsize,
    pub url_template: CompiledUrlTemplate,
    pub method_override: Option<Method>,
    pub timeout: Duration,
    pub group: Option<String>,
    pub target_path: Vec<String>,
    pub is_collection: bool,
    pub allow: Option<FieldTree>,
    pub deny: Option<FieldTree>,
    pub mapping: Vec<CompiledMapping>,
    pub extra_headers: Vec<(HeaderName, HeaderValue)>,
    pub on_error: ErrorStrategy,
    pub fallback: Option<serde_json::Value>,
    pub retries: u32,
    pub retry_backoff: Duration,
    pub retry_non_idempotent: bool,
    pub circuit_breaker: Option<Arc<CircuitBreaker>>,
    pub http2_only: bool,
    /// Optional per-backend custom TLS client (deduplicated at compile time across identical TLS configs).
    pub client: Option<Arc<UpstreamClient>>,
    pub host_override: HostOverride,
    /// Optional dynamic/health-aware host pool (present when health_check, outlier_detection, or discovery is set).
    /// None on default static-host configs for zero hot-path overhead.
    pub health_pool: Option<Arc<HostHealthPool>>,
    /// Optional DNS discovery config (when set, `health_pool` is populated by background DNS refreshes).
    pub discovery: Option<DiscoveryConfig>,
    /// Precomputed cluster IDs for deferred sink attachment / EventBus registration after reload commit.
    cluster_health_pool_id: Option<String>,
    cluster_cb_id: Option<String>,
    /// Per-endpoint+backend sharded upstream call latency histogram.
    pub metrics: Arc<BackendMetrics>,
}

#[derive(Debug)]
pub enum ResolveUriError {
    NoAvailableHosts,
    InvalidUri(http::uri::InvalidUri),
}

impl CompiledBackend {
    #[allow(clippy::too_many_arguments)]
    pub fn compile(
        cfg: &BackendConfig,
        default_timeout: Duration,
        server_cfg: &ServerConfig,
        ep_method: &str,
        ep_path: &str,
        backend_idx: usize,
        registry: &Metrics,
        prev_state: Option<&ReloadStateRegistry>,
        next_state: &mut ReloadStateRegistry,
        resets: &mut Vec<String>,
        cluster: Option<&Arc<ClusterHandle>>,
    ) -> Result<Self, ConfigError> {
        let hosts: Vec<String> = cfg
            .hosts
            .iter()
            .map(|h| h.trim_end_matches('/').to_string())
            .collect();

        let method_override = match &cfg.method {
            Some(m) => Some(
                Method::from_bytes(m.to_uppercase().as_bytes())
                    .map_err(|e| ConfigError::Compile(format!("invalid backend method: {e}")))?,
            ),
            None => None,
        };

        let mut extra_headers = Vec::with_capacity(cfg.extra_headers.len());
        for (k, v) in &cfg.extra_headers {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| ConfigError::Compile(format!("invalid extra header '{k}': {e}")))?;
            let hv = HeaderValue::from_str(v)
                .map_err(|e| ConfigError::Compile(format!("invalid extra header value: {e}")))?;
            extra_headers.push((hn, hv));
        }

        let target_path = cfg
            .target
            .as_deref()
            .map(|t| {
                t.split('.')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        let mut mapping: Vec<CompiledMapping> = cfg
            .mapping
            .iter()
            .map(|(k, v)| CompiledMapping {
                from: k.split('.').map(String::from).collect(),
                to: v.split('.').map(String::from).collect(),
            })
            .collect();
        // Deterministic ordering: deepest source paths first, then lexicographical
        mapping.sort_by(|a, b| {
            b.from
                .len()
                .cmp(&a.from.len())
                .then_with(|| a.from.cmp(&b.from))
        });

        let url_template = CompiledUrlTemplate::compile(&cfg.url_pattern);
        let static_uris = if !url_template.has_params() {
            let mut uris = Vec::with_capacity(hosts.len());
            for h in &hosts {
                let rendered = url_template.render(h, &[], None);
                if let Ok(u) = rendered.parse::<Uri>() {
                    uris.push(u);
                } else {
                    uris.clear();
                    break;
                }
            }
            if uris.len() == hosts.len() {
                Some(uris)
            } else {
                None
            }
        } else {
            None
        };

        let effective_tls = match (&cfg.tls, &cfg.discovery) {
            (Some(tls), Some(disc)) if disc.scheme.eq_ignore_ascii_case("https") => {
                let mut t = tls.clone();
                if !t.insecure_skip_verify && t.server_name.is_none() {
                    t.server_name = Some(disc.dns.clone());
                }
                Some(t)
            }
            (None, Some(disc)) if disc.scheme.eq_ignore_ascii_case("https") => {
                Some(BackendTlsConfig {
                    server_name: Some(disc.dns.clone()),
                    ..Default::default()
                })
            }
            (other, _) => other.clone(),
        };

        let client = if let Some(tls_cfg) = &effective_tls {
            let key = CustomTlsClientKey::new(server_cfg, tls_cfg, cfg.http2_only);
            if let Some(existing) = next_state.custom_tls_clients.get(&key) {
                Some(Arc::clone(existing))
            } else if let Some(reused) = prev_state.and_then(|p| p.custom_tls_clients.get(&key)) {
                next_state
                    .custom_tls_clients
                    .insert(key, Arc::clone(reused));
                Some(Arc::clone(reused))
            } else {
                if prev_state.is_some() {
                    resets.push(format!(
                        "endpoint {ep_method} {ep_path} backend[{backend_idx}] upstream_tls_client"
                    ));
                }
                let built = Arc::new(build_custom_upstream_client(
                    server_cfg,
                    tls_cfg,
                    cfg.http2_only,
                )?);
                next_state
                    .custom_tls_clients
                    .insert(key, Arc::clone(&built));
                Some(built)
            }
        } else {
            None
        };

        let host_override = if let Some(hh) = &cfg.host_header {
            let hv = HeaderValue::from_str(hh).map_err(|e| {
                ConfigError::Compile(format!("invalid backend host_header '{hh}': {e}"))
            })?;
            HostOverride::Fixed(hv)
        } else if cfg.preserve_host {
            HostOverride::Preserve
        } else {
            HostOverride::Default
        };

        let (health_pool, cluster_health_pool_id) = if cfg.health_check.is_some()
            || cfg.outlier_detection.is_some()
            || cfg.discovery.is_some()
        {
            let pool_id = (ep_method.to_string(), ep_path.to_string(), backend_idx);
            let fp = HealthPoolFingerprint::from_backend(&hosts, cfg);
            let reused = prev_state
                .and_then(|p| p.health_pools.get(&pool_id))
                .filter(|(prev_fp, _)| *prev_fp == fp)
                .map(|(_, pool)| Arc::clone(pool));
            let pool = match reused {
                Some(pool) => pool,
                None => {
                    if prev_state.is_some() {
                        resets.push(format!(
                            "endpoint {ep_method} {ep_path} backend[{backend_idx}] health_pool"
                        ));
                    }
                    let slots: Vec<Arc<HostSlot>> = hosts
                        .iter()
                        .enumerate()
                        .map(|(i, h)| {
                            let uri = static_uris.as_ref().and_then(|u| u.get(i).cloned());
                            Arc::new(HostSlot::new(h.clone(), uri))
                        })
                        .collect();
                    Arc::new(HostHealthPool::new(
                        slots,
                        cfg.health_check.clone(),
                        cfg.outlier_detection.clone(),
                    ))
                }
            };
            let cluster_pool_id = cluster.filter(|h| h.cfg.health.enabled).map(|_| {
                cluster_health_pool_id(
                    ep_method,
                    ep_path,
                    backend_idx,
                    &hosts,
                    cfg.discovery.as_ref(),
                )
            });
            next_state
                .health_pools
                .insert(pool_id, (fp, Arc::clone(&pool)));
            (Some(pool), cluster_pool_id)
        } else {
            (None, None)
        };

        let (circuit_breaker, cluster_cb_id) = match cfg.circuit_breaker.as_ref() {
            Some(cb_cfg) => {
                let cb_id = (ep_method.to_string(), ep_path.to_string(), backend_idx);
                let fp = CircuitBreakerFingerprint::from_backend(&hosts, cfg, cb_cfg);
                let reused = prev_state
                    .and_then(|p| p.circuit_breakers.get(&cb_id))
                    .filter(|(prev_fp, _)| *prev_fp == fp)
                    .map(|(_, cb)| Arc::clone(cb));
                let cb = match reused {
                    Some(cb) => cb,
                    None => {
                        if prev_state.is_some() {
                            resets.push(format!(
                                "endpoint {ep_method} {ep_path} backend[{backend_idx}] circuit_breaker"
                            ));
                        }
                        Arc::new(CircuitBreaker::from_config(cb_cfg))
                    }
                };
                let cluster_cb_id = cluster.filter(|h| h.cfg.circuit_breaker.enabled).map(|_| {
                    let idx_bytes = (backend_idx as u64).to_be_bytes();
                    let fp_debug = format!("{fp:?}");
                    crate::cluster::id_hash(&[
                        ep_method.as_bytes(),
                        ep_path.as_bytes(),
                        &idx_bytes,
                        fp_debug.as_bytes(),
                    ])
                });
                next_state
                    .circuit_breakers
                    .insert(cb_id, (fp, Arc::clone(&cb)));
                (Some(cb), cluster_cb_id)
            }
            None => (None, None),
        };

        Ok(Self {
            hosts,
            static_uris,
            rr_counter: AtomicUsize::new(0),
            url_template,
            method_override,
            timeout: cfg.timeout.unwrap_or(default_timeout),
            group: cfg.group.clone(),
            target_path,
            is_collection: cfg.is_collection,
            allow: FieldTree::compile(&cfg.allow),
            deny: FieldTree::compile(&cfg.deny),
            mapping,
            extra_headers,
            on_error: cfg.on_error,
            fallback: cfg.fallback.clone(),
            retries: cfg.retries,
            retry_backoff: cfg.retry_backoff,
            retry_non_idempotent: cfg.retry_non_idempotent,
            circuit_breaker,
            http2_only: cfg.http2_only,
            client,
            host_override,
            health_pool,
            discovery: cfg.discovery.clone(),
            cluster_health_pool_id,
            cluster_cb_id,
            metrics: registry.register_backend(ep_method, ep_path, backend_idx),
        })
    }

    /// Lock-free round-robin starting host index.
    #[inline]
    pub fn next_host_index(&self) -> usize {
        if let Some(pool) = &self.health_pool {
            return pool.next_cursor();
        }
        if self.hosts.len() == 1 {
            return 0;
        }
        self.rr_counter.fetch_add(1, Ordering::Relaxed) % self.hosts.len()
    }

    /// Pick host at `(start_idx + attempt) % hosts.len()` so retries fail over to other hosts.
    #[inline]
    pub fn host_index_for_attempt(&self, start_idx: usize, attempt: u32) -> usize {
        if self.hosts.len() == 1 {
            return 0;
        }
        (start_idx + attempt as usize) % self.hosts.len()
    }

    /// Resolve the upstream `http::Uri` and optional `HostSlot` (when health/outlier/discovery is active).
    /// Uses pre-parsed `Uri` clone (zero String alloc / parse) when `url_pattern` has no path params
    /// and no extra query string is attached.
    #[inline]
    pub fn resolve_uri_with_slot(
        &self,
        start_idx: usize,
        attempt: u32,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> Result<(Uri, Option<Arc<HostSlot>>), ResolveUriError> {
        if let Some(pool) = &self.health_pool {
            let Some(slot) = pool.select_host(start_idx, attempt) else {
                return Err(ResolveUriError::NoAvailableHosts);
            };
            if extra_query.is_none() {
                if let Some(uri) = &slot.static_uri {
                    return Ok((uri.clone(), Some(slot)));
                }
            }
            let rendered = self.url_template.render(&slot.host, params, extra_query);
            let uri = rendered
                .parse::<Uri>()
                .map_err(ResolveUriError::InvalidUri)?;
            return Ok((uri, Some(slot)));
        }

        let idx = self.host_index_for_attempt(start_idx, attempt);
        if extra_query.is_none() {
            if let Some(uris) = &self.static_uris {
                return Ok((uris[idx].clone(), None));
            }
        }
        let rendered = self
            .url_template
            .render(&self.hosts[idx], params, extra_query);
        let uri = rendered
            .parse::<Uri>()
            .map_err(ResolveUriError::InvalidUri)?;
        Ok((uri, None))
    }

    #[inline]
    pub fn record_passive_outcome(&self, slot: Option<&HostSlot>, failed: bool) {
        if let (Some(pool), Some(s)) = (&self.health_pool, slot) {
            pool.record_passive_outcome(s, failed);
        }
    }

    /// Whether this backend requires JSON parsing & transformation (vs raw JSON bytes pass-through).
    #[inline]
    pub fn needs_json_transform(&self) -> bool {
        !self.target_path.is_empty()
            || self.is_collection
            || self.allow.is_some()
            || self.deny.is_some()
            || !self.mapping.is_empty()
            || self.group.is_some()
    }

    /// Whether a request method is eligible for automatic retries on this backend.
    #[inline]
    pub fn can_retry_method(&self, method: &Method) -> bool {
        if self.retries == 0 {
            return false;
        }
        if self.retry_non_idempotent {
            return true;
        }
        matches!(
            *method,
            Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS
        )
    }
}

pub struct CompiledEndpoint {
    pub path: String,
    pub method: String,
    pub timeout: Duration,
    pub max_body_bytes: usize,
    pub access_log: bool,
    pub compression: Option<CompiledCompression>,
    pub cors: Option<Arc<CompiledCors>>,
    pub output_encoding: OutputEncoding,
    pub input_headers: HeaderFilter,
    pub input_query_strings: QueryFilter,
    pub response_headers: Vec<(HeaderName, HeaderValue)>,
    pub cache: Option<Arc<ResponseCache>>,
    pub cluster_cache: Option<Arc<ClusterCache>>,
    pub rate_limit: Option<EffectiveRateLimiter>,
    pub auth: Option<Arc<CompiledAuth>>,
    pub authorization: Option<CompiledAuthorization>,
    pub backends: Vec<CompiledBackend>,
    pub metrics: Arc<EndpointMetrics>,
    catch_all_params: HashSet<String>,
}

fn extract_catch_all_params(route_path: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let bytes = route_path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            if let Some(end_rel) = route_path[i + 2..].find('}') {
                let name = route_path[i + 2..i + 2 + end_rel].trim();
                if !name.is_empty() {
                    set.insert(name.to_string());
                }
                i = i + 2 + end_rel + 1;
                continue;
            }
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
}

struct GlobalDefaults<'a> {
    server: &'a ServerConfig,
    timeout: Duration,
    max_body_bytes: usize,
    cache_max_bytes: usize,
    cache_stale_while_revalidate: Option<Duration>,
    global_cache_budget: &'a Arc<GlobalCacheBudget>,
    cache_budget_reused: bool,
    access_log: bool,
    compression: Option<&'a CompiledCompression>,
    compression_cfg: Option<&'a CompressionConfig>,
    cors: Option<&'a Arc<CompiledCors>>,
    rate_limit: Option<&'a EffectiveRateLimiter>,
    auth: Option<&'a Arc<CompiledAuth>>,
    auth_cfg: Option<&'a AuthConfig>,
    input_headers: &'a [String],
    input_query_strings: &'a [String],
    response_headers: &'a HashMap<String, String>,
    cluster: Option<&'a Arc<ClusterHandle>>,
}

/// Canonical fingerprints for stateful components carried across SIGHUP reloads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RateLimitFingerprint {
    per_second_bits: u64,
    burst: Option<u32>,
    strategy: RateLimitStrategy,
    overflow_multiplier: u32,
}

impl RateLimitFingerprint {
    fn from_cfg(cfg: &RateLimitConfig) -> Self {
        Self {
            per_second_bits: cfg.per_second.to_bits(),
            burst: cfg.burst,
            strategy: cfg.strategy,
            overflow_multiplier: cfg.overflow_multiplier,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DiscoveryFingerprint {
    dns: String,
    port: u16,
    scheme: String,
    refresh_interval: Duration,
}

impl DiscoveryFingerprint {
    fn from_cfg(cfg: &DiscoveryConfig) -> Self {
        Self {
            dns: cfg.dns.clone(),
            port: cfg.port,
            scheme: cfg.scheme.to_ascii_lowercase(),
            refresh_interval: cfg.refresh_interval,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HealthCheckFingerprint {
    path: String,
    interval: Duration,
    timeout: Duration,
    healthy_threshold: u32,
    unhealthy_threshold: u32,
    expected_status: u16,
}

impl HealthCheckFingerprint {
    fn from_cfg(cfg: &HealthCheckConfig) -> Self {
        Self {
            path: cfg.path.clone(),
            interval: cfg.interval,
            timeout: cfg.timeout,
            healthy_threshold: cfg.healthy_threshold,
            unhealthy_threshold: cfg.unhealthy_threshold,
            expected_status: cfg.expected_status,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OutlierFingerprint {
    consecutive_failures: u32,
    base_ejection_time: Duration,
    max_ejection_time: Duration,
    ejection_decay: Option<Duration>,
}

impl OutlierFingerprint {
    fn from_cfg(cfg: &OutlierDetectionConfig) -> Self {
        Self {
            consecutive_failures: cfg.consecutive_failures,
            base_ejection_time: cfg.base_ejection_time,
            max_ejection_time: cfg.max_ejection_time,
            ejection_decay: cfg.ejection_decay,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CircuitBreakerFingerprint {
    hosts: Vec<String>,
    discovery: Option<DiscoveryFingerprint>,
    url_pattern: String,
    max_errors: u32,
    timeout: Duration,
}

impl CircuitBreakerFingerprint {
    fn from_backend(hosts: &[String], cfg: &BackendConfig, cb: &CircuitBreakerConfig) -> Self {
        Self {
            hosts: hosts.to_vec(),
            discovery: cfg.discovery.as_ref().map(DiscoveryFingerprint::from_cfg),
            url_pattern: cfg.url_pattern.clone(),
            max_errors: cb.max_errors,
            timeout: cb.timeout,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HealthPoolHostIdentity {
    hosts: Vec<String>,
    discovery: Option<DiscoveryFingerprint>,
}

fn cluster_health_pool_id(
    ep_method: &str,
    ep_path: &str,
    backend_idx: usize,
    hosts: &[String],
    discovery: Option<&DiscoveryConfig>,
) -> String {
    let idx_bytes = (backend_idx as u64).to_be_bytes();
    let identity = HealthPoolHostIdentity {
        hosts: hosts.to_vec(),
        discovery: discovery.map(DiscoveryFingerprint::from_cfg),
    };
    let identity_debug = format!("{identity:?}");
    crate::cluster::id_hash(&[
        ep_method.as_bytes(),
        ep_path.as_bytes(),
        &idx_bytes,
        identity_debug.as_bytes(),
    ])
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HealthPoolFingerprint {
    hosts: Vec<String>,
    url_pattern: String,
    discovery: Option<DiscoveryFingerprint>,
    health_check: Option<HealthCheckFingerprint>,
    outlier_detection: Option<OutlierFingerprint>,
}

impl HealthPoolFingerprint {
    fn from_backend(hosts: &[String], cfg: &BackendConfig) -> Self {
        Self {
            hosts: hosts.to_vec(),
            url_pattern: cfg.url_pattern.clone(),
            discovery: cfg.discovery.as_ref().map(DiscoveryFingerprint::from_cfg),
            health_check: cfg
                .health_check
                .as_ref()
                .map(HealthCheckFingerprint::from_cfg),
            outlier_detection: cfg
                .outlier_detection
                .as_ref()
                .map(OutlierFingerprint::from_cfg),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct JwksCacheKey {
    url: String,
    refresh_interval: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct IntrospectionCacheKey {
    url: String,
    client_id: String,
    client_secret_hash: [u8; 32],
    client_auth: IntrospectionClientAuth,
    token_type_hint: Option<String>,
    cache_ttl: Duration,
    cache_max_entries: usize,
    negative_cache_ttl: Duration,
    cb_max_errors: Option<u32>,
    cb_timeout: Option<Duration>,
}

impl IntrospectionCacheKey {
    fn from_cfg(cfg: &IntrospectionAuthConfig) -> Self {
        use sha2::{Digest, Sha256};
        Self {
            url: cfg.url.clone(),
            client_id: cfg.client_id.clone(),
            client_secret_hash: Sha256::digest(cfg.client_secret.as_bytes()).into(),
            client_auth: cfg.client_auth,
            token_type_hint: cfg.token_type_hint.clone(),
            cache_ttl: cfg.cache_ttl,
            cache_max_entries: cfg.cache_max_entries,
            negative_cache_ttl: cfg.negative_cache_ttl,
            cb_max_errors: cfg.circuit_breaker.as_ref().map(|c| c.max_errors),
            cb_timeout: cfg.circuit_breaker.as_ref().map(|c| c.timeout),
        }
    }
}

/// Full effective endpoint fingerprint guarding response cache reuse so a stale cached
/// response can never be served under a changed backend, transform, filter, auth, or budget.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EndpointCacheFingerprint {
    method: String,
    path: String,
    output_encoding: OutputEncoding,
    cache_ttl: Duration,
    cache_stale_while_revalidate: Duration,
    cache_max_bytes: usize,
    input_headers: Vec<String>,
    input_query_strings: Vec<String>,
    response_headers: BTreeMap<String, String>,
    compression: Option<(usize, bool, bool)>,
    auth_canonical: String,
    backends: Vec<BackendCacheFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BackendCacheFingerprint {
    hosts: Vec<String>,
    discovery: Option<DiscoveryFingerprint>,
    url_pattern: String,
    method: Option<String>,
    group: Option<String>,
    target: Option<String>,
    is_collection: bool,
    allow: Vec<String>,
    deny: Vec<String>,
    mapping: BTreeMap<String, String>,
    extra_headers: BTreeMap<String, String>,
    on_error: ErrorStrategy,
    fallback_json: Option<String>,
    http2_only: bool,
    tls: Option<BackendTlsConfig>,
    host_header: Option<String>,
    preserve_host: bool,
}

impl EndpointCacheFingerprint {
    fn from_effective(
        method: &str,
        cfg: &EndpointConfig,
        cache_ttl: Duration,
        cache_stale_while_revalidate: Duration,
        cache_max_bytes: usize,
        defaults: &GlobalDefaults<'_>,
    ) -> Self {
        let mut input_headers: Vec<String> = cfg
            .input_headers
            .as_deref()
            .unwrap_or(defaults.input_headers)
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        input_headers.sort();

        let mut input_query_strings: Vec<String> = cfg
            .input_query_strings
            .as_deref()
            .unwrap_or(defaults.input_query_strings)
            .to_vec();
        input_query_strings.sort();

        let mut response_headers = BTreeMap::new();
        for (k, v) in defaults.response_headers {
            response_headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        for (k, v) in &cfg.response_headers {
            response_headers.insert(k.to_ascii_lowercase(), v.clone());
        }

        let effective_comp = match &cfg.compression {
            Some(c) if c.enabled => Some((c.min_bytes, c.gzip, c.brotli)),
            Some(_) => None,
            None => defaults
                .compression_cfg
                .filter(|c| c.enabled)
                .map(|c| (c.min_bytes, c.gzip, c.brotli)),
        };

        let effective_auth = match &cfg.auth {
            Some(a) if a.disabled => None,
            Some(a) => Some(a),
            None => defaults.auth_cfg.filter(|a| !a.disabled),
        };
        let auth_canonical = canonical_auth_fingerprint(effective_auth);

        let backends = cfg
            .backends
            .iter()
            .map(|b| BackendCacheFingerprint {
                hosts: b
                    .hosts
                    .iter()
                    .map(|h| h.trim_end_matches('/').to_string())
                    .collect(),
                discovery: b.discovery.as_ref().map(DiscoveryFingerprint::from_cfg),
                url_pattern: b.url_pattern.clone(),
                method: b.method.as_ref().map(|m| m.to_uppercase()),
                group: b.group.clone(),
                target: b.target.clone(),
                is_collection: b.is_collection,
                allow: b.allow.clone(),
                deny: b.deny.clone(),
                mapping: b
                    .mapping
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                extra_headers: b
                    .extra_headers
                    .iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                    .collect(),
                on_error: b.on_error,
                fallback_json: b
                    .fallback
                    .as_ref()
                    .and_then(|v| serde_json::to_string(v).ok()),
                http2_only: b.http2_only,
                tls: b.tls.clone(),
                host_header: b.host_header.clone(),
                preserve_host: b.preserve_host,
            })
            .collect();

        Self {
            method: method.to_string(),
            path: cfg.path.clone(),
            output_encoding: cfg.output_encoding,
            cache_ttl,
            cache_stale_while_revalidate,
            cache_max_bytes,
            input_headers,
            input_query_strings,
            response_headers,
            compression: effective_comp,
            auth_canonical,
            backends,
        }
    }
}

fn canonical_auth_fingerprint(auth: Option<&AuthConfig>) -> String {
    let Some(a) = auth else {
        return String::new();
    };
    let mut parts = Vec::new();
    if let Some(ak) = &a.api_key {
        let mut keys = ak.keys.clone();
        keys.sort();
        parts.push(format!(
            "ak:{}:{}",
            ak.header.to_ascii_lowercase(),
            keys.join(",")
        ));
    }
    if let Some(j) = &a.jwt {
        let claims: BTreeMap<&String, &String> = j.propagate_claims.iter().collect();
        parts.push(format!(
            "jwt:{:?}:{:?}:{}:{}:{:?}:{:?}:{:?}:{:?}",
            j.secret,
            j.jwks_url,
            j.jwks_refresh_interval.as_nanos(),
            j.algorithm.to_uppercase(),
            j.issuer,
            j.audience,
            j.header.to_ascii_lowercase(),
            claims
        ));
    }
    if let Some(intro) = &a.introspection {
        use sha2::{Digest, Sha256};
        let claims: BTreeMap<&String, &String> = intro.propagate_claims.iter().collect();
        let secret_hash: [u8; 32] = Sha256::digest(intro.client_secret.as_bytes()).into();
        parts.push(format!(
            "intro:{}:{}:{:x?}:{:?}:{:?}:{}:{:?}",
            intro.url,
            intro.client_id,
            secret_hash,
            intro.client_auth,
            intro.token_type_hint,
            intro.header.to_ascii_lowercase(),
            claims
        ));
    }
    if let Some(mtls) = &a.mtls {
        parts.push(format!(
            "mtls:{}:{:?}:{:?}",
            mtls.required, mtls.allowed_subjects, mtls.allowed_sans
        ));
    }
    parts.join("|")
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolConfigFingerprint {
    pub pool_max_idle_per_host: usize,
    pub pool_idle_timeout: Duration,
    pub tcp_nodelay: bool,
    pub connect_timeout: Duration,
}

impl PoolConfigFingerprint {
    pub fn from_server(cfg: &ServerConfig) -> Self {
        Self {
            pool_max_idle_per_host: cfg.pool_max_idle_per_host,
            pool_idle_timeout: cfg.pool_idle_timeout,
            tcp_nodelay: cfg.tcp_nodelay,
            connect_timeout: cfg.timeout,
        }
    }
}

fn file_stamp(path: Option<&str>) -> Option<(u64, u64)> {
    let p = path?;
    let meta = std::fs::metadata(p).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    Some((mtime_ns, meta.len()))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CustomTlsClientKey {
    pool: PoolConfigFingerprint,
    tls: BackendTlsConfig,
    http2_only: bool,
    file_stamps: [Option<(u64, u64)>; 3],
}

impl CustomTlsClientKey {
    fn new(server_cfg: &ServerConfig, tls: &BackendTlsConfig, http2_only: bool) -> Self {
        Self {
            pool: PoolConfigFingerprint::from_server(server_cfg),
            tls: tls.clone(),
            http2_only,
            file_stamps: [
                file_stamp(tls.ca_file.as_deref()),
                file_stamp(tls.client_cert_file.as_deref()),
                file_stamp(tls.client_key_file.as_deref()),
            ],
        }
    }
}

/// Registry of stateful components owned by a `CompiledGateway`, used to carry unchanged
/// runtime state over across `SIGHUP` configuration reloads. Never read on the hot path.
#[derive(Default)]
pub struct ReloadStateRegistry {
    global_rate_limit: Option<(RateLimitFingerprint, Arc<RateLimiter>)>,
    endpoint_rate_limits: HashMap<(String, String), (RateLimitFingerprint, Arc<RateLimiter>)>,
    circuit_breakers:
        HashMap<(String, String, usize), (CircuitBreakerFingerprint, Arc<CircuitBreaker>)>,
    jwks_caches: HashMap<JwksCacheKey, Arc<JwksCache>>,
    introspection_caches: HashMap<IntrospectionCacheKey, Arc<IntrospectionCache>>,
    health_pools: HashMap<(String, String, usize), (HealthPoolFingerprint, Arc<HostHealthPool>)>,
    global_cache_budget: Option<(usize, Arc<GlobalCacheBudget>)>,
    response_caches: HashMap<(String, String), (EndpointCacheFingerprint, Arc<ResponseCache>)>,
    custom_tls_clients: HashMap<CustomTlsClientKey, Arc<UpstreamClient>>,
}

impl CompiledEndpoint {
    #[allow(clippy::too_many_arguments)]
    fn compile(
        cfg: &EndpointConfig,
        defaults: &GlobalDefaults<'_>,
        registry: &Metrics,
        prev_state: Option<&ReloadStateRegistry>,
        next_state: &mut ReloadStateRegistry,
        resets: &mut Vec<String>,
    ) -> Result<Self, ConfigError> {
        let method = cfg.method.to_uppercase();
        let ep_id = (method.clone(), cfg.path.clone());
        let ep_timeout = cfg.timeout.unwrap_or(defaults.timeout);
        let max_body_bytes = cfg.max_body_bytes.unwrap_or(defaults.max_body_bytes);
        let cache_max_bytes = cfg.cache_max_bytes.unwrap_or(defaults.cache_max_bytes);
        let access_log = cfg.access_log.unwrap_or(defaults.access_log);

        let compression = match &cfg.compression {
            Some(c) if c.enabled => Some(CompiledCompression::compile(c)),
            Some(_) => None, // explicitly disabled on endpoint
            None => defaults.compression.cloned(),
        };

        let cors = match &cfg.cors {
            Some(c) if c.disabled => None,
            Some(c) => Some(Arc::new(CompiledCors::compile(c)?)),
            None => defaults.cors.cloned(),
        };

        let rate_limit = match &cfg.rate_limit {
            Some(rl) if rl.disabled => None,
            Some(rl) => {
                let fp = RateLimitFingerprint::from_cfg(rl);
                let reused = prev_state
                    .and_then(|p| p.endpoint_rate_limits.get(&ep_id))
                    .filter(|(prev_fp, _)| *prev_fp == fp)
                    .map(|(_, limiter)| Arc::clone(limiter));
                let limiter = match reused {
                    Some(l) => l,
                    None => {
                        if prev_state.is_some() {
                            resets.push(format!("endpoint {} {} rate_limit", method, cfg.path));
                        }
                        Arc::new(RateLimiter::from_config(rl))
                    }
                };
                next_state
                    .endpoint_rate_limits
                    .insert(ep_id.clone(), (fp, Arc::clone(&limiter)));
                Some(wrap_rate_limit(
                    limiter,
                    defaults.cluster,
                    &method,
                    Some(&cfg.path),
                    rl,
                ))
            }
            None => defaults.rate_limit.cloned(),
        };

        let auth = match &cfg.auth {
            Some(a) if a.disabled => None,
            Some(a) => {
                let jwks = a.jwt.as_ref().and_then(|j| {
                    j.jwks_url.as_deref().map(|url| {
                        get_or_create_jwks_cache(
                            url,
                            j.jwks_refresh_interval,
                            prev_state,
                            next_state,
                            resets,
                        )
                    })
                });
                let intro = a.introspection.as_ref().map(|ic| {
                    get_or_create_introspection_cache(ic, prev_state, next_state, resets)
                });
                let cluster_intro = a
                    .introspection
                    .as_ref()
                    .and_then(|ic| build_cluster_introspection(ic, defaults.cluster));
                Some(Arc::new(CompiledAuth::compile_with_caches_and_cluster(
                    a,
                    jwks,
                    intro,
                    cluster_intro,
                )?))
            }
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

        // Merge global response_headers with endpoint response_headers (endpoint wins on same key, case-insensitive)
        let mut merged_hdrs: HashMap<HeaderName, HeaderValue> =
            HashMap::with_capacity(defaults.response_headers.len() + cfg.response_headers.len());
        for (k, v) in defaults.response_headers {
            let hn = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                ConfigError::Compile(format!("invalid global response header '{k}': {e}"))
            })?;
            let hv = HeaderValue::from_str(v).map_err(|e| {
                ConfigError::Compile(format!("invalid global response header value: {e}"))
            })?;
            merged_hdrs.insert(hn, hv);
        }
        for (k, v) in &cfg.response_headers {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| ConfigError::Compile(format!("invalid response header '{k}': {e}")))?;
            let hv = HeaderValue::from_str(v)
                .map_err(|e| ConfigError::Compile(format!("invalid response header value: {e}")))?;
            merged_hdrs.insert(hn, hv);
        }
        let response_headers: Vec<(HeaderName, HeaderValue)> = merged_hdrs.into_iter().collect();

        let mut backends = Vec::with_capacity(cfg.backends.len());
        for (b_idx, b) in cfg.backends.iter().enumerate() {
            backends.push(CompiledBackend::compile(
                b,
                ep_timeout,
                defaults.server,
                &method,
                &cfg.path,
                b_idx,
                registry,
                prev_state,
                next_state,
                resets,
                defaults.cluster,
            )?);
        }

        let (cache, cluster_cache) = match cfg.cache_ttl {
            Some(ttl) => {
                let swr = cfg
                    .cache_stale_while_revalidate
                    .or(defaults.cache_stale_while_revalidate)
                    .unwrap_or(Duration::ZERO);
                let fp = EndpointCacheFingerprint::from_effective(
                    &method,
                    cfg,
                    ttl,
                    swr,
                    cache_max_bytes,
                    defaults,
                );
                let cluster_cache = defaults.cluster.and_then(|handle| {
                    if handle.cfg.cache.enabled {
                        let fp_debug = format!("{fp:?}");
                        Some(ClusterCache::new(
                            handle,
                            &fp_debug,
                            handle.cfg.cache.max_entry_bytes,
                        ))
                    } else {
                        None
                    }
                });
                let reused = if defaults.cache_budget_reused {
                    prev_state
                        .and_then(|p| p.response_caches.get(&ep_id))
                        .filter(|(prev_fp, _)| *prev_fp == fp)
                        .map(|(_, c)| Arc::clone(c))
                } else {
                    None
                };
                let cache = match reused {
                    Some(c) => c,
                    None => {
                        if prev_state.is_some() {
                            resets.push(format!("endpoint {} {} response_cache", method, cfg.path));
                        }
                        ResponseCache::new_shared_with_swr(
                            ttl,
                            swr,
                            cache_max_bytes,
                            Arc::clone(defaults.global_cache_budget),
                        )
                    }
                };
                next_state
                    .response_caches
                    .insert(ep_id, (fp, Arc::clone(&cache)));
                (Some(cache), cluster_cache)
            }
            None => (None, None),
        };

        let metrics = registry.register_endpoint(&method, &cfg.path);
        let catch_all_params = extract_catch_all_params(&cfg.path);

        Ok(Self {
            path: cfg.path.clone(),
            method,
            timeout: ep_timeout,
            max_body_bytes,
            access_log,
            compression,
            cors,
            output_encoding: cfg.output_encoding,
            input_headers,
            input_query_strings,
            response_headers,
            cache,
            cluster_cache,
            rate_limit,
            auth,
            authorization,
            backends,
            metrics,
            catch_all_params,
        })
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
    if let Some(existing) = next_state.jwks_caches.get(&key) {
        return Arc::clone(existing);
    }
    let cache = if let Some(prev_cache) = prev_state.and_then(|p| p.jwks_caches.get(&key)) {
        Arc::clone(prev_cache)
    } else {
        if prev_state.is_some() {
            resets.push(format!("jwks_cache({url})"));
        }
        Arc::new(JwksCache::new(url.to_string(), refresh_interval))
    };
    next_state.jwks_caches.insert(key, Arc::clone(&cache));
    cache
}

fn get_or_create_introspection_cache(
    cfg: &IntrospectionAuthConfig,
    prev_state: Option<&ReloadStateRegistry>,
    next_state: &mut ReloadStateRegistry,
    resets: &mut Vec<String>,
) -> Arc<IntrospectionCache> {
    let key = IntrospectionCacheKey::from_cfg(cfg);
    if let Some(existing) = next_state.introspection_caches.get(&key) {
        return Arc::clone(existing);
    }
    let cache = if let Some(prev_cache) = prev_state.and_then(|p| p.introspection_caches.get(&key))
    {
        Arc::clone(prev_cache)
    } else {
        if prev_state.is_some() {
            resets.push(format!("introspection_cache({})", cfg.url));
        }
        Arc::new(IntrospectionCache::new(
            cfg.cache_max_entries,
            cfg.circuit_breaker.as_ref(),
        ))
    };
    next_state
        .introspection_caches
        .insert(key, Arc::clone(&cache));
    cache
}

fn build_cluster_introspection(
    cfg: &IntrospectionAuthConfig,
    cluster: Option<&Arc<ClusterHandle>>,
) -> Option<Arc<ClusterIntrospectionCache>> {
    cluster.and_then(|handle| {
        if handle.cfg.introspection.enabled {
            Some(ClusterIntrospectionCache::new(
                handle,
                &cfg.url,
                &cfg.client_id,
            ))
        } else {
            None
        }
    })
}

fn wrap_rate_limit(
    local: Arc<RateLimiter>,
    cluster: Option<&Arc<ClusterHandle>>,
    method: &str,
    path: Option<&str>,
    cfg: &RateLimitConfig,
) -> EffectiveRateLimiter {
    if let Some(handle) = cluster {
        if handle.cfg.rate_limit.enabled {
            let mode = cfg.cluster_mode.unwrap_or(handle.cfg.rate_limit.mode);
            let scope_id = cluster_rate_limit::scope_id(method, path, cfg);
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
    pub metrics_latency_buckets: Vec<f64>,
    pub tracing: TracingConfig,
    pub tracing_enabled: bool,
    pub trust_incoming_trace: bool,
    pub trusted_proxies: TrustedProxies,
    pub compression: Option<CompiledCompression>,
    pub request_id_header: HeaderName,
    pub cors: Option<Arc<CompiledCors>>,
    pub global_rate_limit: Option<EffectiveRateLimiter>,
    pub endpoints: Vec<Arc<CompiledEndpoint>>,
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

        let global_rate_limit = match &cfg.rate_limit {
            Some(rl) if !rl.disabled => {
                let fp = RateLimitFingerprint::from_cfg(rl);
                let reused = prev_state
                    .and_then(|p| p.global_rate_limit.as_ref())
                    .filter(|(prev_fp, _)| *prev_fp == fp)
                    .map(|(_, l)| Arc::clone(l));
                let limiter = match reused {
                    Some(l) => l,
                    None => {
                        if prev_state.is_some() {
                            resets.push("global rate_limit".to_string());
                        }
                        Arc::new(RateLimiter::from_config(rl))
                    }
                };
                next_state.global_rate_limit = Some((fp, Arc::clone(&limiter)));
                Some(wrap_rate_limit(limiter, cluster, "", None, rl))
            }
            _ => None,
        };

        let global_auth = match &cfg.auth {
            Some(a) if !a.disabled => {
                let jwks = a.jwt.as_ref().and_then(|j| {
                    j.jwks_url.as_deref().map(|url| {
                        get_or_create_jwks_cache(
                            url,
                            j.jwks_refresh_interval,
                            prev_state,
                            &mut next_state,
                            &mut resets,
                        )
                    })
                });
                let intro = a.introspection.as_ref().map(|ic| {
                    get_or_create_introspection_cache(ic, prev_state, &mut next_state, &mut resets)
                });
                let cluster_intro = a
                    .introspection
                    .as_ref()
                    .and_then(|ic| build_cluster_introspection(ic, cluster));
                Some(Arc::new(CompiledAuth::compile_with_caches_and_cluster(
                    a,
                    jwks,
                    intro,
                    cluster_intro,
                )?))
            }
            _ => None,
        };

        let (global_cache_budget, cache_budget_reused) = match prev_state
            .and_then(|p| p.global_cache_budget.as_ref())
            .filter(|(prev_max, _)| *prev_max == cfg.server.cache_total_max_bytes)
        {
            Some((_, budget)) => {
                budget.prune_dropped();
                (Arc::clone(budget), true)
            }
            None => {
                if prev_state.is_some() {
                    resets.push("global cache_total_max_bytes".to_string());
                }
                (
                    GlobalCacheBudget::new(cfg.server.cache_total_max_bytes),
                    false,
                )
            }
        };
        next_state.global_cache_budget = Some((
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
            response_headers: &cfg.response_headers,
            cluster,
        };

        let mut endpoints = Vec::with_capacity(cfg.endpoints.len());
        for ep in &cfg.endpoints {
            endpoints.push(Arc::new(CompiledEndpoint::compile(
                ep,
                &defaults,
                metrics,
                prev_state,
                &mut next_state,
                &mut resets,
            )?));
        }

        Ok((
            Self {
                name: cfg.name.clone(),
                server: cfg.server.clone(),
                metrics_latency_buckets: cfg.metrics.latency_buckets.clone(),
                tracing_enabled: cfg.tracing.enabled,
                trust_incoming_trace: cfg.tracing.trust_incoming_trace,
                tracing: cfg.tracing.clone(),
                trusted_proxies,
                compression,
                request_id_header,
                cors,
                global_rate_limit,
                endpoints,
                reload_state: next_state,
            },
            resets,
        ))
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

        for ep in &self.endpoints {
            if let Some(rl) = &ep.rate_limit {
                activate_rl(rl);
            }
            for backend in &ep.backends {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_health_pool_id_uses_host_identity_only() {
        let hosts_a = vec!["http://10.0.0.1:8080".into(), "http://10.0.0.2:8080".into()];
        let hosts_b = vec!["http://10.0.0.1:8080".into(), "http://10.0.0.3:8080".into()];

        let id_no_disc_1 = cluster_health_pool_id("GET", "/v1/data", 0, &hosts_a, None);
        let id_no_disc_2 = cluster_health_pool_id("GET", "/v1/data", 0, &hosts_a, None);
        assert_eq!(
            id_no_disc_1, id_no_disc_2,
            "identical host identity must produce identical cluster pool id"
        );

        let id_diff_hosts = cluster_health_pool_id("GET", "/v1/data", 0, &hosts_b, None);
        assert_ne!(
            id_no_disc_1, id_diff_hosts,
            "pools with different hosts must produce different cluster pool ids"
        );

        // Two full BackendConfigs with the same hosts but different health_check / outlier settings
        // must yield the same cluster pool id (while their SIGHUP HealthPoolFingerprint differs).
        let cfg_hc = GatewayConfig::from_yaml_str(
            r#"
version: 1
name: id-test-hc
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://10.0.0.1:8080", "http://10.0.0.2:8080"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "5s"
          timeout: "1s"
          healthy_threshold: 2
          unhealthy_threshold: 3
"#,
        )
        .expect("cfg_hc");
        let cfg_od = GatewayConfig::from_yaml_str(
            r#"
version: 1
name: id-test-od
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://10.0.0.1:8080", "http://10.0.0.2:8080"]
        url_pattern: "/data"
        outlier_detection:
          consecutive_failures: 1000
          base_ejection_time: "10s"
          max_ejection_time: "30s"
"#,
        )
        .expect("cfg_od");
        let backend_hc = &cfg_hc.endpoints[0].backends[0];
        let backend_od = &cfg_od.endpoints[0].backends[0];

        assert_ne!(
            HealthPoolFingerprint::from_backend(&hosts_a, backend_hc),
            HealthPoolFingerprint::from_backend(&hosts_a, backend_od),
            "SIGHUP HealthPoolFingerprint must still distinguish health_check vs outlier_detection"
        );
        assert_eq!(
            cluster_health_pool_id(
                "GET",
                "/v1/data",
                0,
                &hosts_a,
                backend_hc.discovery.as_ref()
            ),
            cluster_health_pool_id(
                "GET",
                "/v1/data",
                0,
                &hosts_a,
                backend_od.discovery.as_ref()
            ),
            "pools with same hosts but different health_check settings must get the same cluster id"
        );

        // Different discovery configs must produce different cluster pool ids.
        let disc1 = DiscoveryConfig {
            dns: "svc-a.internal".into(),
            port: 8080,
            scheme: "http".into(),
            refresh_interval: Duration::from_secs(10),
        };
        let disc2 = DiscoveryConfig {
            dns: "svc-b.internal".into(),
            port: 8080,
            scheme: "http".into(),
            refresh_interval: Duration::from_secs(10),
        };
        assert_ne!(
            cluster_health_pool_id("GET", "/v1/data", 0, &[], Some(&disc1)),
            cluster_health_pool_id("GET", "/v1/data", 0, &[], Some(&disc2)),
            "pools with different discovery configs must get different cluster ids"
        );
    }

    #[test]
    fn compile_with_carryover_reattaches_and_detaches_cluster_sinks() {
        use crate::config::{
            ClusterConfig, ClusterHealthConfig, ClusterRedisConfig, ClusterToggle,
        };

        let redis_cfg = || ClusterRedisConfig {
            url: "redis://127.0.0.1:6379".to_string(),
            ..Default::default()
        };

        let cfg = GatewayConfig::from_yaml_str(
            r#"
version: 1
name: reload-sink-test
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://10.0.0.1:8080", "http://10.0.0.2:8080"]
        url_pattern: "/data"
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "5s"
          max_ejection_time: "30s"
        circuit_breaker:
          max_errors: 3
          timeout: "5s"
"#,
        )
        .expect("cfg");

        let metrics = Arc::new(Metrics::new());
        let cluster_on = ClusterHandle::start(
            &ClusterConfig {
                enabled: true,
                redis: redis_cfg(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("cluster_on");

        let (compiled1, _) =
            CompiledGateway::compile_with_carryover(&cfg, &metrics, None, Some(&cluster_on))
                .expect("compile 1");
        let b1 = &compiled1.endpoints[0].backends[0];
        let pool1 = b1.health_pool.as_ref().expect("pool1");
        let cb1 = b1.circuit_breaker.as_ref().expect("cb1");
        assert!(
            !pool1.has_cluster_sink(),
            "prepare phase must not attach pool sink before activation"
        );
        assert!(
            !cb1.has_cluster_sink(),
            "prepare phase must not attach breaker sink before activation"
        );
        compiled1.activate_cluster(Some(&cluster_on));
        assert!(pool1.has_cluster_sink());
        assert!(cb1.has_cluster_sink());

        // Reload with health & circuit_breaker toggles disabled: reuses pool/cb and detaches sinks only on activate.
        let cluster_toggles_off = ClusterHandle::start(
            &ClusterConfig {
                enabled: true,
                redis: redis_cfg(),
                health: ClusterHealthConfig {
                    enabled: false,
                    ..Default::default()
                },
                circuit_breaker: ClusterToggle { enabled: false },
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("cluster_toggles_off");

        let (compiled2, _) = CompiledGateway::compile_with_carryover(
            &cfg,
            &metrics,
            Some(&compiled1.reload_state),
            Some(&cluster_toggles_off),
        )
        .expect("compile 2");
        let b2 = &compiled2.endpoints[0].backends[0];
        let pool2 = b2.health_pool.as_ref().expect("pool2");
        let cb2 = b2.circuit_breaker.as_ref().expect("cb2");
        assert!(Arc::ptr_eq(pool1, pool2), "health pool must be reused");
        assert!(Arc::ptr_eq(cb1, cb2), "circuit breaker must be reused");
        assert!(
            pool2.has_cluster_sink() && cb2.has_cluster_sink(),
            "prepare phase must not detach live sinks before activation"
        );
        compiled2.activate_cluster(Some(&cluster_toggles_off));
        assert!(
            !pool2.has_cluster_sink(),
            "reused pool must detach sink when cluster.health.enabled is false"
        );
        assert!(
            !cb2.has_cluster_sink(),
            "reused breaker must detach sink when cluster.circuit_breaker.enabled is false"
        );

        // Reload with cluster re-enabled on a fresh handle: reuses pool/cb and re-attaches sinks on activate.
        let cluster_on_2 = ClusterHandle::start(
            &ClusterConfig {
                enabled: true,
                redis: redis_cfg(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("cluster_on_2");
        let (compiled3, _) = CompiledGateway::compile_with_carryover(
            &cfg,
            &metrics,
            Some(&compiled2.reload_state),
            Some(&cluster_on_2),
        )
        .expect("compile 3");
        let b3 = &compiled3.endpoints[0].backends[0];
        let pool3 = b3.health_pool.as_ref().expect("pool3");
        let cb3 = b3.circuit_breaker.as_ref().expect("cb3");
        assert!(Arc::ptr_eq(pool1, pool3));
        assert!(Arc::ptr_eq(cb1, cb3));
        compiled3.activate_cluster(Some(&cluster_on_2));
        assert!(pool3.has_cluster_sink());
        assert!(cb3.has_cluster_sink());

        // Reload with cluster removed (None): reuses pool/cb and detaches sinks on activate.
        let (compiled4, _) = CompiledGateway::compile_with_carryover(
            &cfg,
            &metrics,
            Some(&compiled3.reload_state),
            None,
        )
        .expect("compile 4");
        let b4 = &compiled4.endpoints[0].backends[0];
        let pool4 = b4.health_pool.as_ref().expect("pool4");
        let cb4 = b4.circuit_breaker.as_ref().expect("cb4");
        assert!(Arc::ptr_eq(pool1, pool4));
        assert!(Arc::ptr_eq(cb1, cb4));
        assert!(
            pool4.has_cluster_sink() && cb4.has_cluster_sink(),
            "prepare phase must not detach live sinks before activation"
        );
        compiled4.activate_cluster(None);
        assert!(!pool4.has_cluster_sink());
        assert!(!cb4.has_cluster_sink());
    }
}
