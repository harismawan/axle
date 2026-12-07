use super::{
    BackendConfig, BackendTlsConfig, ConfigError, DiscoveryConfig, EndpointConfig, ErrorStrategy,
    GatewayConfig, OutputEncoding, ServerConfig,
};
use crate::metrics::{EndpointMetrics, Metrics};
use crate::middleware::auth::CompiledAuth;
use crate::middleware::cache::{GlobalCacheBudget, ResponseCache};
use crate::middleware::circuit_breaker::CircuitBreaker;
use crate::middleware::compression::CompiledCompression;
use crate::middleware::cors::CompiledCors;
use crate::middleware::health::{HostHealthPool, HostSlot};
use crate::middleware::rate_limit::RateLimiter;
use crate::middleware::trusted_proxy::TrustedProxies;
use crate::proxy::client::{build_custom_upstream_client, UpstreamClient};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Uri};
use std::collections::{HashMap, HashSet};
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
    pub circuit_breaker: Option<CircuitBreaker>,
    pub http2_only: bool,
    /// Optional per-backend custom TLS client (deduplicated at compile time across identical TLS configs).
    pub client: Option<Arc<UpstreamClient>>,
    pub host_override: HostOverride,
    /// Optional dynamic/health-aware host pool (present when health_check, outlier_detection, or discovery is set).
    /// None on default static-host configs for zero hot-path overhead.
    pub health_pool: Option<Arc<HostHealthPool>>,
    /// Optional DNS discovery config (when set, `health_pool` is populated by background DNS refreshes).
    pub discovery: Option<DiscoveryConfig>,
}

#[derive(Debug)]
pub enum ResolveUriError {
    NoAvailableHosts,
    InvalidUri(http::uri::InvalidUri),
}

impl CompiledBackend {
    pub fn compile(
        cfg: &BackendConfig,
        default_timeout: Duration,
        server_cfg: &ServerConfig,
        tls_clients: &mut HashMap<(BackendTlsConfig, bool), Arc<UpstreamClient>>,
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
            let key = (tls_cfg.clone(), cfg.http2_only);
            if let Some(existing) = tls_clients.get(&key) {
                Some(Arc::clone(existing))
            } else {
                let built = Arc::new(build_custom_upstream_client(
                    server_cfg,
                    tls_cfg,
                    cfg.http2_only,
                )?);
                tls_clients.insert(key, Arc::clone(&built));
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

        let health_pool = if cfg.health_check.is_some()
            || cfg.outlier_detection.is_some()
            || cfg.discovery.is_some()
        {
            let slots: Vec<Arc<HostSlot>> = hosts
                .iter()
                .enumerate()
                .map(|(i, h)| {
                    let uri = static_uris.as_ref().and_then(|u| u.get(i).cloned());
                    Arc::new(HostSlot::new(h.clone(), uri))
                })
                .collect();
            Some(Arc::new(HostHealthPool::new(
                slots,
                cfg.health_check.clone(),
                cfg.outlier_detection.clone(),
            )))
        } else {
            None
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
            circuit_breaker: cfg
                .circuit_breaker
                .as_ref()
                .map(CircuitBreaker::from_config),
            http2_only: cfg.http2_only,
            client,
            host_override,
            health_pool,
            discovery: cfg.discovery.clone(),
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
    pub rate_limit: Option<Arc<RateLimiter>>,
    pub auth: Option<Arc<CompiledAuth>>,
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
    global_cache_budget: &'a Arc<GlobalCacheBudget>,
    access_log: bool,
    compression: Option<&'a CompiledCompression>,
    cors: Option<&'a Arc<CompiledCors>>,
    rate_limit: Option<&'a Arc<RateLimiter>>,
    auth: Option<&'a Arc<CompiledAuth>>,
    input_headers: &'a [String],
    input_query_strings: &'a [String],
    response_headers: &'a HashMap<String, String>,
}

impl CompiledEndpoint {
    fn compile(
        cfg: &EndpointConfig,
        defaults: &GlobalDefaults<'_>,
        registry: &Metrics,
        tls_clients: &mut HashMap<(BackendTlsConfig, bool), Arc<UpstreamClient>>,
    ) -> Result<Self, ConfigError> {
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
            Some(rl) => Some(Arc::new(RateLimiter::from_config(rl))),
            None => defaults.rate_limit.cloned(),
        };

        let auth = match &cfg.auth {
            Some(a) if a.disabled => None,
            Some(a) => Some(Arc::new(CompiledAuth::compile(a)?)),
            None => defaults.auth.cloned(),
        };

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
        for b in &cfg.backends {
            backends.push(CompiledBackend::compile(
                b,
                ep_timeout,
                defaults.server,
                tls_clients,
            )?);
        }

        let method = cfg.method.to_uppercase();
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
            cache: cfg.cache_ttl.map(|ttl| {
                ResponseCache::new_shared(
                    ttl,
                    cache_max_bytes,
                    Arc::clone(defaults.global_cache_budget),
                )
            }),
            rate_limit,
            auth,
            backends,
            metrics,
            catch_all_params,
        })
    }
}

pub struct CompiledGateway {
    pub name: String,
    pub server: ServerConfig,
    pub trusted_proxies: TrustedProxies,
    pub compression: Option<CompiledCompression>,
    pub request_id_header: HeaderName,
    pub cors: Option<Arc<CompiledCors>>,
    pub global_rate_limit: Option<Arc<RateLimiter>>,
    pub endpoints: Vec<Arc<CompiledEndpoint>>,
}

impl CompiledGateway {
    pub fn compile(cfg: &GatewayConfig, metrics: &Metrics) -> Result<Self, ConfigError> {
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
            Some(rl) if !rl.disabled => Some(Arc::new(RateLimiter::from_config(rl))),
            _ => None,
        };
        let global_auth = match &cfg.auth {
            Some(a) if !a.disabled => Some(Arc::new(CompiledAuth::compile(a)?)),
            _ => None,
        };

        let global_cache_budget = GlobalCacheBudget::new(cfg.server.cache_total_max_bytes);

        let defaults = GlobalDefaults {
            server: &cfg.server,
            timeout: cfg.server.timeout,
            max_body_bytes: cfg.server.max_body_bytes,
            cache_max_bytes: cfg.server.cache_max_bytes,
            global_cache_budget: &global_cache_budget,
            access_log: cfg.server.access_log,
            compression: compression.as_ref(),
            cors: cors.as_ref(),
            rate_limit: global_rate_limit.as_ref(),
            auth: global_auth.as_ref(),
            input_headers: &cfg.input_headers,
            input_query_strings: &cfg.input_query_strings,
            response_headers: &cfg.response_headers,
        };

        let mut tls_clients: HashMap<(BackendTlsConfig, bool), Arc<UpstreamClient>> =
            HashMap::new();
        let mut endpoints = Vec::with_capacity(cfg.endpoints.len());
        for ep in &cfg.endpoints {
            endpoints.push(Arc::new(CompiledEndpoint::compile(
                ep,
                &defaults,
                metrics,
                &mut tls_clients,
            )?));
        }

        Ok(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            trusted_proxies,
            compression,
            request_id_header,
            cors,
            global_rate_limit,
            endpoints,
        })
    }
}
