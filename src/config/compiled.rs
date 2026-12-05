use super::{
    BackendConfig, ConfigError, EndpointConfig, ErrorStrategy, GatewayConfig, OutputEncoding,
    ServerConfig,
};
use crate::metrics::{EndpointMetrics, Metrics};
use crate::middleware::auth::CompiledAuth;
use crate::middleware::cache::ResponseCache;
use crate::middleware::circuit_breaker::CircuitBreaker;
use crate::middleware::compression::CompiledCompression;
use crate::middleware::cors::CompiledCors;
use crate::middleware::rate_limit::RateLimiter;
use crate::middleware::trusted_proxy::TrustedProxies;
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

#[derive(Debug, Clone)]
pub enum TemplateSegment {
    Literal(String),
    Param(String),
}

#[derive(Debug, Clone)]
pub struct CompiledUrlTemplate {
    segments: Vec<TemplateSegment>,
    has_query: bool,
}

impl CompiledUrlTemplate {
    pub fn compile(pattern: &str) -> Self {
        let mut segments = Vec::new();
        let mut cursor = 0;
        let bytes = pattern.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i] == b'{' {
                if let Some(end_rel) = pattern[i + 1..].find('}') {
                    if i > cursor {
                        segments.push(TemplateSegment::Literal(pattern[cursor..i].to_string()));
                    }
                    let param_name = pattern[i + 1..i + 1 + end_rel].trim().to_string();
                    segments.push(TemplateSegment::Param(param_name));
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
            .any(|s| matches!(s, TemplateSegment::Param(_)))
    }

    pub fn render(&self, base_host: &str, params: &[(&str, &str)], extra_query: Option<&str>) -> String {
        let mut out = String::with_capacity(base_host.len() + 64);
        out.push_str(base_host);

        for seg in &self.segments {
            match seg {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::Param(name) => {
                    if let Some((_, val)) = params.iter().find(|(k, _)| *k == name.as_str()) {
                        out.push_str(val);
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
    AllowList(HashSet<HeaderName>),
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
        Ok(Self::AllowList(set))
    }

    #[inline]
    pub fn allows(&self, name: &HeaderName) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::AllowList(set) => set.contains(name),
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
}

impl CompiledBackend {
    pub fn compile(cfg: &BackendConfig, default_timeout: Duration) -> Result<Self, ConfigError> {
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
        mapping.sort_by(|a, b| b.from.len().cmp(&a.from.len()).then_with(|| a.from.cmp(&b.from)));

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
            circuit_breaker: cfg.circuit_breaker.as_ref().map(CircuitBreaker::from_config),
        })
    }

    /// Lock-free round-robin starting host index.
    #[inline]
    pub fn next_host_index(&self) -> usize {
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

    /// Resolve the upstream `http::Uri`. Uses pre-parsed `Uri` clone (zero String alloc / parse)
    /// when `url_pattern` has no path params and no extra query string is attached.
    #[inline]
    pub fn resolve_uri(
        &self,
        start_idx: usize,
        attempt: u32,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> Result<Uri, http::uri::InvalidUri> {
        let idx = self.host_index_for_attempt(start_idx, attempt);
        if extra_query.is_none() {
            if let Some(uris) = &self.static_uris {
                return Ok(uris[idx].clone());
            }
        }
        let rendered = self.url_template.render(&self.hosts[idx], params, extra_query);
        rendered.parse::<Uri>()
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
    pub cache: Option<ResponseCache>,
    pub rate_limit: Option<Arc<RateLimiter>>,
    pub auth: Option<Arc<CompiledAuth>>,
    pub backends: Vec<CompiledBackend>,
    pub metrics: Arc<EndpointMetrics>,
}

struct GlobalDefaults<'a> {
    timeout: Duration,
    max_body_bytes: usize,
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
    ) -> Result<Self, ConfigError> {
        let ep_timeout = cfg.timeout.unwrap_or(defaults.timeout);
        let max_body_bytes = cfg.max_body_bytes.unwrap_or(defaults.max_body_bytes);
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
            backends.push(CompiledBackend::compile(b, ep_timeout)?);
        }

        let method = cfg.method.to_uppercase();
        let metrics = registry.register_endpoint(&method, &cfg.path);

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
            cache: cfg.cache_ttl.map(ResponseCache::new),
            rate_limit,
            auth,
            backends,
            metrics,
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

        let defaults = GlobalDefaults {
            timeout: cfg.server.timeout,
            max_body_bytes: cfg.server.max_body_bytes,
            access_log: cfg.server.access_log,
            compression: compression.as_ref(),
            cors: cors.as_ref(),
            rate_limit: global_rate_limit.as_ref(),
            auth: global_auth.as_ref(),
            input_headers: &cfg.input_headers,
            input_query_strings: &cfg.input_query_strings,
            response_headers: &cfg.response_headers,
        };

        let mut endpoints = Vec::with_capacity(cfg.endpoints.len());
        for ep in &cfg.endpoints {
            endpoints.push(Arc::new(CompiledEndpoint::compile(ep, &defaults, metrics)?));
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
