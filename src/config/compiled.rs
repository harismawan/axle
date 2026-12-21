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
use crate::middleware::rate_limit::{EffectiveRateLimiter, RateLimiter};
use crate::middleware::trusted_proxy::TrustedProxies;
use crate::proxy::l7::client::{
    build_custom_upstream_client_with_mode, UpstreamClient, UpstreamProtocolMode,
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
    /// `None` when `url_pattern` is omitted (forward incoming request path verbatim).
    segments: Option<Vec<TemplateSegment>>,
    has_query: bool,
    /// Normalized leading prefix stripped at a segment boundary (never trailing `'/'`).
    strip_prefix: Option<String>,
    /// Normalized prefix prepended after `strip_prefix` (never trailing `'/'`).
    add_prefix: Option<String>,
    /// Gateway API `ReplacePrefixMatch` `(matched_prefix, rep_exact, rep_trimmed)`.
    replace_prefix: Option<(String, String, String)>,
}

/// Small stack-allocated UTF-8 buffer that spills to a heap `String` only when `N` bytes are exceeded.
enum SmallStr<const N: usize> {
    Inline { buf: [u8; N], len: usize },
    Heap(String),
}

impl<const N: usize> SmallStr<N> {
    #[inline]
    fn new() -> Self {
        Self::Inline {
            buf: [0u8; N],
            len: 0,
        }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(s) => s.as_bytes(),
        }
    }

    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Inline { buf, len } => {
                std::str::from_utf8(&buf[..*len]).expect("SmallStr only contains valid UTF-8")
            }
            Self::Heap(s) => s.as_str(),
        }
    }

    #[inline]
    fn push_str(&mut self, s: &str) {
        match self {
            Self::Inline { buf, len } => {
                if s.len() <= N - *len {
                    buf[*len..*len + s.len()].copy_from_slice(s.as_bytes());
                    *len += s.len();
                } else {
                    let cap = (*len).saturating_add(s.len()).max(N.saturating_mul(2));
                    let mut heap = String::with_capacity(cap);
                    let prefix = std::str::from_utf8(&buf[..*len])
                        .expect("SmallStr only contains valid UTF-8");
                    heap.push_str(prefix);
                    heap.push_str(s);
                    *self = Self::Heap(heap);
                }
            }
            Self::Heap(heap) => heap.push_str(s),
        }
    }

    #[inline]
    fn push_char(&mut self, c: char) {
        match self {
            Self::Inline { buf, len } if c.is_ascii() && *len < N => {
                buf[*len] = c as u8;
                *len += 1;
                return;
            }
            Self::Heap(heap) => {
                heap.push(c);
                return;
            }
            _ => {}
        }
        let mut tmp = [0u8; 4];
        self.push_str(c.encode_utf8(&mut tmp));
    }

    #[inline]
    fn into_uri(self) -> Result<Uri, http::uri::InvalidUri> {
        match self {
            Self::Inline { buf, len } => Uri::try_from(&buf[..len]),
            Self::Heap(s) => Uri::try_from(s),
        }
    }
}

impl<const N: usize> std::fmt::Write for SmallStr<N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.push_str(s);
        Ok(())
    }

    #[inline]
    fn write_char(&mut self, c: char) -> std::fmt::Result {
        self.push_char(c);
        Ok(())
    }
}

trait StrSink {
    fn push_str(&mut self, s: &str);
    fn push_char(&mut self, c: char);
    fn as_bytes(&self) -> &[u8];
}

impl StrSink for String {
    #[inline]
    fn push_str(&mut self, s: &str) {
        String::push_str(self, s);
    }

    #[inline]
    fn push_char(&mut self, c: char) {
        String::push(self, c);
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        String::as_bytes(self)
    }
}

impl<const N: usize> StrSink for SmallStr<N> {
    #[inline]
    fn push_str(&mut self, s: &str) {
        SmallStr::push_str(self, s);
    }

    #[inline]
    fn push_char(&mut self, c: char) {
        SmallStr::push_char(self, c);
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        SmallStr::as_bytes(self)
    }
}

fn hex_val(b: u8) -> Option<u8> {
    crate::util::hex_nibble(b)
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
/// Zero-allocation check: counts up to 2 decoded `.` bytes before `;` or end of segment.
#[inline]
fn is_dot_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if first != b'.' && first != b'%' {
        return false;
    }
    let mut dots = 0u8;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                i += 3;
                (hi << 4) | lo
            } else {
                let raw = bytes[i];
                i += 1;
                raw
            }
        } else {
            let raw = bytes[i];
            i += 1;
            raw
        };
        if b == b';' {
            break;
        }
        if b != b'.' || dots == 2 {
            return false;
        }
        dots += 1;
    }
    dots == 1 || dots == 2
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
    if has_encoded_byte(val, |b| b == b'\\' || b < 0x20 || b == b'\x7f') {
        return Err("invalid percent-encoded characters in route parameter");
    }

    // Reject double-encoded traversal / separator / control bytes (`%252e`, `%252f`, `%255c`, `%2500`, etc.)
    if has_double_encoded_traversal_byte(val) {
        return Err("double-encoded traversal characters not permitted in route parameter");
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

    // Catch-all: reject percent-encoded slashes, leading slash, repeated slashes (`//`), and dot-segments
    if has_encoded_byte(val, |b| b == b'/') {
        return Err("percent-encoded slash not permitted in route parameter");
    }
    if val.starts_with('/') || val.contains("//") {
        return Err("repeated slashes not permitted in route parameter");
    }
    for seg in val.split('/') {
        if is_dot_segment(seg) {
            return Err("dot-segment traversal not permitted in route parameter");
        }
    }
    Ok(())
}

/// Validate a full request path against path traversal, repeated slashes (`//`),
/// backslash/encoded-slash smuggling, and control/NUL bytes.
/// Used for `PathType::Prefix`, `PathType::Exact`, `default_backend`, and `https_redirect`
/// exclude matching where `matchit` route parameters are not present.
pub fn validate_request_path(path: &str) -> Result<(), &'static str> {
    validate_request_path_with_options(path, false)
}

/// Validate a full request path with optional `allow_encoded_slash` (`%2f`/`%2F`).
/// Even when `allow_encoded_slash` is `true`, dot-segment traversals separated by either
/// `/` or `%2f`/`%2F` (e.g. `/api/%2e%2e%2fsecret`, `/api/..%2Fadmin`), repeated slashes
/// (including encoded empty segments like `/%2F`, `a%2F%2Fb`, `a%2F/b`), double-encoded
/// traversal bytes (`%252e`, `%252f`, `%255c`), backslashes (`\` / `%5c`), and control/NUL
/// bytes remain strictly rejected.
pub fn validate_request_path_with_options(
    path: &str,
    allow_encoded_slash: bool,
) -> Result<(), &'static str> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return Err("request path must start with '/'");
    }
    let mut prev_slash = false;
    let mut has_percent = false;
    let mut seg_start = 1usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\\' || b < 0x20 || b == 0x7f {
            return Err("invalid characters in request path");
        }
        if b == b'/' {
            if prev_slash {
                return Err("repeated slashes not permitted in request path");
            }
            if i > seg_start {
                validate_path_segment(&path[seg_start..i], allow_encoded_slash, true)?;
            }
            prev_slash = true;
            seg_start = i + 1;
        } else {
            prev_slash = false;
            if b == b'%' {
                has_percent = true;
            }
        }
    }
    if bytes.len() > seg_start {
        validate_path_segment(&path[seg_start..], allow_encoded_slash, false)?;
    }
    if has_percent {
        let forbidden = if allow_encoded_slash {
            has_encoded_byte(path, |b| b == b'\\' || b < 0x20 || b == 0x7f)
        } else {
            has_encoded_byte(path, |b| b == b'\\' || b == b'/' || b < 0x20 || b == 0x7f)
        };
        if forbidden || has_double_encoded_traversal_byte(path) {
            return Err("invalid percent-encoded characters in request path");
        }
    }
    Ok(())
}

fn validate_path_segment(
    seg: &str,
    split_encoded_slash: bool,
    followed_by_slash: bool,
) -> Result<(), &'static str> {
    if is_dot_segment(seg) {
        return Err("dot-segment traversal not permitted in request path");
    }
    if !split_encoded_slash || !seg.contains('%') {
        return Ok(());
    }
    let bytes = seg.as_bytes();
    let mut sub_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'2'
            && (bytes[i + 2] == b'f' || bytes[i + 2] == b'F')
        {
            if i == sub_start {
                // Reject `/%2F...` and `a%2F%2Fb` (encoded repeated slashes).
                return Err("repeated slashes not permitted in request path");
            }
            if is_dot_segment(&seg[sub_start..i]) {
                return Err("dot-segment traversal not permitted in request path");
            }
            i += 3;
            sub_start = i;
            continue;
        }
        i += 1;
    }
    if sub_start == bytes.len() && followed_by_slash {
        // Reject `a%2F/b` (encoded slash immediately followed by literal slash).
        return Err("repeated slashes not permitted in request path");
    }
    if sub_start < bytes.len() && is_dot_segment(&seg[sub_start..]) {
        return Err("dot-segment traversal not permitted in request path");
    }
    Ok(())
}

#[inline]
fn is_forbidden_decoded_traversal_byte(b: u8) -> bool {
    matches!(b, b'.' | b'/' | b'\\') || b < 0x20 || b == 0x7f
}

/// Decode a URL byte at `pos`, peeling up to `MAX_PEEL_LAYERS` nested `%25` layers in O(1) stack
/// space without heap allocation. Returns `(decoded_byte, next_pos, peeled_multi_layer)`.
#[inline]
fn decode_peeled_url_byte(b: &[u8], mut pos: usize) -> Option<(u8, usize, bool)> {
    const MAX_PEEL_LAYERS: usize = 8;
    let mut cur = *b.get(pos)?;
    pos += 1;
    let mut layers = 0usize;
    while cur == b'%' && pos + 1 < b.len() && layers < MAX_PEEL_LAYERS {
        let (Some(hi), Some(lo)) = (hex_val(b[pos]), hex_val(b[pos + 1])) else {
            break;
        };
        cur = (hi << 4) | lo;
        pos += 2;
        layers += 1;
        if cur != b'%' {
            return Some((cur, pos, layers >= 2));
        }
    }
    Some((cur, pos, layers >= 2))
}

/// Detect double-, triple-, or multi-encoded path-special bytes (`%252e`, `%25252e`, `%252f`,
/// `%255c`, `%2500`–`%251f`, `%257f`, case-insensitive, including when the hex digits after `%25`
/// are themselves percent-encoded such as `%25%32%65`, `%25%32%35%32%65`, or `%2525%2532%2565`)
/// which can smuggle dot-segments, separators, or control/NUL bytes through multi-decoding
/// upstreams. Strictly O(N) time and O(1) stack space.
fn has_double_encoded_traversal_byte(path: &str) -> bool {
    const MAX_CHAIN_STEPS: usize = 8;
    let b = path.as_bytes();
    let mut i = 0usize;
    while i + 4 < b.len() {
        if b[i] == b'%' && b[i + 1] == b'2' && b[i + 2] == b'5' {
            let mut pos = i + 3;
            for _ in 0..MAX_CHAIN_STEPS {
                let Some((c1, next1, multi1)) = decode_peeled_url_byte(b, pos) else {
                    break;
                };
                if multi1 && is_forbidden_decoded_traversal_byte(c1) {
                    return true;
                }
                let Some((c2, next2, multi2)) = decode_peeled_url_byte(b, next1) else {
                    break;
                };
                if multi2 && is_forbidden_decoded_traversal_byte(c2) {
                    return true;
                }
                let (Some(hi), Some(lo)) = (hex_val(c1), hex_val(c2)) else {
                    break;
                };
                let decoded = (hi << 4) | lo;
                if decoded == b'%' {
                    // Chained multi-encoding (`%25252e`, `%2525%2532%2565`): keep peeling `%`.
                    pos = next2;
                    continue;
                }
                if is_forbidden_decoded_traversal_byte(decoded) {
                    return true;
                }
                break;
            }
        }
        i += 1;
    }
    false
}

fn push_percent_encoded<S: StrSink>(out: &mut S, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push_char('%');
    out.push_char(HEX[(b >> 4) as usize] as char);
    out.push_char(HEX[(b & 0x0f) as usize] as char);
}

fn append_encoded_query_param<S: StrSink>(out: &mut S, val: &str) {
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
            | 0x7f
            | 0x80..=0xff => push_percent_encoded(out, b),
            _ => out.push_char(b as char),
        }
    }
}

fn append_encoded_path_param<S: StrSink>(out: &mut S, val: &str) {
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
            | 0x7f
            | 0x80..=0xff => push_percent_encoded(out, b),
            _ => out.push_char(b as char),
        }
    }
}

fn normalize_prefix(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim_end_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Apply segment-boundary `strip_prefix` and `add_prefix` to `path_and_query`, appending into `out`.
fn apply_path_prefix_rewrites<S: StrSink>(
    path_and_query: &str,
    strip_prefix: Option<&str>,
    add_prefix: Option<&str>,
    out: &mut S,
) {
    if strip_prefix.is_none() && add_prefix.is_none() {
        out.push_str(path_and_query);
        return;
    }

    let (path_only, query_suffix) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };

    let after_strip = if let Some(sp) = strip_prefix {
        if let Some(rest) = path_only.strip_prefix(sp) {
            if rest.is_empty() || rest.starts_with('/') {
                rest
            } else {
                path_only
            }
        } else {
            path_only
        }
    } else {
        path_only
    };

    if let Some(ap) = add_prefix {
        out.push_str(ap);
        if !after_strip.is_empty() {
            if !after_strip.starts_with('/') {
                out.push_char('/');
            }
            out.push_str(after_strip);
        }
    } else if after_strip.is_empty() {
        out.push_char('/');
    } else {
        out.push_str(after_strip);
    }

    if let Some(q) = query_suffix {
        out.push_char('?');
        out.push_str(q);
    }
}

impl CompiledUrlTemplate {
    pub fn compile(pattern: &str) -> Self {
        Self::compile_with_rewrites(Some(pattern), None, None)
    }

    pub fn compile_with_rewrites(
        pattern: Option<&str>,
        strip_prefix: Option<&str>,
        add_prefix: Option<&str>,
    ) -> Self {
        Self::compile_with_rewrites_and_replace_prefix(pattern, strip_prefix, add_prefix, None)
    }

    pub fn compile_with_rewrites_and_replace_prefix(
        pattern: Option<&str>,
        strip_prefix: Option<&str>,
        add_prefix: Option<&str>,
        replace_prefix: Option<(&str, &str)>,
    ) -> Self {
        let strip_prefix = normalize_prefix(strip_prefix);
        let add_prefix = normalize_prefix(add_prefix);
        let replace_prefix = replace_prefix.map(|(matched, rep)| {
            let matched_norm = normalize_matched_prefix(matched);
            let rep_exact = if rep.chars().all(|c| c == '/') {
                "/".to_string()
            } else {
                rep.to_string()
            };
            let rep_trimmed = normalize_k8s_prefix(rep);
            (matched_norm, rep_exact, rep_trimmed)
        });

        let Some(pattern) = pattern else {
            return Self {
                segments: None,
                has_query: false,
                strip_prefix,
                add_prefix,
                replace_prefix,
            };
        };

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
            segments: Some(segments),
            strip_prefix,
            add_prefix,
            replace_prefix,
        }
    }

    #[inline]
    pub fn has_params(&self) -> bool {
        match &self.segments {
            None => true,
            Some(segs) => segs
                .iter()
                .any(|s| matches!(s, TemplateSegment::Param { .. })),
        }
    }

    pub fn render(
        &self,
        base_host: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> String {
        self.render_with_path(base_host, "/", params, extra_query)
    }

    pub fn render_with_path(
        &self,
        base_host: &str,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> String {
        let mut out = String::with_capacity(base_host.len() + incoming_path.len().max(64));
        out.push_str(base_host);
        self.render_path_and_query_into(incoming_path, params, extra_query, &mut out);
        out
    }

    #[inline]
    fn render_segments<S: StrSink>(segs: &[TemplateSegment], params: &[(&str, &str)], out: &mut S) {
        for seg in segs {
            match seg {
                TemplateSegment::Literal(lit) => out.push_str(lit),
                TemplateSegment::Param { name, position } => {
                    if let Some((_, val)) = params.iter().find(|(k, _)| *k == name.as_str()) {
                        match position {
                            ParamPosition::Path => append_encoded_path_param(out, val),
                            ParamPosition::Query => append_encoded_query_param(out, val),
                        }
                    }
                }
            }
        }
    }

    fn apply_rewrites_into<S: StrSink>(&self, path_and_query: &str, out: &mut S) {
        if let Some((matched, rep_exact, rep_trimmed)) = &self.replace_prefix {
            let (path_only, query_suffix) = match path_and_query.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (path_and_query, None),
            };
            write_replace_prefix(out, path_only, matched, rep_exact, rep_trimmed);
            if let Some(q) = query_suffix {
                out.push_char('?');
                out.push_str(q);
            }
            return;
        }
        apply_path_prefix_rewrites(
            path_and_query,
            self.strip_prefix.as_deref(),
            self.add_prefix.as_deref(),
            out,
        );
    }

    fn render_path_and_query_into<S: StrSink>(
        &self,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
        out: &mut S,
    ) {
        match &self.segments {
            None => {
                self.apply_rewrites_into(incoming_path, out);
            }
            Some(segs) => {
                if self.strip_prefix.is_none()
                    && self.add_prefix.is_none()
                    && self.replace_prefix.is_none()
                {
                    Self::render_segments(segs, params, out);
                } else {
                    let mut rendered_path = SmallStr::<256>::new();
                    Self::render_segments(segs, params, &mut rendered_path);
                    self.apply_rewrites_into(rendered_path.as_str(), out);
                }
            }
        }

        if let Some(q) = extra_query {
            if !q.is_empty() {
                if self.has_query || out.as_bytes().contains(&b'?') {
                    out.push_char('&');
                } else {
                    out.push_char('?');
                }
                out.push_str(q);
            }
        }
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

pub struct CompiledBackend {
    pub hosts: Vec<String>,
    /// Pre-computed lock-free smooth weighted schedule (`None` when all host weights are equal).
    weighted_schedule: Option<Box<WeightedSchedule>>,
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
    pub add_headers: Vec<(HeaderName, HeaderValue)>,
    pub remove_request_headers: Vec<HeaderName>,
    pub on_error: ErrorStrategy,
    pub fallback: Option<serde_json::Value>,
    pub retries: u32,
    pub retry_backoff: Duration,
    pub retry_non_idempotent: bool,
    pub retry_on_status: Vec<u16>,
    pub retry_budget: Option<Arc<RetryBudget>>,
    pub circuit_breaker: Option<Arc<CircuitBreaker>>,
    pub http2_only: bool,
    /// Optional per-backend custom TLS client (deduplicated at compile time across identical TLS configs).
    pub client: Option<Arc<UpstreamClient>>,
    /// Optional HTTP/1.1-only TLS client for WebSocket upgrades to HTTPS upstreams that advertise `h2`.
    pub ws_client: Option<Arc<UpstreamClient>>,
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

pub type ResolvedTarget = (Uri, Option<Arc<HostSlot>>, Option<HostInFlightGuard>);

impl CompiledBackend {
    /// Select the effective HTTP client for this backend (per-backend custom TLS client,
    /// otherwise prior-knowledge HTTP/2 or default HTTP/1.1+HTTP/2 client).
    #[inline]
    pub(crate) fn select_client<'a>(
        &'a self,
        h1: &'a UpstreamClient,
        h2: &'a UpstreamClient,
    ) -> &'a UpstreamClient {
        self.client
            .as_deref()
            .unwrap_or(if self.http2_only { h2 } else { h1 })
    }

    /// Select an HTTP/1.1-only upstream client for WebSocket `Upgrade` requests so HTTPS
    /// upstreams advertising `h2` ALPN cleanly negotiate HTTP/1.1.
    #[inline]
    pub(crate) fn select_ws_client<'a>(
        &'a self,
        h1_only: &'a UpstreamClient,
    ) -> &'a UpstreamClient {
        self.ws_client.as_deref().unwrap_or(h1_only)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compile(
        cfg: &BackendConfig,
        default_timeout: Duration,
        server_cfg: &ServerConfig,
        ep_id: &EndpointId,
        ep_metrics_key: &str,
        backend_slot: crate::metrics::BackendSlot,
        merged_ep_req_headers: &HashMap<HeaderName, HeaderValue>,
        ep_add_req_headers: &[(HeaderName, HeaderValue)],
        ep_remove_req_headers: &[HeaderName],
        registry: &Metrics,
        prev_state: Option<&ReloadStateRegistry>,
        next_state: &mut ReloadStateRegistry,
        resets: &mut Vec<String>,
        cluster: Option<&Arc<ClusterHandle>>,
    ) -> Result<Self, ConfigError> {
        let backend_idx = backend_slot.stable_index();
        let hosts: Vec<String> = cfg
            .hosts
            .iter()
            .map(|h| h.url().trim_end_matches('/').to_string())
            .collect();
        let weights: Vec<u32> = cfg.hosts.iter().map(|h| h.weight().max(1)).collect();
        let weighted_schedule = match WeightedSchedule::from_weights(&weights) {
            WeightedSchedule::Uniform => None,
            non_uniform => Some(Box::new(non_uniform)),
        };

        let method_override = match &cfg.method {
            Some(m) => Some(
                Method::from_bytes(m.to_uppercase().as_bytes())
                    .map_err(|e| ConfigError::Compile(format!("invalid backend method: {e}")))?,
            ),
            None => None,
        };

        // Pre-merge global -> endpoint `request_headers` -> backend `extra_headers` (backend wins)
        let mut merged_req = merged_ep_req_headers.clone();
        insert_header_map(&mut merged_req, &cfg.extra_headers, "extra header")?;
        let extra_headers: Vec<(HeaderName, HeaderValue)> = merged_req.into_iter().collect();
        let add_headers: Vec<(HeaderName, HeaderValue)> = ep_add_req_headers.to_vec();

        // Pre-merge global + endpoint + backend `remove_request_headers` (deduplicated)
        let mut remove_request_headers: Vec<HeaderName> = ep_remove_req_headers.to_vec();
        extend_unique_header_names(
            &mut remove_request_headers,
            &cfg.remove_request_headers,
            "remove_request_headers",
        )?;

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

        // Defense-in-depth against SSRF / authority injection and empty host panics when
        // CompiledBackend is built programmatically (e.g. Kubernetes controller) without running
        // validate_config first.
        if hosts.is_empty() && cfg.discovery.is_none() {
            return Err(ConfigError::Compile(
                "backend must configure either non-empty 'hosts' or 'discovery'".into(),
            ));
        }
        if let Some(p) = &cfg.url_pattern {
            if !p.starts_with('/') || p.contains('#') || p.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(ConfigError::Compile(format!(
                    "invalid backend url_pattern '{p}'"
                )));
            }
        }
        if let Some(sp) = &cfg.strip_prefix {
            if !super::validate::is_valid_path_prefix(sp) {
                return Err(ConfigError::Compile(format!(
                    "invalid backend strip_prefix '{sp}'"
                )));
            }
        }
        if let Some(ap) = &cfg.add_prefix {
            if !super::validate::is_valid_path_prefix(ap) {
                return Err(ConfigError::Compile(format!(
                    "invalid backend add_prefix '{ap}'"
                )));
            }
        }

        if let Some((mp, rp)) = &cfg.replace_prefix {
            if !super::validate::is_valid_path_prefix(mp)
                || !super::validate::is_valid_path_prefix(rp)
            {
                return Err(ConfigError::Compile(format!(
                    "invalid backend replace_prefix ('{mp}' -> '{rp}')"
                )));
            }
        }

        let url_template = CompiledUrlTemplate::compile_with_rewrites_and_replace_prefix(
            cfg.url_pattern.as_deref(),
            cfg.strip_prefix.as_deref(),
            cfg.add_prefix.as_deref(),
            cfg.replace_prefix
                .as_ref()
                .map(|(m, r)| (m.as_str(), r.as_str())),
        );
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

        if cfg.http1_only && cfg.http2_only {
            return Err(ConfigError::Compile(
                "backend cannot set both 'http1_only' and 'http2_only'".into(),
            ));
        }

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

        let has_transport_override = cfg.connect_timeout.is_some()
            || cfg.pool_max_idle_per_host.is_some()
            || cfg.pool_idle_timeout.is_some()
            || cfg.http2_keep_alive_interval.is_some()
            || cfg.http2_keep_alive_timeout.is_some();

        let (client, ws_client) = if effective_tls.is_some()
            || has_transport_override
            || cfg.http1_only
        {
            let tls_cfg = effective_tls.unwrap_or_default();
            let mut effective_server_owned;
            let effective_server: &ServerConfig = if has_transport_override {
                effective_server_owned = server_cfg.clone();
                if let Some(d) = cfg.connect_timeout {
                    effective_server_owned.connect_timeout = Some(d);
                }
                if let Some(max_idle) = cfg.pool_max_idle_per_host {
                    effective_server_owned.pool_max_idle_per_host = max_idle;
                }
                if let Some(d) = cfg.pool_idle_timeout {
                    effective_server_owned.pool_idle_timeout = d;
                }
                if let Some(d) = cfg.http2_keep_alive_interval {
                    effective_server_owned.upstream_http2_keep_alive_interval = Some(d);
                }
                if let Some(d) = cfg.http2_keep_alive_timeout {
                    effective_server_owned.upstream_http2_keep_alive_timeout = d;
                }
                &effective_server_owned
            } else {
                server_cfg
            };
            let mode = if cfg.http2_only {
                UpstreamProtocolMode::Http2Only
            } else if cfg.http1_only {
                UpstreamProtocolMode::Http1Only
            } else {
                UpstreamProtocolMode::Auto
            };
            let key = CustomTlsClientKey::new(effective_server, &tls_cfg, mode);
            let built = reuse_or_init_dedup(
                key,
                prev_state.map(|p| &p.custom_tls_clients),
                &mut next_state.custom_tls_clients,
                resets,
                || format!("endpoint {ep_metrics_key} backend[{backend_idx}] upstream_tls_client"),
                || {
                    Ok(Arc::new(build_custom_upstream_client_with_mode(
                        effective_server,
                        &tls_cfg,
                        mode,
                    )?))
                },
            )?;
            let ws_built = if mode == UpstreamProtocolMode::Http1Only {
                Some(Arc::clone(&built))
            } else if !cfg.http2_only {
                let ws_key = CustomTlsClientKey::new(
                    effective_server,
                    &tls_cfg,
                    UpstreamProtocolMode::Http1Only,
                );
                Some(reuse_or_init_dedup(
                    ws_key,
                    prev_state.map(|p| &p.custom_tls_clients),
                    &mut next_state.custom_tls_clients,
                    resets,
                    || {
                        format!(
                            "endpoint {ep_metrics_key} backend[{backend_idx}] upstream_ws_tls_client"
                        )
                    },
                    || {
                        Ok(Arc::new(build_custom_upstream_client_with_mode(
                            effective_server,
                            &tls_cfg,
                            UpstreamProtocolMode::Http1Only,
                        )?))
                    },
                )?)
            } else {
                None
            };
            (Some(built), ws_built)
        } else {
            (None, None)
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
            || cfg.lb_strategy == LbStrategy::LeastConnections
        {
            let pool_id = (ep_id.clone(), backend_idx);
            let fp = HealthPoolFingerprint::from_backend(&hosts, &weights, cfg);
            let pool = reuse_or_init_fingerprinted(
                pool_id,
                fp,
                prev_state.map(|p| &p.health_pools),
                prev_state.is_some(),
                &mut next_state.health_pools,
                resets,
                || format!("endpoint {ep_metrics_key} backend[{backend_idx}] health_pool"),
                || {
                    let slots: Vec<Arc<HostSlot>> = hosts
                        .iter()
                        .enumerate()
                        .map(|(i, h)| {
                            let uri = static_uris.as_ref().and_then(|u| u.get(i).cloned());
                            let w = weights.get(i).copied().unwrap_or(1);
                            Arc::new(HostSlot::with_weight(h.clone(), uri, w))
                        })
                        .collect();
                    Arc::new(HostHealthPool::with_strategy(
                        slots,
                        cfg.lb_strategy,
                        cfg.health_check.clone(),
                        cfg.outlier_detection.clone(),
                    ))
                },
            );
            let cluster_pool_id = cluster.filter(|h| h.cfg.health.enabled).map(|_| {
                cluster_health_pool_id(
                    &ep_id.0,
                    &ep_id.1,
                    &ep_id.2,
                    backend_idx,
                    &hosts,
                    cfg.discovery.as_ref(),
                )
            });
            (Some(pool), cluster_pool_id)
        } else {
            (None, None)
        };

        let (circuit_breaker, cluster_cb_id) = match cfg.circuit_breaker.as_ref() {
            Some(cb_cfg) => {
                let cb_id = (ep_id.clone(), backend_idx);
                let fp = CircuitBreakerFingerprint::from_backend(&hosts, cfg, cb_cfg);
                let cluster_cb_id = cluster.filter(|h| h.cfg.circuit_breaker.enabled).map(|_| {
                    let idx_bytes = (backend_idx as u64).to_be_bytes();
                    let fp_debug = format!("{fp:?}");
                    crate::cluster::id_hash_with_hosts(
                        &ep_id.0,
                        &[
                            ep_id.1.as_bytes(),
                            ep_id.2.as_bytes(),
                            &idx_bytes,
                            fp_debug.as_bytes(),
                        ],
                    )
                });
                let cb = reuse_or_init_fingerprinted(
                    cb_id,
                    fp,
                    prev_state.map(|p| &p.circuit_breakers),
                    prev_state.is_some(),
                    &mut next_state.circuit_breakers,
                    resets,
                    || format!("endpoint {ep_metrics_key} backend[{backend_idx}] circuit_breaker"),
                    || Arc::new(CircuitBreaker::from_config(cb_cfg)),
                );
                (Some(cb), cluster_cb_id)
            }
            None => (None, None),
        };

        let retry_budget = cfg.retry_budget.as_ref().map(|rb_cfg| {
            reuse_or_init_fingerprinted(
                (ep_id.clone(), backend_idx),
                rb_cfg.clone(),
                prev_state.map(|p| &p.retry_budgets),
                prev_state.is_some(),
                &mut next_state.retry_budgets,
                resets,
                || format!("endpoint {ep_metrics_key} backend[{backend_idx}] retry_budget"),
                || Arc::new(RetryBudget::from_config(rb_cfg)),
            )
        });

        Ok(Self {
            hosts,
            weighted_schedule,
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
            add_headers,
            remove_request_headers,
            on_error: cfg.on_error,
            fallback: cfg.fallback.clone(),
            retries: cfg.retries,
            retry_backoff: cfg.retry_backoff,
            retry_non_idempotent: cfg.retry_non_idempotent,
            retry_on_status: cfg.retry_on_status.clone(),
            retry_budget,
            circuit_breaker,
            http2_only: cfg.http2_only,
            client,
            ws_client,
            host_override,
            health_pool,
            discovery: cfg.discovery.clone(),
            cluster_health_pool_id,
            cluster_cb_id,
            metrics: registry.register_backend_slot(ep_metrics_key, backend_slot),
        })
    }

    /// Returns `true` if this backend currently has at least one healthy, non-ejected host.
    #[inline]
    pub fn has_available_host(&self) -> bool {
        if let Some(pool) = &self.health_pool {
            pool.has_available_host()
        } else {
            !self.hosts.is_empty()
        }
    }

    /// Returns `true` when this backend's circuit breaker is actively blocking new requests
    /// (open cooldown not yet elapsed or half-open probe already in flight).
    #[inline]
    pub fn is_circuit_open(&self) -> bool {
        self.circuit_breaker
            .as_ref()
            .is_some_and(|cb| cb.is_open_blocking())
    }

    /// Lock-free round-robin / weighted starting cursor.
    #[inline]
    pub fn next_host_index(&self) -> usize {
        if let Some(pool) = &self.health_pool {
            return pool.next_cursor();
        }
        if self.hosts.len() <= 1 {
            return 0;
        }
        self.rr_counter.fetch_add(1, Ordering::Relaxed)
    }

    /// Pick host index for `(start_cursor, attempt)`:
    /// - `attempt == 0`: O(1) uniform modulo when weights are equal, or smooth weighted lookup.
    /// - `attempt > 0`: steps round-robin away from the failed primary host for failover.
    #[inline]
    pub fn host_index_for_attempt(&self, start_cursor: usize, attempt: u32) -> usize {
        let len = self.hosts.len();
        if len <= 1 {
            return 0;
        }
        let primary = match &self.weighted_schedule {
            None => start_cursor % len,
            Some(sched) => sched.pick(start_cursor, len),
        };
        if attempt == 0 {
            primary
        } else {
            (primary + attempt as usize) % len
        }
    }

    /// Resolve the upstream `http::Uri`, optional `HostSlot` (when health/outlier/discovery/least_connections
    /// is active), and optional `HostInFlightGuard` (only allocated when `lb_strategy == LeastConnections`).
    /// Uses pre-parsed `Uri` clone (zero String alloc / parse) when `url_pattern` has no path params
    /// and no extra query string is attached.
    #[inline]
    pub fn resolve_uri_with_slot(
        &self,
        start_idx: usize,
        attempt: u32,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
        avoid_slot: Option<&HostSlot>,
    ) -> Result<ResolvedTarget, ResolveUriError> {
        if self.health_pool.is_none() {
            if self.hosts.is_empty() {
                return Err(ResolveUriError::NoAvailableHosts);
            }
            let idx = self.host_index_for_attempt(start_idx, attempt);
            let non_empty_query = extra_query.filter(|q| !q.is_empty());
            if non_empty_query.is_none() {
                if let Some(uris) = &self.static_uris {
                    let uri = uris.get(idx).ok_or(ResolveUriError::NoAvailableHosts)?;
                    return Ok((uri.clone(), None, None));
                }
            }
            let host = self
                .hosts
                .get(idx)
                .ok_or(ResolveUriError::NoAvailableHosts)?;
            let uri = self.build_uri_for_host(host, incoming_path, params, non_empty_query)?;
            return Ok((uri, None, None));
        }

        self.resolve_uri_from_pool(
            start_idx,
            attempt,
            incoming_path,
            params,
            extra_query,
            avoid_slot,
        )
    }

    /// Resolve the upstream URI for a sticky-cookie route, returning `(ResolvedTarget, Option<host_idx>)`.
    /// - On `attempt == 0` with `pinned_idx == Some(p)`, routes directly to host `p` (honoring
    ///   health/outlier availability when `health_pool` is active, falling back to `start_idx` LB).
    /// - On `attempt > 0` without `health_pool`, steps round-robin away from `pinned_idx` so
    ///   retries never land back on the dead pinned host.
    #[cfg(feature = "pangolin")]
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_uri_for_sticky(
        &self,
        pinned_idx: Option<usize>,
        start_idx: usize,
        attempt: u32,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
        avoid_slot: Option<&HostSlot>,
    ) -> Result<(ResolvedTarget, Option<usize>), ResolveUriError> {
        let non_empty_query = extra_query.filter(|q| !q.is_empty());
        if let Some(pool) = &self.health_pool {
            if attempt == 0 {
                if let Some(p) = pinned_idx {
                    if let Some(target_host) = self.hosts.get(p) {
                        let snap = pool.hosts.load();
                        let now_ms = pool.now_ms();
                        if let Some(slot) = snap
                            .iter()
                            .find(|s| s.host == *target_host && s.is_available(now_ms))
                        {
                            let guard = pool.tracks_in_flight().then(|| slot.acquire_in_flight());
                            let uri = if non_empty_query.is_none() {
                                if let Some(u) = &slot.static_uri {
                                    u.clone()
                                } else {
                                    self.build_uri_for_host(
                                        &slot.host,
                                        incoming_path,
                                        params,
                                        None,
                                    )?
                                }
                            } else {
                                self.build_uri_for_host(
                                    &slot.host,
                                    incoming_path,
                                    params,
                                    non_empty_query,
                                )?
                            };
                            return Ok(((uri, Some(Arc::clone(slot)), guard), Some(p)));
                        }
                    }
                }
            }
            let resolved = self.resolve_uri_from_pool(
                start_idx,
                attempt,
                incoming_path,
                params,
                extra_query,
                avoid_slot,
            )?;
            let selected_idx = resolved
                .1
                .as_deref()
                .and_then(|s| self.hosts.iter().position(|h| h == &s.host));
            return Ok((resolved, selected_idx));
        }

        let len = self.hosts.len();
        let idx = if len <= 1 {
            0
        } else if let Some(p) = pinned_idx.filter(|&p| p < len) {
            if attempt == 0 {
                p
            } else {
                (p + attempt as usize) % len
            }
        } else {
            self.host_index_for_attempt(start_idx, attempt)
        };
        if self.hosts.is_empty() {
            return Err(ResolveUriError::NoAvailableHosts);
        }
        if non_empty_query.is_none() {
            if let Some(uris) = &self.static_uris {
                let uri = uris.get(idx).ok_or(ResolveUriError::NoAvailableHosts)?;
                return Ok(((uri.clone(), None, None), Some(idx)));
            }
        }
        let host = self
            .hosts
            .get(idx)
            .ok_or(ResolveUriError::NoAvailableHosts)?;
        let uri = self.build_uri_for_host(host, incoming_path, params, non_empty_query)?;
        Ok(((uri, None, None), Some(idx)))
    }

    /// Assemble and parse the full upstream `Uri` via a stack `SmallStr<256>` (single allocation
    /// and single parse; zero-copy `Uri::try_from(String)` on spill). Rejects non-`'/'` passthrough
    /// paths to prevent authority injection.
    #[inline]
    fn build_uri_for_host(
        &self,
        base_host: &str,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
    ) -> Result<Uri, ResolveUriError> {
        if self.url_template.segments.is_none() && !incoming_path.starts_with('/') {
            return Err(ResolveUriError::InvalidUri(
                http::uri::PathAndQuery::try_from("").unwrap_err(),
            ));
        }
        let mut buf = SmallStr::<256>::new();
        buf.push_str(base_host);
        self.url_template
            .render_path_and_query_into(incoming_path, params, extra_query, &mut buf);
        buf.into_uri().map_err(ResolveUriError::InvalidUri)
    }

    #[inline(never)]
    fn resolve_uri_from_pool(
        &self,
        start_idx: usize,
        attempt: u32,
        incoming_path: &str,
        params: &[(&str, &str)],
        extra_query: Option<&str>,
        avoid_slot: Option<&HostSlot>,
    ) -> Result<ResolvedTarget, ResolveUriError> {
        let pool = self.health_pool.as_ref().unwrap();
        let Some(slot) = pool.select_host_avoiding(start_idx, attempt, avoid_slot) else {
            return Err(ResolveUriError::NoAvailableHosts);
        };
        let guard = if pool.tracks_in_flight() {
            Some(slot.acquire_in_flight())
        } else {
            None
        };
        let non_empty_query = extra_query.filter(|q| !q.is_empty());
        if non_empty_query.is_none() {
            if let Some(uri) = &slot.static_uri {
                return Ok((uri.clone(), Some(slot), guard));
            }
        }
        let uri = self.build_uri_for_host(&slot.host, incoming_path, params, non_empty_query)?;
        Ok((uri, Some(slot), guard))
    }

    /// Returns `true` if `name` is configured to be stripped from incoming client headers for this backend.
    #[inline]
    pub fn removes_request_header(&self, name: &HeaderName) -> bool {
        !self.remove_request_headers.is_empty()
            && self.remove_request_headers.iter().any(|h| h == name)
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

    /// Whether an upstream HTTP status code is eligible for retry on this backend.
    /// Defaults to 5xx excluding non-transient `501 Not Implemented` and `505 HTTP Version Not Supported`.
    #[inline]
    pub fn should_retry_status(&self, status: StatusCode) -> bool {
        if self.retry_on_status.is_empty() {
            status.is_server_error()
                && status != StatusCode::NOT_IMPLEMENTED
                && status != StatusCode::HTTP_VERSION_NOT_SUPPORTED
        } else {
            self.retry_on_status.contains(&status.as_u16())
        }
    }
}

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

/// Pre-compiled per-endpoint HTTP redirect action (Gateway API `RequestRedirect` compatible).
#[derive(Debug, Clone)]
pub struct CompiledRedirect {
    pub status: StatusCode,
    pub scheme: Option<String>,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
    /// Pre-normalized `replace_prefix` pair `(exact_when_no_suffix, trimmed_when_suffix)`
    /// kept private so the normalized representation cannot desync from configuration.
    replace_prefix: Option<(String, String)>,
    /// Normalized matched prefix (preserves explicit trailing `/` on non-root prefixes so
    /// Gateway API `ReplacePrefixMatch` honors `/v1/` vs `/v1` segment semantics).
    pub matched_prefix: String,
}

impl CompiledRedirect {
    fn compile(cfg: &RedirectConfig, route_path: &str) -> Result<Self, ConfigError> {
        let status = StatusCode::from_u16(cfg.status_code).map_err(|_| {
            ConfigError::Compile(format!("invalid redirect status_code {}", cfg.status_code))
        })?;
        let hostname = match &cfg.hostname {
            Some(h) => Some(normalize_route_host(h).map_err(|msg| {
                ConfigError::Compile(format!("invalid redirect hostname '{h}': {msg}"))
            })?),
            None => None,
        };
        let matched_prefix = normalize_matched_prefix(route_path);
        let replace_prefix = cfg.replace_prefix.as_deref().map(|rp| {
            let exact = if rp.chars().all(|c| c == '/') {
                "/".to_string()
            } else {
                rp.to_string()
            };
            let trimmed = normalize_k8s_prefix(rp);
            (exact, trimmed)
        });
        Ok(Self {
            status,
            scheme: cfg.scheme.as_deref().map(|s| s.to_ascii_lowercase()),
            hostname,
            port: cfg.port,
            path: cfg.path.clone(),
            replace_prefix,
            matched_prefix,
        })
    }

    /// Returns `true` when this redirect only enforces a scheme (and optional port) and the
    /// incoming request already uses the exact target scheme and effective port with no host or
    /// path change (prevents `https -> https` and `https:8443 -> https:8443` self-redirect loops,
    /// while preserving explicit port redirects like `https://host:8443 -> https://host:443`).
    pub fn is_scheme_only_self_redirect(
        &self,
        incoming_scheme: &str,
        incoming_host: Option<&str>,
    ) -> bool {
        if self.hostname.is_some() || self.path.is_some() || self.replace_prefix.is_some() {
            return false;
        }
        let Some(target_scheme) = self.scheme.as_deref() else {
            return false;
        };
        if !target_scheme.eq_ignore_ascii_case(incoming_scheme) {
            return false;
        }
        match self.port {
            None => true,
            Some(target_port) => {
                let default_port = if target_scheme.eq_ignore_ascii_case("https") {
                    443
                } else {
                    80
                };
                let incoming_port = incoming_host
                    .and_then(extract_host_port)
                    .unwrap_or(default_port);
                target_port == incoming_port
            }
        }
    }

    pub fn build_location(
        &self,
        incoming_scheme: &str,
        incoming_host: Option<&str>,
        req_path: &str,
        req_query: Option<&str>,
    ) -> Option<HeaderValue> {
        if !req_path.starts_with('/') {
            return None;
        }
        let validated_incoming = match incoming_host {
            Some(h) if crate::router::is_valid_request_host(h) => Some(h),
            Some(_) => return None,
            None => None,
        };

        let scheme = self.scheme.as_deref().unwrap_or(incoming_scheme);

        let raw_host = match self.hostname.as_deref() {
            Some(h) => h,
            None => strip_host_port(validated_incoming?)?,
        };

        let mut loc = SmallStr::<256>::new();
        loc.push_str(scheme);
        loc.push_str("://");
        loc.push_str(raw_host);
        let effective_port = self.port.or_else(|| {
            if scheme.eq_ignore_ascii_case(incoming_scheme) {
                validated_incoming.and_then(extract_host_port)
            } else {
                None
            }
        });
        if let Some(p) = effective_port {
            let is_default = (scheme.eq_ignore_ascii_case("https") && p == 443)
                || (scheme.eq_ignore_ascii_case("http") && p == 80);
            if !is_default {
                use std::fmt::Write as _;
                let _ = write!(loc, ":{p}");
            }
        }
        if let Some(full) = &self.path {
            loc.push_str(full);
        } else if let Some((rep_exact, rep_trimmed)) = &self.replace_prefix {
            write_replace_prefix(
                &mut loc,
                req_path,
                &self.matched_prefix,
                rep_exact,
                rep_trimmed,
            );
        } else {
            loc.push_str(req_path);
        }
        if let Some(q) = req_query {
            loc.push_char('?');
            loc.push_str(q);
        }
        HeaderValue::from_str(loc.as_str()).ok()
    }
}

/// Pre-compiled server-wide HTTP -> HTTPS redirect policy.
#[derive(Debug, Clone)]
pub struct CompiledHttpsRedirect {
    pub status: StatusCode,
    pub port: Option<u16>,
    pub exclude_paths: Vec<String>,
}

impl CompiledHttpsRedirect {
    fn compile(cfg: &HttpsRedirectConfig) -> Result<Self, ConfigError> {
        let status = StatusCode::from_u16(cfg.status_code).map_err(|_| {
            ConfigError::Compile(format!(
                "invalid server.https_redirect.status_code {}",
                cfg.status_code
            ))
        })?;
        Ok(Self {
            status,
            port: cfg.port,
            exclude_paths: cfg.exclude_paths.clone(),
        })
    }

    #[inline]
    pub fn should_redirect(&self, path: &str) -> bool {
        !self.exclude_paths.iter().any(|prefix| {
            if prefix == "/" {
                true
            } else if prefix.ends_with('/') {
                path.starts_with(prefix.as_str())
            } else {
                path == prefix.as_str()
                    || (path.starts_with(prefix.as_str())
                        && path.as_bytes().get(prefix.len()) == Some(&b'/'))
            }
        })
    }

    pub fn build_location(
        &self,
        incoming_host: &str,
        req_path: &str,
        req_query: Option<&str>,
    ) -> Option<HeaderValue> {
        if !req_path.starts_with('/') || !crate::router::is_valid_request_host(incoming_host) {
            return None;
        }
        let host = strip_host_port(incoming_host)?;
        let mut loc = SmallStr::<256>::new();
        loc.push_str("https://");
        loc.push_str(host);
        if let Some(p) = self.port {
            if p != 443 {
                use std::fmt::Write as _;
                let _ = write!(loc, ":{p}");
            }
        }
        loc.push_str(req_path);
        if let Some(q) = req_query {
            loc.push_char('?');
            loc.push_str(q);
        }
        HeaderValue::from_str(loc.as_str()).ok()
    }
}

pub(crate) fn normalize_k8s_prefix(raw: &str) -> String {
    if raw.len() > 1 {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        raw.to_string()
    }
}

fn strip_host_port(raw: &str) -> Option<&str> {
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with('[') {
        let close = raw.find(']')?;
        return Some(&raw[..=close]);
    }
    let host = match raw.split_once(':') {
        Some((h, _)) => h,
        None => raw,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn extract_host_port(raw: &str) -> Option<u16> {
    if raw.starts_with('[') {
        let close = raw.find(']')?;
        let rest = &raw[close + 1..];
        rest.strip_prefix(':')?.parse::<u16>().ok()
    } else {
        raw.split_once(':')?.1.parse::<u16>().ok()
    }
}

#[inline]
fn normalize_matched_prefix(raw: &str) -> String {
    if raw.is_empty() || raw.chars().all(|c| c == '/') {
        "/".to_string()
    } else {
        raw.to_string()
    }
}

#[inline]
fn write_replace_prefix<S: StrSink>(
    out: &mut S,
    req_path: &str,
    matched_prefix: &str,
    rep_exact: &str,
    rep_trimmed: &str,
) {
    let suffix = if matched_prefix == "/" {
        if req_path == "/" {
            ""
        } else {
            req_path
        }
    } else if matched_prefix.ends_with('/') {
        if let Some(rest) = req_path.strip_prefix(matched_prefix) {
            rest
        } else if req_path == matched_prefix.trim_end_matches('/') {
            ""
        } else {
            out.push_str(req_path);
            return;
        }
    } else if let Some(rest) = req_path.strip_prefix(matched_prefix) {
        if rest.is_empty() || rest.starts_with('/') {
            rest
        } else {
            out.push_str(req_path);
            return;
        }
    } else {
        out.push_str(req_path);
        return;
    };
    if suffix.is_empty() {
        out.push_str(rep_exact);
        return;
    }
    if rep_trimmed == "/" {
        if !suffix.starts_with('/') {
            out.push_char('/');
        }
        out.push_str(suffix);
    } else {
        out.push_str(rep_trimmed);
        if !suffix.starts_with('/') {
            out.push_char('/');
        }
        out.push_str(suffix);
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

/// Ordered Traefik/Pangolin path rewrite operation evaluated in exact middleware chain order.
#[cfg(feature = "pangolin")]
#[derive(Debug, Clone)]
pub enum CompiledPathOp {
    StripPrefix(Vec<String>),
    StripPrefixRegex(Vec<crate::pangolin::regex::SimpleRegex>),
    AddPrefix(String),
    ReplacePath(String),
    ReplacePathRegex {
        regex: crate::pangolin::regex::SimpleRegex,
        replacement: String,
    },
}

/// `SameSite` attribute for Traefik/Pangolin sticky session cookies.
#[cfg(feature = "pangolin")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieSameSite {
    None,
    Lax,
    Strict,
}

/// Pre-compiled cookie-based sticky session config (`loadBalancer.sticky.cookie`) with precomputed
/// host hashes so no SHA-256 work occurs per request.
#[cfg(feature = "pangolin")]
#[derive(Debug, Clone)]
pub struct CompiledStickyCookie {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<CookieSameSite>,
    pub max_age: Option<i64>,
    pub path: String,
    pub domain: Option<String>,
    /// `(host_url, 16-char sha256 hex hash)` aligned 1:1 with `backend.hosts`.
    pub host_hashes: Vec<(String, String)>,
}

#[cfg(feature = "pangolin")]
impl CompiledStickyCookie {
    #[allow(clippy::too_many_arguments)]
    pub fn compile(
        name: String,
        secure: bool,
        http_only: bool,
        same_site: Option<CookieSameSite>,
        max_age: Option<i64>,
        path: String,
        domain: Option<String>,
        hosts: &[String],
    ) -> Self {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;

        let host_hashes = hosts
            .iter()
            .map(|h| {
                let digest = Sha256::digest(h.as_bytes());
                let mut hex = String::with_capacity(16);
                for b in &digest[..8] {
                    let _ = write!(hex, "{b:02x}");
                }
                (h.clone(), hex)
            })
            .collect();
        Self {
            name,
            secure,
            http_only,
            same_site,
            max_age,
            path,
            domain,
            host_hashes,
        }
    }

    pub fn find_host_index_by_cookie(&self, cookie_val: &str) -> Option<usize> {
        self.host_hashes
            .iter()
            .position(|(_, hash)| hash == cookie_val)
    }

    pub fn build_set_cookie_for_index(&self, host_idx: usize) -> Option<HeaderValue> {
        use std::fmt::Write as _;

        let (_, hash) = self.host_hashes.get(host_idx)?;
        let mut val = format!("{}={hash}; Path={}", self.name, self.path);
        if let Some(ref domain) = self.domain {
            val.push_str("; Domain=");
            val.push_str(domain);
        }
        if let Some(max_age) = self.max_age {
            let _ = write!(val, "; Max-Age={max_age}");
        }
        if self.http_only {
            val.push_str("; HttpOnly");
        }
        if self.secure {
            val.push_str("; Secure");
        }
        if let Some(same_site) = self.same_site {
            val.push_str("; SameSite=");
            val.push_str(match same_site {
                CookieSameSite::None => "None",
                CookieSameSite::Lax => "Lax",
                CookieSameSite::Strict => "Strict",
            });
        }
        HeaderValue::from_str(&val).ok()
    }
}

#[cfg(feature = "pangolin")]
#[derive(Debug, Clone)]
pub struct CompiledRedirectRegex {
    pub regex: crate::pangolin::regex::SimpleRegex,
    pub replacement: String,
    pub status: StatusCode,
}

#[cfg(feature = "pangolin")]
impl CompiledRedirectRegex {
    /// Evaluate `redirectRegex` against the full incoming URL (`scheme://host[:port]/path[?query]`).
    /// Returns `Some((status, Location))` when matched, the target is a safe `http://`/`https://`
    /// or origin-relative single-slash URL, and the target differs from both `full_url` and
    /// `incoming_pq` (preventing self-redirect loops on relative replacements).
    pub fn evaluate(&self, full_url: &str, incoming_pq: &str) -> Option<(StatusCode, HeaderValue)> {
        let target = self.regex.replace_all(full_url, &self.replacement)?;
        if target.is_empty() || target == full_url || target == incoming_pq {
            return None;
        }
        // Reject CRLF/control/non-ASCII bytes to prevent HTTP response splitting.
        if target
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || !b.is_ascii())
        {
            return None;
        }
        // Allow only explicit `http://`/`https://` URLs or origin-relative single-slash paths
        // (reject protocol-relative `//evil.com`, backslash `/\evil.com`, and `javascript:`/`data:`).
        let is_safe_scheme = target.len() >= 7
            && (target[..7].eq_ignore_ascii_case("http://")
                || (target.len() >= 8 && target[..8].eq_ignore_ascii_case("https://")));
        let is_safe_relative =
            target.starts_with('/') && !target.starts_with("//") && !target.starts_with("/\\");
        if !is_safe_scheme && !is_safe_relative {
            return None;
        }
        let hv = HeaderValue::from_str(&target).ok()?;
        Some((self.status, hv))
    }
}

/// Optional Pangolin/Traefik per-endpoint extensions (boxed so non-Pangolin endpoints pay only 8 bytes).
#[cfg(feature = "pangolin")]
#[derive(Clone, Default)]
pub struct CompiledPangolinEndpoint {
    pub router_name: String,
    pub service_name: String,
    pub router_label: Arc<str>,
    pub service_label: Arc<str>,
    pub crowdsecs: Vec<Arc<crate::middleware::crowdsec::CompiledCrowdSec>>,
    pub geoblocks: Vec<Arc<crate::middleware::geoblock::CompiledGeoBlock>>,
    pub badgers: Vec<Arc<crate::middleware::badger::CompiledBadger>>,
    pub ip_allow_lists:
        Vec<Arc<crate::middleware::traefik_http::ip_allow_list::CompiledIpAllowList>>,
    pub basic_auths: Vec<Arc<crate::middleware::traefik_http::basic_auth::CompiledBasicAuth>>,
    pub digest_auths: Vec<Arc<crate::middleware::traefik_http::digest_auth::CompiledDigestAuth>>,
    pub forward_auths: Vec<Arc<crate::middleware::traefik_http::forward_auth::CompiledForwardAuth>>,
    pub in_flight_reqs: Vec<Arc<crate::middleware::traefik_http::in_flight::CompiledInFlightReq>>,
    pub errors: Vec<Arc<crate::middleware::traefik_http::errors::CompiledErrors>>,
    pub pass_tls_client_cert: Option<crate::middleware::traefik_http::CompiledPassTlsClientCert>,
    pub require_client_cert: bool,
    pub redirect_regexes: Vec<CompiledRedirectRegex>,
    pub path_ops: Vec<CompiledPathOp>,
    pub sticky_cookie: Option<CompiledStickyCookie>,
    pub noop_service: bool,
    pub max_response_body_bytes: Option<usize>,
    pub content_type_auto_detect: Option<bool>,
    pub rate_limit_ip_strategy: Option<crate::middleware::traefik_http::CompiledIpStrategy>,
    pub rate_limit_use_host: bool,
}

#[cfg(feature = "pangolin")]
impl CompiledPangolinEndpoint {
    /// Execute all configured path rewrite operations in exact Traefik middleware order,
    /// always normalizing empty or non-leading-slash outputs to start with `'/'`.
    pub fn apply_path_ops(&self, path: &str) -> Option<String> {
        self.apply_path_ops_with_options(path, false)
    }

    /// Same as `apply_path_ops`, aligning `StripPrefix` and `ReplacePathRegex` with `%2F`-decoded
    /// Traefik rule matching when `allow_encoded_slash` is enabled while preserving encoded
    /// slashes in the unstripped remainder of the path.
    pub fn apply_path_ops_with_options(
        &self,
        path: &str,
        allow_encoded_slash: bool,
    ) -> Option<String> {
        if self.path_ops.is_empty() {
            return None;
        }
        let mut cur = path.to_string();
        let mut changed = false;
        for op in &self.path_ops {
            match op {
                CompiledPathOp::StripPrefix(prefixes) => {
                    for prefix in prefixes {
                        if let Some(raw_len) =
                            match_strip_prefix_len(&cur, prefix, allow_encoded_slash)
                        {
                            let stripped = &cur[raw_len..];
                            cur = if stripped.is_empty() {
                                "/".to_string()
                            } else if stripped.starts_with('/') {
                                stripped.to_string()
                            } else if allow_encoded_slash
                                && stripped.len() >= 3
                                && stripped.as_bytes()[0] == b'%'
                                && stripped.as_bytes()[1] == b'2'
                                && matches!(stripped.as_bytes()[2], b'f' | b'F')
                            {
                                format!("/{}", &stripped[3..])
                            } else {
                                format!("/{stripped}")
                            };
                            changed = true;
                            break;
                        }
                    }
                }
                CompiledPathOp::StripPrefixRegex(regexes) => {
                    for re in regexes {
                        let raw_end = if allow_encoded_slash {
                            if let Some((decoded, byte_map)) = decode_encoded_slashes_with_map(&cur)
                            {
                                re.captures(&decoded)
                                    .and_then(|c| c.first().copied().flatten())
                                    .filter(|&(s, _)| s == 0)
                                    .and_then(|(_, e)| byte_map.get(e).copied())
                            } else {
                                re.captures(&cur)
                                    .and_then(|c| c.first().copied().flatten())
                                    .filter(|&(s, _)| s == 0)
                                    .map(|(_, e)| e)
                            }
                        } else {
                            re.captures(&cur)
                                .and_then(|c| c.first().copied().flatten())
                                .filter(|&(s, _)| s == 0)
                                .map(|(_, e)| e)
                        };
                        if let Some(end) = raw_end {
                            let stripped = &cur[end..];
                            cur = if stripped.is_empty() {
                                "/".to_string()
                            } else if stripped.starts_with('/') {
                                stripped.to_string()
                            } else if allow_encoded_slash
                                && stripped.len() >= 3
                                && stripped.as_bytes()[0] == b'%'
                                && stripped.as_bytes()[1] == b'2'
                                && matches!(stripped.as_bytes()[2], b'f' | b'F')
                            {
                                format!("/{}", &stripped[3..])
                            } else {
                                format!("/{stripped}")
                            };
                            changed = true;
                            break;
                        }
                    }
                }
                CompiledPathOp::AddPrefix(prefix) => {
                    let p = prefix.trim().trim_end_matches('/');
                    if !p.is_empty() {
                        let lead = if p.starts_with('/') { "" } else { "/" };
                        if cur == "/" {
                            cur = format!("{lead}{p}/");
                        } else if cur.starts_with('/') {
                            cur = format!("{lead}{p}{cur}");
                        } else {
                            cur = format!("{lead}{p}/{cur}");
                        }
                        changed = true;
                    }
                }
                CompiledPathOp::ReplacePath(new_path) => {
                    let trimmed = new_path.trim();
                    cur = if trimmed.is_empty() {
                        "/".to_string()
                    } else if trimmed.starts_with('/') {
                        trimmed.to_string()
                    } else {
                        format!("/{trimmed}")
                    };
                    changed = true;
                }
                CompiledPathOp::ReplacePathRegex { regex, replacement } => {
                    let replaced = if allow_encoded_slash {
                        if let Some((decoded, byte_map)) = decode_encoded_slashes_with_map(&cur) {
                            regex.replace_all_mapped(&decoded, &cur, &byte_map, replacement)
                        } else {
                            regex.replace_all(&cur, replacement)
                        }
                    } else {
                        regex.replace_all(&cur, replacement)
                    };
                    if let Some(replaced) = replaced {
                        cur = if replaced.is_empty() {
                            "/".to_string()
                        } else if replaced.starts_with('/') {
                            replaced
                        } else if allow_encoded_slash
                            && replaced.len() >= 3
                            && replaced.as_bytes()[0] == b'%'
                            && replaced.as_bytes()[1] == b'2'
                            && matches!(replaced.as_bytes()[2], b'f' | b'F')
                        {
                            format!("/{}", &replaced[3..])
                        } else {
                            format!("/{replaced}")
                        };
                        changed = true;
                    }
                }
            }
        }
        changed.then_some(cur)
    }
}

/// Match `prefix` against `path` at segment boundaries. When `allow_encoded_slash` is true,
/// `'/'` in `prefix` also matches `%2F`/`%2f` in `path`, returning the exact raw byte offset
/// to slice off so encoded slashes in the remainder are preserved untouched.
#[cfg(feature = "pangolin")]
fn match_strip_prefix_len(path: &str, prefix: &str, allow_encoded_slash: bool) -> Option<usize> {
    if !allow_encoded_slash || !path.contains('%') {
        if crate::pangolin::rule::matches_path_prefix(path, prefix) {
            return Some(prefix.trim_end_matches('/').len());
        }
        return None;
    }
    let clean_prefix = prefix.trim_end_matches('/');
    if clean_prefix.is_empty() {
        return path.starts_with('/').then_some(0);
    }
    let pb = path.as_bytes();
    let fb = clean_prefix.as_bytes();
    let mut pi = 0usize;
    let mut fi = 0usize;
    while fi < fb.len() {
        if pi >= pb.len() {
            return None;
        }
        if fb[fi] == b'/' {
            if pb[pi] == b'/' {
                pi += 1;
                fi += 1;
            } else if pb[pi] == b'%'
                && pi + 2 < pb.len()
                && pb[pi + 1] == b'2'
                && matches!(pb[pi + 2], b'f' | b'F')
            {
                pi += 3;
                fi += 1;
            } else {
                return None;
            }
        } else if pb[pi] == fb[fi] {
            pi += 1;
            fi += 1;
        } else {
            return None;
        }
    }
    let next_is_sep = pi < pb.len()
        && (pb[pi] == b'/'
            || (pb[pi] == b'%'
                && pi + 2 < pb.len()
                && pb[pi + 1] == b'2'
                && matches!(pb[pi + 2], b'f' | b'F')));
    if prefix.ends_with('/') {
        next_is_sep.then_some(pi)
    } else if pi == pb.len() || next_is_sep {
        Some(pi)
    } else {
        None
    }
}

#[cfg(feature = "pangolin")]
fn decode_encoded_slashes_with_map(path: &str) -> Option<(String, Vec<usize>)> {
    let bytes = path.as_bytes();
    if !bytes.contains(&b'%') {
        return None;
    }
    let mut i = 0usize;
    let mut out: Option<(String, Vec<usize>)> = None;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'2'
            && matches!(bytes[i + 2], b'f' | b'F')
        {
            let (buf, map) = out.get_or_insert_with(|| {
                let mut s = String::with_capacity(path.len());
                s.push_str(&path[..i]);
                let mut m = Vec::with_capacity(path.len() + 1);
                m.extend(0..i);
                (s, m)
            });
            map.push(i);
            buf.push('/');
            i += 3;
            continue;
        }
        if let Some((ref mut buf, ref mut map)) = out {
            let ch = path[i..].chars().next().unwrap();
            let clen = ch.len_utf8();
            for j in 0..clen {
                map.push(i + j);
            }
            buf.push(ch);
            i += clen;
        } else {
            i += 1;
        }
    }
    out.map(|(buf, mut map)| {
        map.push(path.len());
        (buf, map)
    })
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
    /// Exact HTTP header matchers (sorted by header name for deterministic equality checks).
    pub match_headers: Vec<CompiledHeaderMatch>,
    /// Exact URL query parameter matchers (sorted by parameter name for deterministic equality checks).
    pub match_query_params: Vec<CompiledQueryParamMatch>,
    /// Stable Prometheus label key (e.g. `"GET /v1/users"` or `"GET api.example.com/v1/users"`).
    pub metrics_key: String,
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
    pub remove_request_headers: Vec<HeaderName>,
    pub response_headers: Vec<(HeaderName, HeaderValue)>,
    pub set_response_headers: Vec<(HeaderName, HeaderValue)>,
    pub remove_response_headers: Vec<HeaderName>,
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
            for k in &self.remove_response_headers {
                headers.remove(k);
            }
        }
        if !self.set_response_headers.is_empty() {
            for (k, v) in &self.set_response_headers {
                headers.remove(k);
                let _ = headers.try_insert(k.clone(), v.clone());
            }
        }
        if !self.response_headers.is_empty() {
            for (k, v) in &self.response_headers {
                let _ = headers.try_append(k.clone(), v.clone());
            }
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
    request_headers: &'a HashMap<String, String>,
    remove_request_headers: &'a [String],
    response_headers: &'a HashMap<String, String>,
    set_response_headers: &'a HashMap<String, String>,
    remove_response_headers: &'a [String],
    cluster: Option<&'a Arc<ClusterHandle>>,
}

/// Canonical fingerprints for stateful components carried across SIGHUP reloads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RateLimitFingerprint {
    per_second_bits: u64,
    burst: Option<u32>,
    strategy: RateLimitStrategy,
    header: Option<String>,
    claim: Option<String>,
    overflow_multiplier: u32,
}

impl RateLimitFingerprint {
    fn from_cfg(cfg: &RateLimitConfig) -> Self {
        Self {
            per_second_bits: cfg.per_second.to_bits(),
            burst: cfg.burst,
            strategy: cfg.strategy,
            header: cfg.header.as_deref().map(|h| h.trim().to_ascii_lowercase()),
            claim: cfg.claim.as_deref().map(|c| c.trim().to_string()),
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
    scheme: Option<String>,
    port: Option<u16>,
    hostname: Option<String>,
    headers: Vec<(String, String)>,
    accept_2xx_3xx: bool,
    follow_redirects: bool,
}

impl HealthCheckFingerprint {
    fn from_cfg(cfg: &HealthCheckConfig) -> Self {
        let mut headers: Vec<(String, String)> = cfg
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        headers.sort();
        Self {
            path: cfg.path.clone(),
            interval: cfg.interval,
            timeout: cfg.timeout,
            healthy_threshold: cfg.healthy_threshold,
            unhealthy_threshold: cfg.unhealthy_threshold,
            expected_status: cfg.expected_status,
            scheme: cfg.scheme.as_deref().map(|s| s.to_ascii_lowercase()),
            port: cfg.port,
            hostname: cfg.hostname.clone(),
            headers,
            accept_2xx_3xx: cfg.accept_2xx_3xx,
            follow_redirects: cfg.follow_redirects,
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
    url_pattern: Option<String>,
    strip_prefix: Option<String>,
    add_prefix: Option<String>,
    replace_prefix: Option<(String, String)>,
    max_errors: u32,
    timeout: Duration,
}

impl CircuitBreakerFingerprint {
    fn from_backend(hosts: &[String], cfg: &BackendConfig, cb: &CircuitBreakerConfig) -> Self {
        Self {
            hosts: hosts.to_vec(),
            discovery: cfg.discovery.as_ref().map(DiscoveryFingerprint::from_cfg),
            url_pattern: cfg.url_pattern.clone(),
            strip_prefix: cfg.strip_prefix.clone(),
            add_prefix: cfg.add_prefix.clone(),
            replace_prefix: cfg.replace_prefix.clone(),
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
    ep_hosts: &[String],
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
    crate::cluster::id_hash_with_hosts(
        ep_hosts,
        &[
            ep_method.as_bytes(),
            ep_path.as_bytes(),
            &idx_bytes,
            identity_debug.as_bytes(),
        ],
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HealthPoolFingerprint {
    hosts: Vec<String>,
    weights: Vec<u32>,
    lb_strategy: LbStrategy,
    url_pattern: Option<String>,
    strip_prefix: Option<String>,
    add_prefix: Option<String>,
    replace_prefix: Option<(String, String)>,
    discovery: Option<DiscoveryFingerprint>,
    health_check: Option<HealthCheckFingerprint>,
    outlier_detection: Option<OutlierFingerprint>,
}

impl HealthPoolFingerprint {
    fn from_backend(hosts: &[String], weights: &[u32], cfg: &BackendConfig) -> Self {
        Self {
            hosts: hosts.to_vec(),
            weights: weights.to_vec(),
            lb_strategy: cfg.lb_strategy,
            url_pattern: cfg.url_pattern.clone(),
            strip_prefix: cfg.strip_prefix.clone(),
            add_prefix: cfg.add_prefix.clone(),
            replace_prefix: cfg.replace_prefix.clone(),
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
    hosts: Vec<String>,
    listener_protocol: Option<ListenerProtocol>,
    method: String,
    path_type: PathType,
    path: String,
    match_headers: Vec<(String, String)>,
    match_query_params: Vec<(String, String)>,
    output_encoding: OutputEncoding,
    cache_ttl: Duration,
    cache_stale_while_revalidate: Duration,
    cache_max_bytes: usize,
    input_headers: Vec<String>,
    input_query_strings: Vec<String>,
    request_headers: BTreeMap<String, String>,
    add_request_headers: BTreeMap<String, String>,
    extra_add_request_headers: Vec<(String, String)>,
    remove_request_headers: Vec<String>,
    response_headers: BTreeMap<String, String>,
    extra_response_headers: Vec<(String, String)>,
    set_response_headers: BTreeMap<String, String>,
    remove_response_headers: Vec<String>,
    compression: Option<(usize, bool, bool)>,
    auth_canonical: String,
    backends: Vec<BackendCacheFingerprint>,
    fallback_backends: Vec<BackendCacheFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BackendCacheFingerprint {
    hosts: Vec<(String, u32)>,
    lb_strategy: LbStrategy,
    discovery: Option<DiscoveryFingerprint>,
    url_pattern: Option<String>,
    strip_prefix: Option<String>,
    add_prefix: Option<String>,
    replace_prefix: Option<(String, String)>,
    method: Option<String>,
    group: Option<String>,
    target: Option<String>,
    is_collection: bool,
    allow: Vec<String>,
    deny: Vec<String>,
    mapping: BTreeMap<String, String>,
    extra_headers: BTreeMap<String, String>,
    remove_request_headers: Vec<String>,
    on_error: ErrorStrategy,
    fallback_json: Option<String>,
    http1_only: bool,
    http2_only: bool,
    tls: Option<BackendTlsConfig>,
    host_header: Option<String>,
    preserve_host: bool,
}

impl BackendCacheFingerprint {
    fn from_cfg(b: &BackendConfig) -> Self {
        let mut b_rem: Vec<String> = b
            .remove_request_headers
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        b_rem.sort();
        b_rem.dedup();
        Self {
            hosts: b
                .hosts
                .iter()
                .map(|h| (h.url().trim_end_matches('/').to_string(), h.weight()))
                .collect(),
            lb_strategy: b.lb_strategy,
            discovery: b.discovery.as_ref().map(DiscoveryFingerprint::from_cfg),
            url_pattern: b.url_pattern.clone(),
            strip_prefix: b.strip_prefix.clone(),
            add_prefix: b.add_prefix.clone(),
            replace_prefix: b.replace_prefix.clone(),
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
            remove_request_headers: b_rem,
            on_error: b.on_error,
            fallback_json: b
                .fallback
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok()),
            http1_only: b.http1_only,
            http2_only: b.http2_only,
            tls: b.tls.clone(),
            host_header: b.host_header.clone(),
            preserve_host: b.preserve_host,
        }
    }
}

impl EndpointCacheFingerprint {
    fn from_effective(
        hosts: &[String],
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

        let mut match_headers: Vec<(String, String)> = cfg
            .match_headers
            .iter()
            .map(|h| (h.name.to_ascii_lowercase(), h.value.clone()))
            .collect();
        match_headers.sort();

        let mut match_query_params: Vec<(String, String)> = cfg
            .match_query_params
            .iter()
            .map(|q| (q.name.clone(), q.value.clone()))
            .collect();
        match_query_params.sort();

        let request_headers = merge_lowercase_map(defaults.request_headers, &cfg.request_headers);
        let add_request_headers = merge_lowercase_map(&HashMap::new(), &cfg.add_request_headers);
        let extra_add_request_headers: Vec<(String, String)> = cfg
            .extra_add_request_headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        let remove_request_headers =
            merge_lowercase_list(defaults.remove_request_headers, &cfg.remove_request_headers);
        let response_headers =
            merge_lowercase_map(defaults.response_headers, &cfg.response_headers);
        let extra_response_headers: Vec<(String, String)> = cfg
            .extra_response_headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        let set_response_headers =
            merge_lowercase_map(defaults.set_response_headers, &cfg.set_response_headers);
        let remove_response_headers = merge_lowercase_list(
            defaults.remove_response_headers,
            &cfg.remove_response_headers,
        );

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
            .map(BackendCacheFingerprint::from_cfg)
            .collect();
        let fallback_backends = cfg
            .fallback_backends
            .iter()
            .map(BackendCacheFingerprint::from_cfg)
            .collect();

        let fp_path = if cfg.path_type == PathType::Prefix {
            normalize_k8s_prefix(&cfg.path)
        } else {
            cfg.path.clone()
        };

        Self {
            hosts: hosts.to_vec(),
            listener_protocol: cfg.listener_protocol,
            method: method.to_string(),
            path_type: cfg.path_type,
            path: fp_path,
            match_headers,
            match_query_params,
            output_encoding: cfg.output_encoding,
            cache_ttl,
            cache_stale_while_revalidate,
            cache_max_bytes,
            input_headers,
            input_query_strings,
            request_headers,
            add_request_headers,
            extra_add_request_headers,
            remove_request_headers,
            response_headers,
            extra_response_headers,
            set_response_headers,
            remove_response_headers,
            compression: effective_comp,
            auth_canonical,
            backends,
            fallback_backends,
        }
    }
}

fn canonical_auth_fingerprint(auth: Option<&AuthConfig>) -> String {
    use sha2::{Digest, Sha256};

    let Some(a) = auth else {
        return String::new();
    };
    let mut parts = Vec::new();
    if let Some(ak) = &a.api_key {
        let mut key_hashes: Vec<[u8; 32]> = ak
            .keys
            .iter()
            .map(|k| Sha256::digest(k.as_bytes()).into())
            .collect();
        key_hashes.sort();
        parts.push(format!(
            "ak:{}:{:x?}",
            ak.header.to_ascii_lowercase(),
            key_hashes
        ));
    }
    if let Some(j) = &a.jwt {
        let claims: BTreeMap<&String, &String> = j.propagate_claims.iter().collect();
        let secret_hash: Option<[u8; 32]> = j
            .secret
            .as_deref()
            .map(|s| Sha256::digest(s.as_bytes()).into());
        parts.push(format!(
            "jwt:{:x?}:{:?}:{}:{}:{:?}:{:?}:{:?}:{:?}",
            secret_hash,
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
    pub write_timeout: Duration,
    pub upstream_tcp_keepalive: Option<Duration>,
    pub upstream_http2_keep_alive_interval: Option<Duration>,
    pub upstream_http2_keep_alive_timeout: Duration,
}

impl PoolConfigFingerprint {
    pub fn from_server(cfg: &ServerConfig) -> Self {
        Self {
            pool_max_idle_per_host: cfg.pool_max_idle_per_host,
            pool_idle_timeout: cfg.pool_idle_timeout,
            tcp_nodelay: cfg.tcp_nodelay,
            connect_timeout: cfg.connect_timeout.unwrap_or(cfg.timeout),
            write_timeout: cfg.write_timeout,
            upstream_tcp_keepalive: cfg.upstream_tcp_keepalive.filter(|d| !d.is_zero()),
            upstream_http2_keep_alive_interval: cfg
                .upstream_http2_keep_alive_interval
                .filter(|d| !d.is_zero()),
            upstream_http2_keep_alive_timeout: cfg.upstream_http2_keep_alive_timeout,
        }
    }
}

fn file_stamp(path: Option<&str>) -> Option<(u64, u64, [u8; 32])> {
    use sha2::{Digest, Sha256};
    let p = path?;
    let meta = std::fs::metadata(p).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // Hash PEM contents (up to 4 MiB) so same-second equal-length rotations still trigger reload.
    // Wrap in `ZeroizingBytes` so private-key PEM bytes read for stamping are scrubbed on drop.
    let hash: [u8; 32] = if meta.len() <= crate::tls::MAX_TLS_FILE_BYTES as u64 {
        crate::tls::read_bounded_tls_file(p, "tls file stamp", crate::tls::MAX_TLS_FILE_BYTES)
            .ok()
            .map(|b| {
                let zb = crate::tls::ZeroizingBytes::new(b);
                Sha256::digest(&*zb).into()
            })
            .unwrap_or([0u8; 32])
    } else {
        [0u8; 32]
    };
    Some((mtime_ns, meta.len(), hash))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CustomTlsClientKey {
    pool: PoolConfigFingerprint,
    tls: BackendTlsConfig,
    proto_mode: UpstreamProtocolMode,
    file_stamps: [Option<(u64, u64, [u8; 32])>; 3],
    ca_files_stamps: Vec<Option<(u64, u64, [u8; 32])>>,
}

impl CustomTlsClientKey {
    fn new(
        server_cfg: &ServerConfig,
        tls: &BackendTlsConfig,
        proto_mode: UpstreamProtocolMode,
    ) -> Self {
        Self {
            pool: PoolConfigFingerprint::from_server(server_cfg),
            tls: tls.clone(),
            proto_mode,
            file_stamps: [
                file_stamp(tls.ca_file.as_deref()),
                file_stamp(tls.client_cert_file.as_deref()),
                file_stamp(tls.client_key_file.as_deref()),
            ],
            ca_files_stamps: tls
                .ca_files
                .iter()
                .map(|p| file_stamp(Some(p.as_str())))
                .collect(),
        }
    }
}

/// Registry of stateful components owned by a `CompiledGateway`, used to carry unchanged
/// runtime state over across `SIGHUP` configuration reloads. Never read on the hot path.
#[derive(Default)]
pub struct ReloadStateRegistry {
    global_rate_limit: Option<(RateLimitFingerprint, Arc<RateLimiter>)>,
    endpoint_rate_limits: HashMap<EndpointId, (RateLimitFingerprint, Arc<RateLimiter>)>,
    circuit_breakers:
        HashMap<(EndpointId, usize), (CircuitBreakerFingerprint, Arc<CircuitBreaker>)>,
    jwks_caches: HashMap<JwksCacheKey, Arc<JwksCache>>,
    introspection_caches: HashMap<IntrospectionCacheKey, Arc<IntrospectionCache>>,
    health_pools: HashMap<(EndpointId, usize), (HealthPoolFingerprint, Arc<HostHealthPool>)>,
    global_cache_budget: Option<(usize, Arc<GlobalCacheBudget>)>,
    response_caches: HashMap<EndpointId, (EndpointCacheFingerprint, Arc<ResponseCache>)>,
    retry_budgets: HashMap<(EndpointId, usize), (RetryBudgetConfig, Arc<RetryBudget>)>,
    custom_tls_clients: HashMap<CustomTlsClientKey, Arc<UpstreamClient>>,
}

fn insert_header_map(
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
    base_label: &str,
    override_label: &str,
) -> Result<HashMap<HeaderName, HeaderValue>, ConfigError> {
    let mut merged = HashMap::with_capacity(base.len() + override_map.len());
    insert_header_map(&mut merged, base, base_label)?;
    insert_header_map(&mut merged, override_map, override_label)?;
    Ok(merged)
}

fn extend_unique_header_names(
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
    label: &str,
) -> Result<Vec<HeaderName>, ConfigError> {
    let mut out = Vec::with_capacity(base.len() + extra.len());
    extend_unique_header_names(&mut out, base, label)?;
    extend_unique_header_names(&mut out, extra, label)?;
    Ok(out)
}

fn merge_lowercase_map(
    base: &HashMap<String, String>,
    override_map: &HashMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in base.iter().chain(override_map.iter()) {
        out.insert(k.to_ascii_lowercase(), v.clone());
    }
    out
}

fn merge_lowercase_list(base: &[String], extra: &[String]) -> Vec<String> {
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
/// a fresh instance and record a reload reset entry when `record_reset` is true.
#[allow(clippy::too_many_arguments)]
fn reuse_or_init_fingerprinted<K, F, V>(
    key: K,
    fp: F,
    prev_map: Option<&HashMap<K, (F, Arc<V>)>>,
    record_reset: bool,
    next_map: &mut HashMap<K, (F, Arc<V>)>,
    resets: &mut Vec<String>,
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
            if record_reset {
                resets.push(reset_label());
            }
            init()
        }
    };
    next_map.insert(key, (fp, Arc::clone(&val)));
    val
}

/// Carry over or deduplicate a keyed component across `next_map` and `prev_map`.
fn reuse_or_init_dedup<K, V>(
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

fn compile_auth_with_carryover(
    auth: &AuthConfig,
    prev_state: Option<&ReloadStateRegistry>,
    next_state: &mut ReloadStateRegistry,
    resets: &mut Vec<String>,
    cluster: Option<&Arc<ClusterHandle>>,
) -> Result<Arc<CompiledAuth>, ConfigError> {
    let jwks = auth.jwt.as_ref().and_then(|j| {
        j.jwks_url.as_deref().map(|url| {
            get_or_create_jwks_cache(url, j.jwks_refresh_interval, prev_state, next_state, resets)
        })
    });
    let intro = auth
        .introspection
        .as_ref()
        .map(|ic| get_or_create_introspection_cache(ic, prev_state, next_state, resets));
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
    #[allow(clippy::too_many_arguments)]
    fn compile(
        cfg: &EndpointConfig,
        defaults: &GlobalDefaults<'_>,
        registry: &Metrics,
        prev_state: Option<&ReloadStateRegistry>,
        next_state: &mut ReloadStateRegistry,
        resets: &mut Vec<String>,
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
        let ep_id: EndpointId = (hosts.clone(), method.clone(), ep_id_path);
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
                let limiter = reuse_or_init_fingerprinted(
                    ep_id.clone(),
                    fp,
                    prev_state.map(|p| &p.endpoint_rate_limits),
                    prev_state.is_some(),
                    &mut next_state.endpoint_rate_limits,
                    resets,
                    || format!("endpoint {metrics_key} rate_limit"),
                    || {
                        Arc::new(RateLimiter::from_config_with_overflow_counter(
                            rl,
                            registry.rate_limit_overflow_counter(),
                        ))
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
            Some(a) => Some(compile_auth_with_carryover(
                a,
                prev_state,
                next_state,
                resets,
                defaults.cluster,
            )?),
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
            "global request header",
            "endpoint request header",
        )?;

        // Merge global + endpoint remove_request_headers (deduplicated)
        let remove_request_headers = merge_header_names(
            defaults.remove_request_headers,
            &cfg.remove_request_headers,
            "remove_request_headers",
        )?;

        let mut add_request_headers: Vec<(HeaderName, HeaderValue)> =
            Vec::with_capacity(cfg.add_request_headers.len() + cfg.extra_add_request_headers.len());
        for (k, v) in cfg
            .add_request_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(
                cfg.extra_add_request_headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            )
        {
            let hn = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                ConfigError::Compile(format!("invalid add_request_headers '{k}': {e}"))
            })?;
            let hv = HeaderValue::from_str(v).map_err(|e| {
                ConfigError::Compile(format!("invalid add_request_headers value: {e}"))
            })?;
            add_request_headers.push((hn, hv));
        }

        // Merge global response_headers with endpoint response_headers (endpoint wins on same key, case-insensitive)
        let mut response_headers: Vec<(HeaderName, HeaderValue)> = merge_header_maps(
            defaults.response_headers,
            &cfg.response_headers,
            "global response header",
            "response header",
        )?
        .into_iter()
        .collect();
        for (k, v) in &cfg.extra_response_headers {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| ConfigError::Compile(format!("invalid response header '{k}': {e}")))?;
            let hv = HeaderValue::from_str(v).map_err(|e| {
                ConfigError::Compile(format!("invalid response header value for '{k}': {e}"))
            })?;
            response_headers.push((hn, hv));
        }

        // Merge global set_response_headers with endpoint set_response_headers (endpoint wins)
        let set_response_headers: Vec<(HeaderName, HeaderValue)> = merge_header_maps(
            defaults.set_response_headers,
            &cfg.set_response_headers,
            "global set_response_headers",
            "set_response_headers",
        )?
        .into_iter()
        .collect();

        // Merge global + endpoint remove_response_headers (deduplicated)
        let remove_response_headers = merge_header_names(
            defaults.remove_response_headers,
            &cfg.remove_response_headers,
            "remove_response_headers",
        )?;

        let mut backends = Vec::with_capacity(cfg.backends.len());
        for (b_idx, b) in cfg.backends.iter().enumerate() {
            backends.push(CompiledBackend::compile(
                b,
                ep_timeout,
                defaults.server,
                &ep_id,
                &metrics_key,
                crate::metrics::BackendSlot::Primary(b_idx),
                &merged_req_hdrs,
                &add_request_headers,
                &remove_request_headers,
                registry,
                prev_state,
                next_state,
                resets,
                defaults.cluster,
            )?);
        }

        let mut fallback_backends = Vec::with_capacity(cfg.fallback_backends.len());
        for (idx, fb_cfg) in cfg.fallback_backends.iter().enumerate() {
            fallback_backends.push(CompiledBackend::compile(
                fb_cfg,
                ep_timeout,
                defaults.server,
                &ep_id,
                &metrics_key,
                crate::metrics::BackendSlot::Fallback(idx),
                &merged_req_hdrs,
                &add_request_headers,
                &remove_request_headers,
                registry,
                prev_state,
                next_state,
                resets,
                defaults.cluster,
            )?);
        }

        let mut compile_mirror = |m: &super::MirrorConfig,
                                  slot: crate::metrics::BackendSlot|
         -> Result<Arc<CompiledMirror>, ConfigError> {
            if !m.percentage.is_finite() || !(0.0..=100.0).contains(&m.percentage) {
                return Err(ConfigError::Compile(format!(
                    "invalid mirror percentage {}",
                    m.percentage
                )));
            }
            let ppm = ((m.percentage * 10_000.0).round() as i64).clamp(0, 1_000_000) as u32;
            let backend = CompiledBackend::compile(
                &m.backend,
                ep_timeout,
                defaults.server,
                &ep_id,
                &metrics_key,
                slot,
                &merged_req_hdrs,
                &add_request_headers,
                &remove_request_headers,
                registry,
                prev_state,
                next_state,
                resets,
                defaults.cluster,
            )?;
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
                    .then(|| prev_state.map(|p| &p.response_caches))
                    .flatten();
                let cache = reuse_or_init_fingerprinted(
                    ep_id,
                    fp,
                    prev_caches,
                    prev_state.is_some(),
                    &mut next_state.response_caches,
                    resets,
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
            metrics,
            #[cfg(feature = "pangolin")]
            pangolin: None,
            catch_all_params,
        })
    }
}

#[cfg(feature = "pangolin")]
impl CompiledGateway {
    /// Attach compiled Pangolin per-endpoint extensions (Badger, regex path rewrites, sticky
    /// cookies, mTLS header pass-through, noop service) to each freshly compiled endpoint.
    pub fn attach_pangolin_extras(&mut self, extras: Vec<Option<CompiledPangolinEndpoint>>) {
        for (ep_arc, extra) in self.endpoints.iter_mut().zip(extras) {
            if let Some(p) = extra {
                if let Some(ep) = Arc::get_mut(ep_arc) {
                    ep.pangolin = Some(Box::new(p));
                }
            }
        }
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
                        Arc::new(RateLimiter::from_config_with_overflow_counter(
                            rl,
                            metrics.rate_limit_overflow_counter(),
                        ))
                    }
                };
                next_state.global_rate_limit = Some((fp, Arc::clone(&limiter)));
                Some(wrap_rate_limit(limiter, cluster, &[], "", None, rl))
            }
            _ => None,
        };

        let global_auth = match &cfg.auth {
            Some(a) if !a.disabled => Some(compile_auth_with_carryover(
                a,
                prev_state,
                &mut next_state,
                &mut resets,
                cluster,
            )?),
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
                prev_state,
                &mut next_state,
                &mut resets,
                false,
            )?));
        }

        let default_backend = match &cfg.default_backend {
            Some(backend_cfg) => {
                let synth_ep = EndpointConfig {
                    path: "/".to_string(),
                    path_type: PathType::Prefix,
                    method: "ANY".to_string(),
                    output_encoding: OutputEncoding::NoOp,
                    backends: vec![backend_cfg.clone()],
                    ..Default::default()
                };
                Some(Arc::new(CompiledEndpoint::compile(
                    &synth_ep,
                    &defaults,
                    metrics,
                    prev_state,
                    &mut next_state,
                    &mut resets,
                    true,
                )?))
            }
            None => None,
        };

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_health_pool_id_uses_host_identity_only() {
        let hosts_a = vec!["http://10.0.0.1:8080".into(), "http://10.0.0.2:8080".into()];
        let hosts_b = vec!["http://10.0.0.1:8080".into(), "http://10.0.0.3:8080".into()];

        let id_no_disc_1 = cluster_health_pool_id(&[], "GET", "/v1/data", 0, &hosts_a, None);
        let id_no_disc_2 = cluster_health_pool_id(&[], "GET", "/v1/data", 0, &hosts_a, None);
        assert_eq!(
            id_no_disc_1, id_no_disc_2,
            "identical host identity must produce identical cluster pool id"
        );

        let id_diff_hosts = cluster_health_pool_id(&[], "GET", "/v1/data", 0, &hosts_b, None);
        assert_ne!(
            id_no_disc_1, id_diff_hosts,
            "pools with different hosts must produce different cluster pool ids"
        );

        let ep_hosts_a = vec!["api.example.com".to_string()];
        let ep_hosts_b = vec!["admin.example.com".to_string()];
        assert_ne!(
            cluster_health_pool_id(&ep_hosts_a, "GET", "/v1/data", 0, &hosts_a, None),
            cluster_health_pool_id(&ep_hosts_b, "GET", "/v1/data", 0, &hosts_a, None),
            "same method/path on different endpoint hosts must get distinct cluster pool ids"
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

        let weights_a = vec![1u32; hosts_a.len()];
        assert_ne!(
            HealthPoolFingerprint::from_backend(&hosts_a, &weights_a, backend_hc),
            HealthPoolFingerprint::from_backend(&hosts_a, &weights_a, backend_od),
            "SIGHUP HealthPoolFingerprint must still distinguish health_check vs outlier_detection"
        );
        assert_eq!(
            cluster_health_pool_id(
                &[],
                "GET",
                "/v1/data",
                0,
                &hosts_a,
                backend_hc.discovery.as_ref()
            ),
            cluster_health_pool_id(
                &[],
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
            cluster_health_pool_id(&[], "GET", "/v1/data", 0, &[], Some(&disc1)),
            cluster_health_pool_id(&[], "GET", "/v1/data", 0, &[], Some(&disc2)),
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

#[cfg(test)]
mod retry_budget_tests {
    use super::*;

    #[test]
    fn retry_budget_ratio_advances_floor_not_additive() {
        let rb = RetryBudget::from_config(&RetryBudgetConfig {
            ratio: 0.2,
            min_retries_per_sec: 10,
        });
        // 50 primary requests deposit 50 * 200 = 10_000 millitokens (= 10 retries).
        // Because ratio withdrawals also advance the 10/s GCRA floor, effective cap is max(10, 10) = 10, not 20.
        for _ in 0..50 {
            rb.record_request();
        }
        let mut allowed = 0;
        for _ in 0..25 {
            if rb.try_acquire_retry() {
                allowed += 1;
            }
        }
        assert_eq!(
            allowed, 10,
            "expected max(ratio*N, min_retries_per_sec) = 10, got {allowed}"
        );
    }
}

#[cfg(test)]
mod hot_path_opt_tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn small_str_inline_boundary_utf8_and_heap_spill() {
        let mut s = SmallStr::<8>::new();
        s.push_str("1234567");
        s.push_char('8');
        assert!(matches!(s, SmallStr::Inline { len: 8, .. }));
        assert_eq!(s.as_str(), "12345678");

        // Next byte spills cleanly to Heap without dropping prefix
        s.push_char('9');
        assert!(matches!(s, SmallStr::Heap(_)));
        assert_eq!(s.as_str(), "123456789");

        // Multi-byte UTF-8 crossing inline boundary
        let mut u = SmallStr::<5>::new();
        u.push_str("abc");
        u.push_char('é'); // 2 bytes -> fits exactly at 5
        assert!(matches!(u, SmallStr::Inline { len: 5, .. }));
        assert_eq!(u.as_str(), "abcé");
        u.push_char('€'); // 3 bytes -> spills to Heap
        assert!(matches!(u, SmallStr::Heap(_)));
        assert_eq!(u.as_str(), "abcé€");

        // fmt::Write spill + into_uri (inline & heap)
        let mut w = SmallStr::<4>::new();
        write!(w, ":{}", 8443u16).unwrap();
        assert!(matches!(w, SmallStr::Heap(_)));
        assert_eq!(w.as_str(), ":8443");

        let mut u_inline = SmallStr::<64>::new();
        u_inline.push_str("http://127.0.0.1:8080/ok");
        assert!(matches!(u_inline, SmallStr::Inline { .. }));
        assert_eq!(u_inline.into_uri().unwrap(), "http://127.0.0.1:8080/ok");

        let mut u_heap = SmallStr::<16>::new();
        u_heap.push_str("http://127.0.0.1:8080/spilled");
        assert!(matches!(u_heap, SmallStr::Heap(_)));
        assert_eq!(u_heap.into_uri().unwrap(), "http://127.0.0.1:8080/spilled");
    }

    #[test]
    fn compiled_backend_fast_uri_assembly_and_ssrf_guard() {
        let yaml = r#"
endpoints:
  - path: /api
    path_type: prefix
    method: ANY
    backends:
      - hosts: ["http://127.0.0.1:8080/", "https://[::1]:8443/"]
        strip_prefix: /api
        add_prefix: /v2
  - path: /raw
    path_type: prefix
    method: ANY
    backends:
      - hosts: ["http://127.0.0.1:8080"]
  - path: /static
    method: GET
    backends:
      - hosts: ["http://127.0.0.1:8080"]
        url_pattern: "/items?fixed=1"
  - path: /users/{id}
    method: GET
    backends:
      - hosts: ["http://127.0.0.1:8080"]
        url_pattern: "/u/{id}"
  - path: /basepath
    path_type: prefix
    method: ANY
    backends:
      - hosts: ["http://127.0.0.1:8080/sub"]
  - path: /pooled
    path_type: prefix
    method: ANY
    backends:
      - hosts: ["http://127.0.0.1:8080"]
        lb_strategy: least_connections
"#;
        let cfg: GatewayConfig = serde_saphyr::from_str(yaml).unwrap();
        let metrics = Metrics::new();
        let compiled = CompiledGateway::compile(&cfg, &metrics).unwrap();

        // 0: prefix rewrite with trailing-slash trimmed hosts (inline SmallStr -> Uri)
        let b_rewrite = &compiled.endpoints[0].backends[0];
        let (u0, _, _) = b_rewrite
            .resolve_uri_with_slot(0, 0, "/api/orders", &[], Some("a=1"), None)
            .unwrap();
        assert_eq!(u0, "http://127.0.0.1:8080/v2/orders?a=1");
        let (u1, _, _) = b_rewrite
            .resolve_uri_with_slot(1, 0, "/api", &[], None, None)
            .unwrap();
        assert_eq!(u1, "https://[::1]:8443/v2");

        // 1: raw passthrough + SSRF guard rejecting non-'/' authority injection
        let b_raw = &compiled.endpoints[1].backends[0];
        let (u_raw, _, _) = b_raw
            .resolve_uri_with_slot(0, 0, "/raw/item", &[], None, None)
            .unwrap();
        assert_eq!(u_raw, "http://127.0.0.1:8080/raw/item");
        assert!(
            b_raw
                .resolve_uri_with_slot(0, 0, "@evil.com/pwn", &[], None, None)
                .is_err(),
            "non-slash path must be rejected instead of allowing authority injection"
        );

        // 2: static_uris with existing '?' + extra_query and empty Some("")
        let b_static = &compiled.endpoints[2].backends[0];
        let (u_s0, _, _) = b_static
            .resolve_uri_with_slot(0, 0, "/static", &[], Some(""), None)
            .unwrap();
        assert_eq!(u_s0, "http://127.0.0.1:8080/items?fixed=1");
        let (u_s1, _, _) = b_static
            .resolve_uri_with_slot(0, 0, "/static", &[], Some("page=2"), None)
            .unwrap();
        assert_eq!(u_s1, "http://127.0.0.1:8080/items?fixed=1&page=2");

        // 3: template params + >256B spill (zero-copy Uri::try_from(String))
        let b_tpl = &compiled.endpoints[3].backends[0];
        let long_id = "x".repeat(300);
        let (u_long, _, _) = b_tpl
            .resolve_uri_with_slot(0, 0, "/users/x", &[("id", long_id.as_str())], None, None)
            .unwrap();
        assert_eq!(
            u_long.to_string(),
            format!("http://127.0.0.1:8080/u/{long_id}")
        );

        // 4: host with base path preserves /sub
        let b_base = &compiled.endpoints[4].backends[0];
        let (u_base, _, _) = b_base
            .resolve_uri_with_slot(0, 0, "/basepath/ok", &[], None, None)
            .unwrap();
        assert_eq!(u_base, "http://127.0.0.1:8080/sub/basepath/ok");

        // 5: health_pool uses stack-buffered URI assembly + ignores empty Some("") query
        let b_pool = &compiled.endpoints[5].backends[0];
        let (u_pool, slot, guard) = b_pool
            .resolve_uri_with_slot(0, 0, "/pooled/x", &[], Some(""), None)
            .unwrap();
        assert_eq!(u_pool, "http://127.0.0.1:8080/pooled/x");
        assert!(slot.is_some());
        assert!(guard.is_some());
    }

    #[test]
    fn redirect_location_rejects_non_ascii_and_handles_spill_and_replace_prefix() {
        let cfg = RedirectConfig {
            status_code: 301,
            scheme: Some("https".into()),
            hostname: None,
            port: None,
            path: None,
            replace_prefix: Some("/v2/".into()),
        };
        let redir = CompiledRedirect::compile(&cfg, "/v1/").unwrap();
        assert_eq!(
            redir
                .build_location("http", Some("example.com"), "/v1", None)
                .unwrap(),
            "https://example.com/v2/"
        );
        assert_eq!(
            redir
                .build_location("http", Some("example.com"), "/v1/items", Some("a=1"))
                .unwrap(),
            "https://example.com/v2/items?a=1"
        );
        // RFC 3986 / RFC 9110: raw non-ASCII bytes in path or query MUST be rejected
        assert!(redir
            .build_location("http", Some("example.com"), "/v1/café", None)
            .is_none());
        assert!(redir
            .build_location("http", Some("example.com"), "/v1/ok", Some("q=é"))
            .is_none());

        // >256B Location spill
        let long_path = format!("/v1/{}", "a".repeat(300));
        let loc = redir
            .build_location("http", Some("example.com"), &long_path, None)
            .unwrap();
        assert_eq!(
            loc.to_str().unwrap(),
            format!("https://example.com/v2/{}", "a".repeat(300))
        );

        // replace_prefix all slashes normalizes to "/"
        let slash_redir = CompiledRedirect::compile(
            &RedirectConfig {
                status_code: 302,
                scheme: None,
                hostname: Some("new.example.com".into()),
                port: Some(8443),
                path: None,
                replace_prefix: Some("///".into()),
            },
            "/old",
        )
        .unwrap();
        assert_eq!(
            slash_redir
                .build_location("https", None, "/old", None)
                .unwrap(),
            "https://new.example.com:8443/"
        );
        assert_eq!(
            slash_redir
                .build_location("https", None, "/old/sub", None)
                .unwrap(),
            "https://new.example.com:8443/sub"
        );

        // CompiledHttpsRedirect rejects non-ASCII and handles >256B spill
        let https_redir = CompiledHttpsRedirect::compile(&HttpsRedirectConfig {
            enabled: true,
            status_code: 308,
            port: Some(8443),
            exclude_paths: vec![],
        })
        .unwrap();
        assert!(https_redir
            .build_location("example.com", "/café", None)
            .is_none());
        assert!(https_redir
            .build_location("example.com", "/ok", Some("q=é"))
            .is_none());
        assert_eq!(
            https_redir
                .build_location("example.com:8080", &long_path, None)
                .unwrap()
                .to_str()
                .unwrap(),
            format!("https://example.com:8443{long_path}")
        );
    }

    #[test]
    fn validate_request_path_and_needs_path_validation_edge_cases() {
        for ok in [
            "/",
            "/api/v1/users",
            "/...",
            "/.well-known/acme-challenge/abc",
            "/%2",
            "/café/ok",
        ] {
            assert!(validate_request_path(ok).is_ok(), "expected ok for {ok}");
        }
        for bad in [
            "",
            "relative",
            "//",
            "/a//b",
            "/.",
            "/..",
            "/./a",
            "/a/../b",
            "/..;x",
            "/.;x",
            "/%2e",
            "/%2E%2e",
            "/%2e%2e%3bx",
            "/a/%2f/b",
            "/a\\b",
            "/a\0b",
        ] {
            assert!(
                validate_request_path(bad).is_err(),
                "expected err for {bad}"
            );
        }

        let yaml = r#"
endpoints:
  - path: /exact-safe
    path_type: exact
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
  - path: /exact//unsafe
    path_type: exact
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
  - path: /prefix
    path_type: prefix
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
  - path: /tpl/{id}
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
"#;
        let cfg: GatewayConfig = serde_saphyr::from_str(yaml).unwrap();
        let metrics = Metrics::new();
        let compiled = CompiledGateway::compile(&cfg, &metrics).unwrap();
        assert!(!compiled.endpoints[0].needs_path_validation);
        assert!(compiled.endpoints[1].needs_path_validation);
        assert!(compiled.endpoints[2].needs_path_validation);
        assert!(!compiled.endpoints[3].needs_path_validation);
    }

    #[test]
    fn compiled_gateway_any_access_log_tracks_per_endpoint_override() {
        let yaml_off = r#"
server:
  access_log: false
endpoints:
  - path: /a
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
"#;
        let cfg_off: GatewayConfig = serde_saphyr::from_str(yaml_off).unwrap();
        let metrics = Metrics::new();
        let compiled_off = CompiledGateway::compile(&cfg_off, &metrics).unwrap();
        assert!(!compiled_off.any_access_log);

        let yaml_ep = r#"
server:
  access_log: false
endpoints:
  - path: /a
    method: GET
    access_log: true
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
"#;
        let cfg_ep: GatewayConfig = serde_saphyr::from_str(yaml_ep).unwrap();
        let compiled_ep = CompiledGateway::compile(&cfg_ep, &metrics).unwrap();
        assert!(compiled_ep.any_access_log);
    }

    #[test]
    fn url_template_percent_encodes_non_ascii_utf8_params() {
        let mut p = String::new();
        append_encoded_path_param(&mut p, "café");
        assert_eq!(p, "caf%C3%A9");

        let mut q = String::new();
        append_encoded_query_param(&mut q, "café&x=1");
        assert_eq!(q, "caf%C3%A9%26x%3D1");
    }

    #[test]
    fn url_template_replace_prefix_matches_gateway_api_semantics() {
        // 1. PathPrefix "/" with ReplacePrefixMatch "/v2": "/" -> "/v2", "/foo" -> "/v2/foo"
        let root_tpl = CompiledUrlTemplate::compile_with_rewrites_and_replace_prefix(
            None,
            None,
            None,
            Some(("/", "/v2")),
        );
        assert_eq!(
            root_tpl.render_with_path("http://up", "/", &[], None),
            "http://up/v2"
        );
        assert_eq!(
            root_tpl.render_with_path("http://up", "/foo", &[], Some("a=1")),
            "http://up/v2/foo?a=1"
        );

        // 2. PathPrefix "/v1" with ReplacePrefixMatch "/v2/": "/v1" -> "/v2/", "/v1/bar" -> "/v2/bar"
        let trail_tpl = CompiledUrlTemplate::compile_with_rewrites_and_replace_prefix(
            None,
            None,
            None,
            Some(("/v1", "/v2/")),
        );
        assert_eq!(
            trail_tpl.render_with_path("http://up", "/v1", &[], None),
            "http://up/v2/"
        );
        assert_eq!(
            trail_tpl.render_with_path("http://up", "/v1/bar", &[], None),
            "http://up/v2/bar"
        );
        // Non-matching or non-segment-boundary paths must be left untouched.
        assert_eq!(
            trail_tpl.render_with_path("http://up", "/v10", &[], None),
            "http://up/v10"
        );
        assert_eq!(
            trail_tpl.render_with_path("http://up", "/other", &[], None),
            "http://up/other"
        );

        // 3. PathPrefix "/v1/" (trailing slash) with ReplacePrefixMatch "/v2":
        //    "/v1/" -> "/v2", "/v1/bar" -> "/v2/bar"
        let match_trail_tpl = CompiledUrlTemplate::compile_with_rewrites_and_replace_prefix(
            None,
            None,
            None,
            Some(("/v1/", "/v2")),
        );
        assert_eq!(
            match_trail_tpl.render_with_path("http://up", "/v1/", &[], None),
            "http://up/v2"
        );
        assert_eq!(
            match_trail_tpl.render_with_path("http://up", "/v1/bar", &[], None),
            "http://up/v2/bar"
        );
    }

    #[test]
    fn compiled_redirect_normalizes_default_ports_for_self_redirect_check() {
        let https_443 = CompiledRedirect::compile(
            &RedirectConfig {
                scheme: Some("https".into()),
                hostname: None,
                port: Some(443),
                path: None,
                replace_prefix: None,
                status_code: 301,
            },
            "/",
        )
        .unwrap();
        // Default port 443 on HTTPS is a self-redirect no-op, while :8443 -> :443 MUST redirect.
        assert!(https_443.is_scheme_only_self_redirect("https", Some("example.com")));
        assert!(https_443.is_scheme_only_self_redirect("https", Some("example.com:443")));
        assert!(!https_443.is_scheme_only_self_redirect("https", Some("example.com:8443")));
        assert!(!https_443.is_scheme_only_self_redirect("http", Some("example.com")));
        assert_eq!(
            https_443
                .build_location("https", Some("example.com:8443"), "/old", None)
                .unwrap(),
            "https://example.com/old"
        );

        // Gateway API RequestRedirect { scheme: "https", port: 443, path: "/new" } from :8443
        // MUST drop :8443 and redirect to default port 443.
        let https_443_path = CompiledRedirect::compile(
            &RedirectConfig {
                scheme: Some("https".into()),
                hostname: None,
                port: Some(443),
                path: Some("/new".into()),
                replace_prefix: None,
                status_code: 301,
            },
            "/",
        )
        .unwrap();
        assert_eq!(
            https_443_path
                .build_location("https", Some("example.com:8443"), "/old", None)
                .unwrap(),
            "https://example.com/new"
        );

        let http_80 = CompiledRedirect::compile(
            &RedirectConfig {
                scheme: Some("http".into()),
                hostname: None,
                port: Some(80),
                path: None,
                replace_prefix: None,
                status_code: 302,
            },
            "/",
        )
        .unwrap();
        assert!(http_80.is_scheme_only_self_redirect("http", Some("example.com")));
        assert!(!http_80.is_scheme_only_self_redirect("http", Some("example.com:8080")));
        assert!(!http_80.is_scheme_only_self_redirect("https", Some("example.com")));

        // Explicit non-default port 8443 redirects from 443, and is self-redirect no-op on :8443.
        let https_8443 = CompiledRedirect::compile(
            &RedirectConfig {
                scheme: Some("https".into()),
                hostname: None,
                port: Some(8443),
                path: None,
                replace_prefix: None,
                status_code: 301,
            },
            "/",
        )
        .unwrap();
        assert!(!https_8443.is_scheme_only_self_redirect("https", Some("example.com")));
        assert!(https_8443.is_scheme_only_self_redirect("https", Some("example.com:8443")));
    }

    #[test]
    fn endpoint_cache_fingerprint_includes_protocol_predicates_fallbacks_and_http1_only() {
        use crate::config::{HeaderMatch, HostEntry, QueryParamMatch, ServerConfig};

        let server_cfg = ServerConfig::default();
        let budget = crate::middleware::cache::GlobalCacheBudget::new(1024);
        let defaults = GlobalDefaults {
            server: &server_cfg,
            timeout: Duration::from_secs(3),
            max_body_bytes: 1024,
            cache_max_bytes: 1024,
            cache_stale_while_revalidate: None,
            global_cache_budget: &budget,
            cache_budget_reused: true,
            access_log: false,
            compression: None,
            compression_cfg: None,
            cors: None,
            rate_limit: None,
            auth: None,
            auth_cfg: None,
            input_headers: &[],
            input_query_strings: &[],
            request_headers: &HashMap::new(),
            remove_request_headers: &[],
            response_headers: &HashMap::new(),
            set_response_headers: &HashMap::new(),
            remove_response_headers: &[],
            cluster: None,
        };
        let ep_base = EndpointConfig {
            path: "/items".into(),
            method: "GET".into(),
            backends: vec![BackendConfig {
                hosts: vec![HostEntry::Url("http://127.0.0.1:8080".into())],
                ..Default::default()
            }],
            ..Default::default()
        };
        let fp = |ep: &EndpointConfig| {
            EndpointCacheFingerprint::from_effective(
                &[],
                "GET",
                ep,
                Duration::from_secs(30),
                Duration::ZERO,
                1024,
                &defaults,
            )
        };
        let base_fp = fp(&ep_base);

        let mut ep_proto = ep_base.clone();
        ep_proto.listener_protocol = Some(ListenerProtocol::Https);
        assert_ne!(fp(&ep_proto), base_fp);

        let mut ep_hdr = ep_base.clone();
        ep_hdr.match_headers.push(HeaderMatch {
            name: "X-Tier".into(),
            value: "pro".into(),
        });
        assert_ne!(fp(&ep_hdr), base_fp);

        let mut ep_query = ep_base.clone();
        ep_query.match_query_params.push(QueryParamMatch {
            name: "v".into(),
            value: "2".into(),
        });
        assert_ne!(fp(&ep_query), base_fp);

        let mut ep_fb = ep_base.clone();
        ep_fb.fallback_backends.push(BackendConfig {
            hosts: vec![HostEntry::Url("http://127.0.0.1:8081".into())],
            ..Default::default()
        });
        assert_ne!(fp(&ep_fb), base_fp);

        let mut ep_h1 = ep_base.clone();
        ep_h1.backends[0].http1_only = true;
        assert_ne!(fp(&ep_h1), base_fp);

        let mut ep_extra_resp = ep_base;
        ep_extra_resp
            .extra_response_headers
            .push(("Set-Cookie".into(), "a=1".into()));
        assert_ne!(fp(&ep_extra_resp), base_fp);
    }
}
