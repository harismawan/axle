use crate::config::compiled::{normalize_k8s_prefix, CompiledEndpoint};
use crate::config::{ConfigError, HostScope, HostScopes, ListenerProtocol, PathType};
use crate::sharded_map::SeededFastBuildHasher;
use http::{HeaderMap, Method};
use smallvec::SmallVec;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::Ipv6Addr;
use std::sync::Arc;

#[cfg(feature = "pangolin")]
use crate::regex_engine::RegexBudget;

/// Matching a request against the regexes of the routers takes too much work, so its route is unknown.
/// Holds the status to answer with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingLimit(pub http::StatusCode);

/// Borrowed per-request inputs for [`Router::find_traefik_route`].
#[cfg(feature = "pangolin")]
#[derive(Clone, Copy)]
pub struct TraefikRouteQuery<'a> {
    pub is_tls: bool,
    pub host: Option<&'a str>,
    pub method: &'a Method,
    pub path: &'a str,
    pub headers: &'a HeaderMap,
    pub query: Option<&'a str>,
    pub client_ip: std::net::IpAddr,
}

#[cfg(feature = "pangolin")]
#[cold]
fn routing_limit(router: &str, is_headers: bool) -> RoutingLimit {
    static WARN_THROTTLE: crate::util::LogThrottle = crate::util::LogThrottle::new(60);
    if let Some(suppressed) = WARN_THROTTLE.should_log() {
        tracing::warn!(
            router = %router,
            is_headers,
            suppressed,
            "matching a request against the regexes of the routers takes too much work; rejecting it"
        );
    }
    RoutingLimit(match is_headers {
        true => http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        false => http::StatusCode::URI_TOO_LONG,
    })
}

/// Immutable operator-configured routing map using a per-instance randomly-seeded 64-bit
/// fast hasher (entries come solely from trusted config, never untrusted request input).
type FastMap<K, V> = HashMap<K, V, SeededFastBuildHasher>;

#[cold]
#[inline(never)]
fn with_canonical_ipv6<R>(inner: &str, f: impl FnOnce(&str) -> Option<R>) -> Option<R> {
    let addr = inner.parse::<Ipv6Addr>().ok()?;
    let mut w = crate::util::StackBuf::<48>::new();
    write!(&mut w, "[{addr}]").ok()?;
    let s = std::str::from_utf8(w.as_bytes()).ok()?;
    f(s)
}

#[cold]
#[inline(never)]
fn with_lowercased_host<R>(host: &str, f: impl FnOnce(&str) -> Option<R>) -> Option<R> {
    crate::util::with_ascii_lowercased_253(host, f)?
}

enum ValidatedHostSpan {
    Ipv6 { close: usize },
    Dns { end: usize, has_upper: bool },
}

/// ASCII lookup table for single-pass RFC 1123 / IPv4 host validation:
/// 0 = invalid, 1 = lowercase/digit, 2 = uppercase, 3 = '.', 4 = '-', 5 = ':'
const HOST_BYTE_CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut b = b'a';
    while b <= b'z' {
        t[b as usize] = 1;
        b += 1;
    }
    let mut b = b'0';
    while b <= b'9' {
        t[b as usize] = 1;
        b += 1;
    }
    let mut b = b'A';
    while b <= b'Z' {
        t[b as usize] = 2;
        b += 1;
    }
    t[b'.' as usize] = 3;
    t[b'-' as usize] = 4;
    t[b':' as usize] = 5;
    t
};

#[inline]
fn is_valid_port_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 5 {
        return false;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return false;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    (1..=65535).contains(&acc)
}

#[inline]
fn validate_request_host_bytes(bytes: &[u8]) -> Option<ValidatedHostSpan> {
    if bytes.is_empty() {
        return None;
    }

    if bytes[0] == b'[' {
        let close = bytes.iter().position(|&b| b == b']')?;
        let rest = &bytes[close + 1..];
        if !rest.is_empty() {
            let port = rest.strip_prefix(b":")?;
            if !is_valid_port_bytes(port) {
                return None;
            }
        }
        return Some(ValidatedHostSpan::Ipv6 { close });
    }

    // Single-pass RFC 1123 / IPv4 syntax validation, optional `:port` check, and uppercase detection.
    // Every accepted byte is pure ASCII (`HOST_BYTE_CLASS[b] != 0`), guaranteeing valid UTF-8.
    let mut has_upper = false;
    let mut label_len = 0usize;
    let mut prev = 0u8;
    let mut host_end = bytes.len();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match HOST_BYTE_CLASS[b as usize] {
            1 => {
                label_len += 1;
                if label_len > 63 {
                    return None;
                }
            }
            2 => {
                has_upper = true;
                label_len += 1;
                if label_len > 63 {
                    return None;
                }
            }
            3 => {
                if label_len == 0 || prev == b'-' {
                    return None;
                }
                label_len = 0;
            }
            4 => {
                if label_len == 0 {
                    return None;
                }
                label_len += 1;
                if label_len > 63 {
                    return None;
                }
            }
            5 => {
                if !is_valid_port_bytes(&bytes[i + 1..]) {
                    return None;
                }
                host_end = i;
                break;
            }
            _ => return None,
        }
        prev = b;
        i += 1;
    }

    let end = if prev == b'.' {
        // Single optional trailing FQDN dot (`api.example.com.` -> `api.example.com`).
        host_end - 1
    } else {
        if label_len == 0 || prev == b'-' {
            return None;
        }
        host_end
    };

    if end == 0 || end > 253 {
        return None;
    }

    Some(ValidatedHostSpan::Dns { end, has_upper })
}

/// Validate and normalize an incoming HTTP `Host` / `:authority` header and pass the normalized
/// `&str` to `f` without heap allocation.
///
/// - Rejects empty, malformed, control/whitespace, or >253-byte hostnames.
/// - Strips optional valid `:port` (1..=65535), including bracketed IPv6 `[::1]:8080` -> `[::1]`.
/// - Canonicalizes bracketed IPv6 literals per RFC 5952.
/// - Strips a single optional trailing FQDN dot (`api.example.com.` -> `api.example.com`).
/// - Strictly validates RFC 1123 hostname / IPv4 label boundaries (no leading/consecutive dots,
///   no leading/trailing `-`, labels 1..=63 bytes, ASCII `[a-zA-Z0-9.-]` only).
/// - Borrows directly when already ASCII-lowercase; uses an outlined stack buffer only on uppercase.
#[inline]
pub(crate) fn with_normalized_host<R>(raw: &str, f: impl FnOnce(&str) -> Option<R>) -> Option<R> {
    match validate_request_host_bytes(raw.as_bytes())? {
        ValidatedHostSpan::Ipv6 { close } => with_canonical_ipv6(&raw[1..close], f),
        ValidatedHostSpan::Dns { end, has_upper } => {
            let host = &raw[..end];
            if !has_upper {
                f(host)
            } else {
                with_lowercased_host(host, f)
            }
        }
    }
}

/// Returns `true` if `raw` is a syntactically valid incoming `Host` / `:authority` value
/// without copying/lowering uppercase hostnames or formatting IPv6 addresses.
#[inline]
pub(crate) fn is_valid_request_host(raw: &str) -> bool {
    is_valid_request_host_bytes(raw.as_bytes())
}

/// Byte-slice validation returning the original `&str` with a single UTF-8 check after syntax validation.
#[inline]
pub(crate) fn validate_request_host_bytes_str(raw: &[u8]) -> Option<&str> {
    match validate_request_host_bytes(raw)? {
        ValidatedHostSpan::Dns { .. } => std::str::from_utf8(raw).ok(),
        ValidatedHostSpan::Ipv6 { close } => {
            let s = std::str::from_utf8(raw).ok()?;
            s[1..close].parse::<Ipv6Addr>().ok()?;
            Some(s)
        }
    }
}

/// Byte-slice variant of [`is_valid_request_host`] validating ASCII DNS/IPv4 syntax in a single pass.
#[inline]
pub(crate) fn is_valid_request_host_bytes(raw: &[u8]) -> bool {
    match validate_request_host_bytes(raw) {
        Some(ValidatedHostSpan::Dns { .. }) => true,
        Some(ValidatedHostSpan::Ipv6 { close }) => std::str::from_utf8(&raw[1..close])
            .ok()
            .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
            .is_some(),
        None => false,
    }
}

/// Zero-allocation comparison of a raw percent-encoded query key/value against an expected string.
/// Fast-rejects by length before decoding and streams byte-by-byte without heap allocation.
#[inline]
fn percent_decoded_eq(raw: &str, expected: &str) -> bool {
    let rb = raw.as_bytes();
    let eb = expected.as_bytes();
    if rb.len() < eb.len() || rb.len() > eb.len().saturating_mul(3) {
        return false;
    }
    if !rb.contains(&b'%') {
        return rb == eb;
    }
    let mut ri = 0usize;
    let mut ei = 0usize;
    while ri < rb.len() {
        if ei >= eb.len() {
            return false;
        }
        let decoded = if rb[ri] == b'%' && ri + 2 < rb.len() {
            if let (Some(hi), Some(lo)) = (
                crate::util::hex_nibble(rb[ri + 1]),
                crate::util::hex_nibble(rb[ri + 2]),
            ) {
                ri += 3;
                (hi << 4) | lo
            } else {
                let b = rb[ri];
                ri += 1;
                b
            }
        } else {
            let b = rb[ri];
            ri += 1;
            b
        };
        if decoded != eb[ei] {
            return false;
        }
        ei += 1;
    }
    ei == eb.len()
}

/// Check exact header and query parameter predicates on a candidate endpoint (Gateway API semantics).
#[inline]
fn matches_predicates(
    ep: &CompiledEndpoint,
    headers: Option<&HeaderMap>,
    query: Option<&str>,
) -> bool {
    if ep.match_headers.is_empty() && ep.match_query_params.is_empty() {
        return true;
    }
    if !ep.match_headers.is_empty() {
        let Some(hdrs) = headers else {
            return false;
        };
        for hm in &ep.match_headers {
            if !hdrs.get_all(&hm.name).iter().any(|v| v == hm.value) {
                return false;
            }
        }
    }
    if !ep.match_query_params.is_empty() {
        let Some(q) = query else {
            return false;
        };
        for qm in &ep.match_query_params {
            // Gateway API spec: if a query parameter appears multiple times, only the FIRST value is considered.
            let mut matched = false;
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (raw_k, raw_v) = match pair.split_once('=') {
                    Some((k, v)) => (k, v),
                    None => (pair, ""),
                };
                if percent_decoded_eq(raw_k, &qm.name) {
                    matched = percent_decoded_eq(raw_v, &qm.value);
                    break;
                }
            }
            if !matched {
                return false;
            }
        }
    }
    true
}

#[inline]
fn same_predicates(a: &CompiledEndpoint, b: &CompiledEndpoint) -> bool {
    a.match_headers == b.match_headers && a.match_query_params == b.match_query_params
}

/// Slot stored at each `(host, method, path)` entry.
/// Uses `Single` (zero extra heap allocation) for standard routes and upgrades to `Predicated`
/// when multiple routes share the same path with distinct header/query matchers.
enum RouteSlot {
    Single(Arc<CompiledEndpoint>),
    Predicated(Vec<Arc<CompiledEndpoint>>),
}

impl RouteSlot {
    fn new(ep: Arc<CompiledEndpoint>) -> Self {
        Self::Single(ep)
    }

    fn insert(&mut self, ep: Arc<CompiledEndpoint>) -> Result<(), &'static str> {
        match self {
            Self::Single(existing) => {
                if same_predicates(existing, &ep) {
                    return Err("duplicate route");
                }
                let prev = Arc::clone(existing);
                let mut list = vec![prev, ep];
                // Gateway API precedence: more header matches > more query param matches > insertion order
                list.sort_by(|a, b| {
                    (b.match_headers.len(), b.match_query_params.len())
                        .cmp(&(a.match_headers.len(), a.match_query_params.len()))
                });
                *self = Self::Predicated(list);
                Ok(())
            }
            Self::Predicated(list) => {
                if list.iter().any(|existing| same_predicates(existing, &ep)) {
                    return Err("duplicate route");
                }
                list.push(ep);
                list.sort_by(|a, b| {
                    (b.match_headers.len(), b.match_query_params.len())
                        .cmp(&(a.match_headers.len(), a.match_query_params.len()))
                });
                Ok(())
            }
        }
    }

    #[inline]
    fn select(
        &self,
        headers: Option<&HeaderMap>,
        query: Option<&str>,
    ) -> Option<&Arc<CompiledEndpoint>> {
        match self {
            Self::Single(ep) => matches_predicates(ep, headers, query).then_some(ep),
            Self::Predicated(list) => list
                .iter()
                .find(|ep| matches_predicates(ep, headers, query)),
        }
    }

    #[inline]
    fn first(&self) -> &Arc<CompiledEndpoint> {
        match self {
            Self::Single(ep) => ep,
            Self::Predicated(list) => &list[0],
        }
    }

    /// Prefer an unpredicated (default) endpoint for predicate-less CORS preflight lookups.
    #[inline]
    fn unscoped_or_first(&self) -> &Arc<CompiledEndpoint> {
        match self {
            Self::Single(ep) => ep,
            Self::Predicated(list) => list
                .iter()
                .find(|ep| ep.match_headers.is_empty() && ep.match_query_params.is_empty())
                .unwrap_or(&list[0]),
        }
    }
}

/// Segment-boundary prefix routing table backed by `FastMap<String, RouteSlot>`.
/// Lookups walk `/`-delimited slices of `path` from longest to shortest in O(path_segments)
/// with zero heap allocations instead of O(routes) linear scanning.
#[derive(Default)]
struct PrefixMap {
    routes: FastMap<String, RouteSlot>,
    max_prefix_len: usize,
}

impl PrefixMap {
    fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    fn insert(&mut self, ep: &Arc<CompiledEndpoint>) -> Result<(), String> {
        let prefix = normalize_k8s_prefix(&ep.path);
        let plen = prefix.len();
        match self.routes.get_mut(&prefix) {
            Some(slot) => slot
                .insert(Arc::clone(ep))
                .map_err(|_| format!("duplicate prefix route '{prefix}'")),
            None => {
                self.max_prefix_len = self.max_prefix_len.max(plen);
                self.routes.insert(prefix, RouteSlot::new(Arc::clone(ep)));
                Ok(())
            }
        }
    }

    /// Walk all normalized segment-boundary prefixes of `path` from longest to shortest,
    /// pruning any prefix with `len <= min_len_exclusive` or `len > max_prefix_len`.
    #[inline(always)]
    fn find_with<'a>(
        &'a self,
        path: &str,
        min_len_exclusive: usize,
        mut pick: impl FnMut(&'a RouteSlot) -> Option<&'a Arc<CompiledEndpoint>>,
    ) -> Option<(usize, &'a Arc<CompiledEndpoint>)> {
        if self.routes.is_empty()
            || !path.starts_with('/')
            || path.len() <= min_len_exclusive
            || self.max_prefix_len <= min_len_exclusive
        {
            return None;
        }
        let bytes = path.as_bytes();
        // 1. Exact path itself if it is normalized (does not end with '/', except handled by "/" last)
        if path.len() > 1 && path.len() <= self.max_prefix_len && bytes[path.len() - 1] != b'/' {
            if let Some(slot) = self.routes.get(path) {
                if let Some(ep) = pick(slot) {
                    return Some((path.len(), ep));
                }
            }
        }
        // 2. Intermediate segment boundaries from longest possible (capped by `max_prefix_len`) to shortest
        let start = path.len().min(self.max_prefix_len + 1);
        for i in (1..start).rev() {
            if i <= min_len_exclusive {
                return None;
            }
            if bytes[i] == b'/' && bytes[i - 1] != b'/' {
                let candidate = &path[..i];
                if let Some(slot) = self.routes.get(candidate) {
                    if let Some(ep) = pick(slot) {
                        return Some((i, ep));
                    }
                }
            }
        }
        // 3. Root prefix "/"
        if min_len_exclusive < 1 {
            if let Some(slot) = self.routes.get("/") {
                if let Some(ep) = pick(slot) {
                    return Some((1, ep));
                }
            }
        }
        None
    }

    #[inline]
    fn find<'a>(
        &'a self,
        path: &str,
        headers: Option<&HeaderMap>,
        query: Option<&str>,
        min_len_exclusive: usize,
    ) -> Option<(usize, &'a Arc<CompiledEndpoint>)> {
        self.find_with(path, min_len_exclusive, |slot| slot.select(headers, query))
    }

    #[inline]
    fn find_any<'a>(
        &'a self,
        path: &str,
        min_len_exclusive: usize,
    ) -> Option<(usize, &'a Arc<CompiledEndpoint>)> {
        self.find_with(path, min_len_exclusive, |slot| {
            Some(slot.unscoped_or_first())
        })
    }
}

/// Returns true if `path` contains an unescaped `matchit` catch-all segment (`{*...}`),
/// properly ignoring escaped literal braces (`{{` / `}}`).
fn has_unescaped_catchall(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'*') {
                return true;
            }
        } else if bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

/// Template router preserving exact `matchit` radix-tree precedence across parameterized and
/// catch-all routes while allowing predicated static or param routes to fall back cleanly
/// when their header/query predicates do not match.
#[derive(Default)]
struct TemplateRouter {
    static_routes: FastMap<String, RouteSlot>,
    dynamic_routes: Option<matchit::Router<RouteSlot>>,
    catchall_fallback: Option<matchit::Router<RouteSlot>>,
}

type RouteParams<'a> = SmallVec<[(&'a str, &'a str); 4]>;

impl TemplateRouter {
    fn insert(&mut self, path: &str, ep: &Arc<CompiledEndpoint>) -> Result<(), String> {
        let is_plain_static = !path.contains('{') && !path.contains('}');
        let is_predicated = !ep.match_headers.is_empty() || !ep.match_query_params.is_empty();
        // Keep unpredicated static template routes inside `matchit` (zero SipHash on hot path).
        // Only split predicated static routes into `static_routes` so a predicate miss can fall
        // back to a less-specific param/catch-all template in `dynamic_routes`.
        if is_plain_static {
            if let Some(slot) = self.static_routes.get_mut(path) {
                return slot.insert(Arc::clone(ep)).map_err(|e| e.to_string());
            }
            if is_predicated {
                let already_in_dynamic = self
                    .dynamic_routes
                    .as_mut()
                    .and_then(|r| r.at_mut(path).ok())
                    .is_some_and(|existing| existing.value.first().path == path);
                if !already_in_dynamic {
                    self.static_routes
                        .insert(path.to_string(), RouteSlot::new(Arc::clone(ep)));
                    return Ok(());
                }
            }
        }
        let router = self.dynamic_routes.get_or_insert_with(matchit::Router::new);
        insert_matchit_slot(router, path, ep)?;
        if has_unescaped_catchall(path) {
            let fallback = self
                .catchall_fallback
                .get_or_insert_with(matchit::Router::new);
            insert_matchit_slot(fallback, path, ep)?;
        }
        Ok(())
    }

    #[inline]
    fn find<'a>(
        &'a self,
        path: &'a str,
        headers: Option<&HeaderMap>,
        query: Option<&str>,
    ) -> Option<(&'a Arc<CompiledEndpoint>, RouteParams<'a>)> {
        if !self.static_routes.is_empty() {
            if let Some(ep) = self
                .static_routes
                .get(path)
                .and_then(|s| s.select(headers, query))
            {
                return Some((ep, SmallVec::new()));
            }
        }
        if let Some(router) = &self.dynamic_routes {
            if let Ok(matched) = router.at(path) {
                if let Some(ep) = matched.value.select(headers, query) {
                    let params: SmallVec<[(&'a str, &'a str); 4]> = matched.params.iter().collect();
                    return Some((ep, params));
                }
                // Matched a dynamic route whose header/query predicates failed: fall back to
                // any less-specific catch-all template if one exists.
                if let Some(fallback) = &self.catchall_fallback {
                    if let Ok(fb_matched) = fallback.at(path) {
                        if let Some(ep) = fb_matched.value.select(headers, query) {
                            let params: SmallVec<[(&'a str, &'a str); 4]> =
                                fb_matched.params.iter().collect();
                            return Some((ep, params));
                        }
                    }
                }
            }
        }
        None
    }

    #[inline]
    fn find_any<'a>(&'a self, path: &str) -> Option<&'a Arc<CompiledEndpoint>> {
        if !self.static_routes.is_empty() {
            if let Some(slot) = self.static_routes.get(path) {
                return Some(slot.unscoped_or_first());
            }
        }
        if let Some(router) = &self.dynamic_routes {
            if let Ok(matched) = router.at(path) {
                return Some(matched.value.unscoped_or_first());
            }
        }
        None
    }
}

const STD_METHODS: [Method; 7] = [
    Method::GET,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::HEAD,
    Method::OPTIONS,
];

#[inline(always)]
fn std_method_idx(method: &Method) -> Option<usize> {
    match *method {
        Method::GET => Some(0),
        Method::POST => Some(1),
        Method::PUT => Some(2),
        Method::PATCH => Some(3),
        Method::DELETE => Some(4),
        Method::HEAD => Some(5),
        Method::OPTIONS => Some(6),
        _ => None,
    }
}

/// Zero-hash inline map for the 7 standard HTTP methods with a cold `HashMap` fallback for
/// extension methods (e.g. `PROPFIND`, `MKCOL`). Eliminates SipHash per request on `MethodRouter`.
struct MethodMap<T> {
    std_slots: [Option<T>; 7],
    #[allow(clippy::box_collection)]
    other: Option<Box<HashMap<Method, T>>>,
    len: usize,
}

impl<T> Default for MethodMap<T> {
    fn default() -> Self {
        Self {
            std_slots: std::array::from_fn(|_| None),
            other: None,
            len: 0,
        }
    }
}

impl<T> MethodMap<T> {
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    fn get(&self, method: &Method) -> Option<&T> {
        if self.len == 0 {
            return None;
        }
        if let Some(idx) = std_method_idx(method) {
            return self.std_slots[idx].as_ref();
        }
        self.other.as_deref().and_then(|m| m.get(method))
    }

    fn get_or_insert_default(&mut self, method: Method) -> &mut T
    where
        T: Default,
    {
        if let Some(idx) = std_method_idx(&method) {
            return self.std_slots[idx].get_or_insert_with(|| {
                self.len += 1;
                T::default()
            });
        }
        let map = self.other.get_or_insert_with(|| Box::new(HashMap::new()));
        match map.entry(method) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                self.len += 1;
                e.insert(T::default())
            }
        }
    }

    fn for_each<'a>(&'a self, mut f: impl FnMut(&'a Method, &'a T)) {
        if self.len == 0 {
            return;
        }
        for (idx, slot) in self.std_slots.iter().enumerate() {
            if let Some(v) = slot {
                f(&STD_METHODS[idx], v);
            }
        }
        if let Some(other) = self.other.as_deref() {
            for (m, v) in other {
                f(m, v);
            }
        }
    }
}

/// Radix-tree router partitioned by HTTP method, with exact-path HashMaps, `matchit` templates,
/// `ANY` fallback, Kubernetes segment-boundary `Prefix` routes, and Gateway API header/query predicates.
#[derive(Default)]
struct MethodRouter {
    exact_by_method: MethodMap<FastMap<String, RouteSlot>>,
    exact_any_method: FastMap<String, RouteSlot>,
    /// Boxed, as most hosts have no routes for single methods, and this is most of their size.
    by_method: MethodMap<Box<TemplateRouter>>,
    any_method: Option<TemplateRouter>,
    prefix_by_method: MethodMap<PrefixMap>,
    prefix_any_method: PrefixMap,
    scope: HostScope,
    /// See [`RouteMatching`](crate::config::RouteMatching).
    exact_methods: bool,
}

fn insert_matchit_slot(
    router: &mut matchit::Router<RouteSlot>,
    path: &str,
    ep: &Arc<CompiledEndpoint>,
) -> Result<(), String> {
    if let Ok(existing) = router.at_mut(path) {
        // Only merge into an existing slot when the registered route pattern is identical
        if existing.value.first().path == path {
            return existing
                .value
                .insert(Arc::clone(ep))
                .map_err(|e| e.to_string());
        }
    }
    router
        .insert(path, RouteSlot::new(Arc::clone(ep)))
        .map_err(|e| e.to_string())
}

impl MethodRouter {
    /// Whether a route for `GET` also answers this method, if there is none for it.
    #[inline]
    fn uses_get_for(&self, method: &Method) -> bool {
        *method == Method::HEAD && !self.exact_methods
    }

    fn is_empty(&self) -> bool {
        self.exact_by_method.is_empty()
            && self.exact_any_method.is_empty()
            && self.by_method.is_empty()
            && self.any_method.is_none()
            && self.prefix_by_method.is_empty()
            && self.prefix_any_method.is_empty()
    }

    fn insert(
        &mut self,
        ep: &Arc<CompiledEndpoint>,
        host_scope: Option<&str>,
    ) -> Result<(), ConfigError> {
        self.exact_methods |= ep.matching.exact_methods;
        let format_scope = || match host_scope {
            Some(h) => format!("{h}{}", ep.path),
            None => ep.path.clone(),
        };

        if ep.path_type == PathType::Exact {
            if ep.method == "ANY" {
                match self.exact_any_method.get_mut(&ep.path) {
                    Some(slot) => {
                        slot.insert(Arc::clone(ep)).map_err(|_| {
                            ConfigError::Compile(format!(
                                "route conflict on ANY {}",
                                format_scope()
                            ))
                        })?;
                    }
                    None => {
                        self.exact_any_method
                            .insert(ep.path.clone(), RouteSlot::new(Arc::clone(ep)));
                    }
                }
            } else {
                let method = Method::from_bytes(ep.method.as_bytes()).map_err(|e| {
                    ConfigError::Compile(format!("invalid method '{}': {e}", ep.method))
                })?;
                let map = self.exact_by_method.get_or_insert_default(method);
                match map.get_mut(&ep.path) {
                    Some(slot) => {
                        slot.insert(Arc::clone(ep)).map_err(|_| {
                            ConfigError::Compile(format!(
                                "route conflict on {} {}",
                                ep.method,
                                format_scope()
                            ))
                        })?;
                    }
                    None => {
                        map.insert(ep.path.clone(), RouteSlot::new(Arc::clone(ep)));
                    }
                }
            }
            return Ok(());
        }

        if ep.path_type == PathType::Prefix {
            if ep.method == "ANY" {
                self.prefix_any_method.insert(ep).map_err(|e| {
                    ConfigError::Compile(format!("route conflict on ANY {}: {e}", format_scope()))
                })?;
            } else {
                let method = Method::from_bytes(ep.method.as_bytes()).map_err(|e| {
                    ConfigError::Compile(format!("invalid method '{}': {e}", ep.method))
                })?;
                let map = self.prefix_by_method.get_or_insert_default(method);
                map.insert(ep).map_err(|e| {
                    ConfigError::Compile(format!(
                        "route conflict on {} {}: {e}",
                        ep.method,
                        format_scope()
                    ))
                })?;
            }
            return Ok(());
        }

        if ep.method == "ANY" {
            let router = self.any_method.get_or_insert_with(TemplateRouter::default);
            router.insert(&ep.path, ep).map_err(|e| {
                ConfigError::Compile(format!("route conflict on ANY {}: {e}", format_scope()))
            })?;
        } else {
            let method = Method::from_bytes(ep.method.as_bytes()).map_err(|e| {
                ConfigError::Compile(format!("invalid method '{}': {e}", ep.method))
            })?;
            let router = self.by_method.get_or_insert_default(method);
            router.insert(&ep.path, ep).map_err(|e| {
                ConfigError::Compile(format!(
                    "route conflict on {} {}: {e}",
                    ep.method,
                    format_scope()
                ))
            })?;
        }
        Ok(())
    }

    #[inline]
    fn find<'a>(
        &'a self,
        method: &Method,
        path: &'a str,
        headers: Option<&HeaderMap>,
        query: Option<&str>,
    ) -> Option<RouteMatch<'a>> {
        // 1. Exact path tier (highest specificity: Method > Header count > QueryParam count per Gateway API spec).
        //    Because explicit method (tier 2) > HEAD->GET (tier 1) > ANY (tier 0) strictly dominates
        //    within the Exact tier, return immediately on the first tier hit.
        if !self.exact_by_method.is_empty() {
            if let Some(ep) = self
                .exact_by_method
                .get(method)
                .and_then(|m| m.get(path))
                .and_then(|s| s.select(headers, query))
            {
                return Some(RouteMatch {
                    endpoint: ep,
                    params: SmallVec::new(),
                    head_fallback_to_get: false,
                });
            }
            if self.uses_get_for(method) {
                if let Some(ep) = self
                    .exact_by_method
                    .get(&Method::GET)
                    .and_then(|m| m.get(path))
                    .and_then(|s| s.select(headers, query))
                {
                    return Some(RouteMatch {
                        endpoint: ep,
                        params: SmallVec::new(),
                        head_fallback_to_get: true,
                    });
                }
            }
        }
        if !self.exact_any_method.is_empty() {
            if let Some(ep) = self
                .exact_any_method
                .get(path)
                .and_then(|s| s.select(headers, query))
            {
                return Some(RouteMatch {
                    endpoint: ep,
                    params: SmallVec::new(),
                    head_fallback_to_get: false,
                });
            }
        }

        // 2. Template path tier (`static -> param -> catchall`: exact method -> HEAD->GET -> ANY)
        if !self.by_method.is_empty() {
            if let Some(router) = self.by_method.get(method) {
                if let Some((ep, params)) = router.find(path, headers, query) {
                    return Some(RouteMatch {
                        endpoint: ep,
                        params,
                        head_fallback_to_get: false,
                    });
                }
            }
            if self.uses_get_for(method) {
                if let Some(router) = self.by_method.get(&Method::GET) {
                    if let Some((ep, params)) = router.find(path, headers, query) {
                        return Some(RouteMatch {
                            endpoint: ep,
                            params,
                            head_fallback_to_get: true,
                        });
                    }
                }
            }
        }
        if let Some(router) = &self.any_method {
            if let Some((ep, params)) = router.find(path, headers, query) {
                return Some(RouteMatch {
                    endpoint: ep,
                    params,
                    head_fallback_to_get: false,
                });
            }
        }

        // 3. Prefix path tier (longest prefix first across specific method, HEAD->GET, and ANY;
        //    ties broken by Gateway API precedence: specific method > HEAD->GET > ANY > header count > query param count).
        let mut best_prefix: Option<(&'a Arc<CompiledEndpoint>, bool, usize)> = None;
        if !self.prefix_by_method.is_empty() {
            if let Some(map) = self.prefix_by_method.get(method) {
                if let Some((plen, ep)) = map.find(path, headers, query, 0) {
                    best_prefix = Some((ep, false, plen));
                }
            }
            if self.uses_get_for(method) {
                if let Some(map) = self.prefix_by_method.get(&Method::GET) {
                    let min_len = best_prefix.map_or(0, |(_, _, bl)| bl);
                    if let Some((plen, ep)) = map.find(path, headers, query, min_len) {
                        best_prefix = Some((ep, true, plen));
                    }
                }
            }
        }
        if !self.prefix_any_method.is_empty() {
            let min_len = best_prefix.map_or(0, |(_, _, bl)| bl);
            if let Some((plen, ep)) = self.prefix_any_method.find(path, headers, query, min_len) {
                best_prefix = Some((ep, false, plen));
            }
        }
        if let Some((endpoint, head_fallback_to_get, _)) = best_prefix {
            return Some(RouteMatch {
                endpoint,
                params: SmallVec::new(),
                head_fallback_to_get,
            });
        }

        None
    }

    fn collect_allowed_methods(
        &self,
        path: &str,
        headers: Option<&HeaderMap>,
        query: Option<&str>,
        out: &mut Vec<Method>,
    ) {
        if self.exact_methods {
            return;
        }
        self.exact_by_method.for_each(|m, map| {
            if map
                .get(path)
                .is_some_and(|s| s.select(headers, query).is_some())
                && !out.contains(m)
            {
                out.push(m.clone());
            }
        });
        self.by_method.for_each(|m, r| {
            if r.find(path, headers, query).is_some() && !out.contains(m) {
                out.push(m.clone());
            }
        });
        self.prefix_by_method.for_each(|m, map| {
            if map.find(path, headers, query, 0).is_some() && !out.contains(m) {
                out.push(m.clone());
            }
        });
    }

    /// Match the highest-precedence endpoint for `method` + `path` (used by CORS preflight).
    /// Honors the same `Exact > Template > Prefix (longest-prefix)` precedence as `find()`.
    fn find_endpoint(&self, method: &Method, path: &str) -> Option<&Arc<CompiledEndpoint>> {
        // 1. Exact tier: specific method > HEAD->GET > ANY
        if let Some(ep) = self
            .exact_by_method
            .get(method)
            .and_then(|m| m.get(path))
            .map(RouteSlot::unscoped_or_first)
        {
            return Some(ep);
        }
        if self.uses_get_for(method) {
            if let Some(ep) = self
                .exact_by_method
                .get(&Method::GET)
                .and_then(|m| m.get(path))
                .map(RouteSlot::unscoped_or_first)
            {
                return Some(ep);
            }
        }
        if let Some(ep) = self
            .exact_any_method
            .get(path)
            .map(RouteSlot::unscoped_or_first)
        {
            return Some(ep);
        }

        // 2. Template tier: specific method > HEAD->GET > ANY
        if let Some(ep) = self.by_method.get(method).and_then(|r| r.find_any(path)) {
            return Some(ep);
        }
        if self.uses_get_for(method) {
            if let Some(ep) = self
                .by_method
                .get(&Method::GET)
                .and_then(|r| r.find_any(path))
            {
                return Some(ep);
            }
        }
        if let Some(ep) = self.any_method.as_ref().and_then(|r| r.find_any(path)) {
            return Some(ep);
        }

        // 3. Prefix tier: longest prefix wins across specific method, HEAD->GET, and ANY
        let mut best: Option<(usize, &Arc<CompiledEndpoint>)> = None;
        if let Some(map) = self.prefix_by_method.get(method) {
            if let Some(hit) = map.find_any(path, 0) {
                best = Some(hit);
            }
        }
        if self.uses_get_for(method) {
            if let Some(map) = self.prefix_by_method.get(&Method::GET) {
                let min_len = best.map_or(0, |(l, _)| l);
                if let Some(hit) = map.find_any(path, min_len) {
                    best = Some(hit);
                }
            }
        }
        let min_len = best.map_or(0, |(l, _)| l);
        if let Some(hit) = self.prefix_any_method.find_any(path, min_len) {
            best = Some(hit);
        }
        best.map(|(_, ep)| ep)
    }

    fn find_options(&self, path: &str) -> Option<&Arc<CompiledEndpoint>> {
        self.exact_by_method
            .get(&Method::OPTIONS)
            .and_then(|m| m.get(path))
            .map(RouteSlot::unscoped_or_first)
            .or_else(|| {
                self.by_method
                    .get(&Method::OPTIONS)
                    .and_then(|r| r.find_any(path))
            })
            .or_else(|| {
                self.prefix_by_method
                    .get(&Method::OPTIONS)
                    .and_then(|map| map.find_any(path, 0).map(|(_, ep)| ep))
            })
    }

    /// Deterministic fallback lookup across any HTTP method honoring `Exact > Template > Prefix`
    /// (with longest prefix winning and deterministic lexicographical method tie-breaking).
    fn find_any_method_entry(&self, path: &str) -> Option<&Arc<CompiledEndpoint>> {
        // 1. Exact tier (specific method sorted deterministically > ANY)
        let mut best_exact: Option<(&str, &Arc<CompiledEndpoint>)> = None;
        self.exact_by_method.for_each(|m, map| {
            if let Some(slot) = map.get(path) {
                let m_str = m.as_str();
                if best_exact.is_none_or(|(prev, _)| m_str < prev) {
                    best_exact = Some((m_str, slot.unscoped_or_first()));
                }
            }
        });
        if let Some((_, ep)) = best_exact {
            return Some(ep);
        }
        if let Some(slot) = self.exact_any_method.get(path) {
            return Some(slot.unscoped_or_first());
        }

        // 2. Template tier (specific method sorted deterministically > ANY)
        let mut best_tpl: Option<(&str, &Arc<CompiledEndpoint>)> = None;
        self.by_method.for_each(|m, router| {
            if let Some(ep) = router.find_any(path) {
                let m_str = m.as_str();
                if best_tpl.is_none_or(|(prev, _)| m_str < prev) {
                    best_tpl = Some((m_str, ep));
                }
            }
        });
        if let Some((_, ep)) = best_tpl {
            return Some(ep);
        }
        if let Some(ep) = self.any_method.as_ref().and_then(|r| r.find_any(path)) {
            return Some(ep);
        }

        // 3. Prefix tier (longest prefix across all methods and ANY; tie-break: specific method sorted > ANY)
        let mut best_prefix: Option<(usize, Option<&str>, &Arc<CompiledEndpoint>)> = None;
        self.prefix_by_method.for_each(|m, map| {
            if let Some((plen, ep)) = map.find_any(path, 0) {
                let m_str = m.as_str();
                let replace = match best_prefix {
                    None => true,
                    Some((prev_len, prev_m, _)) => {
                        plen > prev_len || (plen == prev_len && prev_m.is_none_or(|pm| m_str < pm))
                    }
                };
                if replace {
                    best_prefix = Some((plen, Some(m_str), ep));
                }
            }
        });
        let min_len = best_prefix.map_or(0, |(l, _, _)| l);
        if let Some((plen, ep)) = self.prefix_any_method.find_any(path, min_len) {
            best_prefix = Some((plen, None, ep));
        }
        best_prefix.map(|(_, _, ep)| ep)
    }
}

/// Per-listener-protocol routing table partitioned by exact host, wildcard suffix, and unscoped default.
#[derive(Default)]
struct RouterTable {
    exact_hosts: FastMap<String, MethodRouter>,
    /// Keyed by lowercase suffix after `*.` (e.g. `"example.com"` for `"*.example.com"`).
    wildcard_hosts: FastMap<String, MethodRouter>,
    min_wildcard_suffix_len: usize,
    max_wildcard_suffix_len: usize,
    default_routes: MethodRouter,
    has_host_routes: bool,
    /// Scopes of patterns without routes, which only stop a request from reaching wider ones.
    empty_hosts: FastMap<String, HostScope>,
    /// Keyed like `wildcard_hosts`.
    empty_wildcards: FastMap<String, HostScope>,
    /// Wildcards of Ingresses, which only stand for one label, with all routes for that.
    one_label_wildcards: FastMap<String, MethodRouter>,
    /// Like `empty_wildcards`.
    empty_one_label_wildcards: FastMap<String, HostScope>,
    /// One of these two is not empty.
    has_one_label_wildcards: bool,
    /// Some hosts are not served by the default backend.
    limits_default_backend: bool,
}

impl RouterTable {
    fn build<'a>(
        endpoints: impl Iterator<Item = &'a Arc<CompiledEndpoint>>,
        scopes: Option<&BTreeMap<Option<String>, HostScope>>,
    ) -> Result<Self, ConfigError> {
        let mut exact_hosts: FastMap<String, MethodRouter> = FastMap::default();
        let mut wildcard_hosts: FastMap<String, MethodRouter> = FastMap::default();
        let mut one_label_wildcards: FastMap<String, MethodRouter> = FastMap::default();
        let mut default_routes = MethodRouter::default();

        let endpoints: Vec<_> = endpoints.collect();
        for ep in endpoints
            .iter()
            .filter(|ep| ep.matching.one_label_wildcards)
        {
            for suffix in ep.hosts.iter().filter_map(|host| host.strip_prefix("*.")) {
                one_label_wildcards.entry(suffix.to_string()).or_default();
            }
        }
        for ep in endpoints {
            if ep.hosts.is_empty() {
                default_routes.insert(ep, None)?;
            } else {
                for host in &ep.hosts {
                    if let Some(suffix) = host.strip_prefix("*.") {
                        let is_one_label = ep.matching.one_label_wildcards;
                        if let Some(routes) = one_label_wildcards.get_mut(suffix) {
                            let inserted = routes.insert(ep, Some(host.as_str()));
                            // Of the same match, an older one for one label keeps those names, and a
                            // newer one for more labels gets the others.
                            if is_one_label {
                                inserted?;
                                continue;
                            }
                        }
                        wildcard_hosts
                            .entry(suffix.to_string())
                            .or_default()
                            .insert(ep, Some(host.as_str()))?;
                    } else {
                        exact_hosts
                            .entry(host.clone())
                            .or_default()
                            .insert(ep, Some(host.as_str()))?;
                    }
                }
            }
        }

        let mut empty_hosts: FastMap<String, HostScope> = FastMap::default();
        let mut empty_wildcards: FastMap<String, HostScope> = FastMap::default();
        let mut empty_one_label_wildcards: FastMap<String, HostScope> = FastMap::default();
        for (host, scope) in scopes.into_iter().flatten() {
            let Some(host) = host.as_deref() else {
                default_routes.scope = *scope;
                continue;
            };
            if let Some(suffix) = host.strip_prefix("*.") {
                let one_label = one_label_wildcards.get_mut(suffix);
                let has_one_label = one_label.is_some();
                if let Some(routes) = one_label {
                    routes.scope = *scope;
                }
                if scope.is_one_label {
                    if !has_one_label {
                        empty_one_label_wildcards.insert(suffix.to_string(), *scope);
                    }
                    continue;
                }
            }
            let (name, routes, empty) = match host.strip_prefix("*.") {
                Some(suffix) => (suffix, &mut wildcard_hosts, &mut empty_wildcards),
                None => (host, &mut exact_hosts, &mut empty_hosts),
            };
            match routes.get_mut(name) {
                Some(routes) => routes.scope = *scope,
                None => {
                    empty.insert(name.to_string(), *scope);
                }
            }
        }
        let limits_default_backend = scopes
            .into_iter()
            .flatten()
            .any(|(_, scope)| !scope.default_backend);

        let has_host_routes = !exact_hosts.is_empty()
            || !wildcard_hosts.is_empty()
            || !empty_hosts.is_empty()
            || !empty_wildcards.is_empty();
        let has_one_label_wildcards =
            !one_label_wildcards.is_empty() || !empty_one_label_wildcards.is_empty();
        let has_host_routes = has_host_routes || has_one_label_wildcards;
        let mut min_wildcard_suffix_len = usize::MAX;
        let mut max_wildcard_suffix_len = 0usize;
        let wildcards = wildcard_hosts.keys().chain(empty_wildcards.keys());
        let one_label = one_label_wildcards.keys();
        let one_label = one_label.chain(empty_one_label_wildcards.keys());
        for k in wildcards.chain(one_label) {
            min_wildcard_suffix_len = min_wildcard_suffix_len.min(k.len());
            max_wildcard_suffix_len = max_wildcard_suffix_len.max(k.len());
        }

        Ok(Self {
            exact_hosts,
            wildcard_hosts,
            min_wildcard_suffix_len,
            max_wildcard_suffix_len,
            default_routes,
            has_host_routes,
            empty_hosts,
            empty_wildcards,
            one_label_wildcards,
            empty_one_label_wildcards,
            has_one_label_wildcards,
            limits_default_backend,
        })
    }

    /// Try the patterns that match the host, from the most specific one, whose scope is left in
    /// `scope`. Patterns of other scopes are passed over.
    #[inline]
    fn find_host_tier<'a, R>(
        &'a self,
        raw_host: &str,
        scope: &mut Option<HostScope>,
        mut f: impl FnMut(&'a MethodRouter) -> Option<R>,
    ) -> Option<R> {
        with_normalized_host(raw_host, |h| {
            if let Some(mr) = self.exact_hosts.get(h) {
                if let Some(res) = f(mr) {
                    return Some(res);
                }
                *scope = Some(mr.scope);
            } else if !self.empty_hosts.is_empty() {
                *scope = self.empty_hosts.get(h).copied();
            }
            if self.max_wildcard_suffix_len > 0 && !h.starts_with('[') {
                let mut rest = h;
                let mut is_one_label = self.has_one_label_wildcards;
                while let Some(dot_idx) = rest.find('.') {
                    if dot_idx == 0 {
                        break;
                    }
                    let suffix = &rest[dot_idx + 1..];
                    if suffix.len() < self.min_wildcard_suffix_len {
                        break;
                    }
                    if suffix.len() <= self.max_wildcard_suffix_len {
                        let one_label = match is_one_label {
                            true => self.one_label_wildcards.get(suffix),
                            false => None,
                        };
                        if let Some(mr) = one_label.or_else(|| self.wildcard_hosts.get(suffix)) {
                            if scope.is_none_or(|s| s.id == mr.scope.id) {
                                if let Some(res) = f(mr) {
                                    return Some(res);
                                }
                                *scope = Some(mr.scope);
                            }
                        } else if scope.is_none() && is_one_label {
                            let one_label = self.empty_one_label_wildcards.get(suffix);
                            *scope = one_label.or(self.empty_wildcards.get(suffix)).copied();
                        } else if scope.is_none() && !self.empty_wildcards.is_empty() {
                            *scope = self.empty_wildcards.get(suffix).copied();
                        }
                    }
                    is_one_label = false;
                    rest = suffix;
                }
            }
            None
        })
    }

    fn host_is_configured(&self, raw_host: &str) -> bool {
        let mut scope = None;
        self.find_host_tier(raw_host, &mut scope, |_| Some(()))
            .is_some()
            || scope.is_some()
    }

    #[inline]
    fn for_each_tier<'a, R>(
        &'a self,
        host: Option<&str>,
        mut f: impl FnMut(&'a MethodRouter) -> Option<R>,
    ) -> Option<R> {
        let mut scope = None;
        if self.has_host_routes {
            if let Some(raw_host) = host {
                if let Some(res) = self.find_host_tier(raw_host, &mut scope, &mut f) {
                    return Some(res);
                }
            }
        }

        if scope.is_some_and(|s: HostScope| s.id != self.default_routes.scope.id) {
            return None;
        }
        f(&self.default_routes)
    }

    fn allows_default_backend(&self, host: Option<&str>) -> bool {
        if !self.limits_default_backend {
            return true;
        }
        let mut scope = None;
        if let Some(raw_host) = host {
            let mut first = None;
            self.find_host_tier(raw_host, &mut scope, |mr| {
                first = Some(mr.scope);
                first
            });
            scope = scope.or(first);
        }
        scope.unwrap_or(self.default_routes.scope).default_backend
    }

    #[inline]
    fn find<'a>(
        &'a self,
        host: Option<&str>,
        method: &Method,
        path: &'a str,
        headers: Option<&HeaderMap>,
        query: Option<&str>,
    ) -> Option<RouteMatch<'a>> {
        if !self.has_host_routes {
            self.default_routes.find(method, path, headers, query)
        } else {
            self.for_each_tier(host, |mr| mr.find(method, path, headers, query))
        }
    }

    fn allowed_methods_for_path(
        &self,
        host: Option<&str>,
        path: &str,
        headers: Option<&HeaderMap>,
        query: Option<&str>,
    ) -> Vec<Method> {
        let mut methods: Vec<Method> = Vec::new();
        let _: Option<()> = self.for_each_tier(host, |mr| {
            mr.collect_allowed_methods(path, headers, query, &mut methods);
            None
        });
        if methods.contains(&Method::GET) && !methods.contains(&Method::HEAD) {
            methods.push(Method::HEAD);
        }
        methods.sort_by_key(|m| {
            let rank = match *m {
                Method::GET => 0,
                Method::HEAD => 1,
                Method::POST => 2,
                Method::PUT => 3,
                Method::PATCH => 4,
                Method::DELETE => 5,
                Method::OPTIONS => 6,
                _ => 7,
            };
            (rank, m.as_str().to_owned())
        });
        methods
    }

    fn find_for_preflight(
        &self,
        host: Option<&str>,
        path: &str,
        requested_method: Option<&Method>,
    ) -> Option<&Arc<CompiledEndpoint>> {
        if let Some(m) = requested_method {
            if let Some(ep) = self.for_each_tier(host, |mr| mr.find_endpoint(m, path)) {
                return Some(ep);
            }
        }
        self.for_each_tier(host, |mr| {
            mr.find_options(path)
                .or_else(|| mr.find_any_method_entry(path))
        })
    }
}

/// Priority-ordered Traefik v3 dynamic route entry (used by `axle pangolin`).
#[cfg(feature = "pangolin")]
pub struct CompiledTraefikRoute {
    pub name: String,
    pub rule: crate::pangolin::rule::TraefikRule,
    pub priority: i64,
    pub listener_protocol: Option<ListenerProtocol>,
    pub endpoint: Arc<CompiledEndpoint>,
}

/// Per-protocol exact-host + fallback index over priority-sorted `traefik_routes` indices.
#[cfg(feature = "pangolin")]
#[derive(Default)]
struct TraefikProtocolIndex {
    /// Lowercase exact host -> sorted indices into `Router::traefik_routes` (highest priority first).
    by_host: FastMap<String, Vec<usize>>,
    /// Routes that can match arbitrary hosts (`HostRegexp`, negated `Host`, hostless rules),
    /// stored in priority order (ascending index into `traefik_routes`).
    fallback: Vec<usize>,
}

#[cfg(feature = "pangolin")]
impl TraefikProtocolIndex {
    fn lookup_host<'a>(&'a self, clean_host: &str) -> Option<&'a [usize]> {
        if self.by_host.is_empty() || clean_host.is_empty() || clean_host.len() > 253 {
            return None;
        }
        crate::util::with_ascii_lowercased_253(clean_host, |lower| {
            self.by_host.get(lower).map(Vec::as_slice)
        })?
    }
}

/// Zero-allocation radix-tree router supporting host/subdomain routing with method + path partitioning,
/// plus optional HTTP vs HTTPS listener protocol isolation (zero extra memory when unused).
pub struct Router {
    http: RouterTable,
    https: Option<RouterTable>,
    default_backend: Option<Arc<CompiledEndpoint>>,
    #[cfg(feature = "pangolin")]
    traefik_routes: Vec<CompiledTraefikRoute>,
    #[cfg(feature = "pangolin")]
    traefik_http_idx: TraefikProtocolIndex,
    #[cfg(feature = "pangolin")]
    traefik_https_idx: TraefikProtocolIndex,
}

pub struct RouteMatch<'a> {
    pub endpoint: &'a Arc<CompiledEndpoint>,
    pub params: SmallVec<[(&'a str, &'a str); 4]>,
    /// True when an incoming `HEAD` request matched a `GET` route via fallback.
    pub head_fallback_to_get: bool,
}

impl Router {
    pub fn build(endpoints: &[Arc<CompiledEndpoint>]) -> Result<Self, ConfigError> {
        Self::build_with_default_backend(endpoints, None)
    }

    pub fn build_with_default_backend(
        endpoints: &[Arc<CompiledEndpoint>],
        default_backend: Option<Arc<CompiledEndpoint>>,
    ) -> Result<Self, ConfigError> {
        Self::build_scoped(endpoints, default_backend, None)
    }

    pub fn build_scoped(
        endpoints: &[Arc<CompiledEndpoint>],
        default_backend: Option<Arc<CompiledEndpoint>>,
        scopes: Option<&HostScopes>,
    ) -> Result<Self, ConfigError> {
        let http_scopes = scopes.map(|s| &s.http);
        let https_scopes = scopes.map(|s| &s.https);
        let has_protocol_scoped = endpoints.iter().any(|ep| ep.listener_protocol.is_some());
        if !has_protocol_scoped && http_scopes == https_scopes {
            let http = RouterTable::build(endpoints.iter(), http_scopes)?;
            return Ok(Self::from_tables(http, None, default_backend));
        }

        let http = RouterTable::build(
            endpoints
                .iter()
                .filter(|ep| ep.listener_protocol != Some(ListenerProtocol::Https)),
            http_scopes,
        )?;
        let https = RouterTable::build(
            endpoints
                .iter()
                .filter(|ep| ep.listener_protocol != Some(ListenerProtocol::Http)),
            https_scopes,
        )?;
        Ok(Self::from_tables(http, Some(https), default_backend))
    }

    fn from_tables(
        http: RouterTable,
        https: Option<RouterTable>,
        default_backend: Option<Arc<CompiledEndpoint>>,
    ) -> Self {
        Self {
            http,
            https,
            default_backend,
            #[cfg(feature = "pangolin")]
            traefik_routes: Vec::new(),
            #[cfg(feature = "pangolin")]
            traefik_http_idx: TraefikProtocolIndex::default(),
            #[cfg(feature = "pangolin")]
            traefik_https_idx: TraefikProtocolIndex::default(),
        }
    }

    #[cfg(feature = "k8s")]
    pub(crate) fn empty() -> Self {
        Self::from_tables(RouterTable::default(), None, None)
    }

    /// With at most one route, for requests whose host and protocol were matched already.
    #[cfg(feature = "k8s")]
    pub(crate) fn for_any_host(
        endpoint: Option<&Arc<CompiledEndpoint>>,
        default_backend: Option<Arc<CompiledEndpoint>>,
    ) -> Result<Self, ConfigError> {
        let mut table = RouterTable::default();
        if let Some(endpoint) = endpoint {
            table.default_routes.insert(endpoint, None)?;
        }
        Ok(Self::from_tables(table, None, default_backend))
    }

    /// Build a router backed by priority-sorted Traefik v3 rules (used by `axle pangolin`).
    #[cfg(feature = "pangolin")]
    pub fn build_traefik(mut routes: Vec<CompiledTraefikRoute>) -> Self {
        routes.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.name.cmp(&b.name))
        });
        let mut traefik_http_idx = TraefikProtocolIndex::default();
        let mut traefik_https_idx = TraefikProtocolIndex::default();
        for (idx, r) in routes.iter().enumerate() {
            let exact_hosts = r.rule.required_exact_hosts();
            let add_to = |index: &mut TraefikProtocolIndex| {
                if let Some(ref hosts) = exact_hosts {
                    for h in hosts {
                        index.by_host.entry(h.clone()).or_default().push(idx);
                    }
                } else {
                    index.fallback.push(idx);
                }
            };
            match r.listener_protocol {
                Some(ListenerProtocol::Http) => add_to(&mut traefik_http_idx),
                Some(ListenerProtocol::Https) => add_to(&mut traefik_https_idx),
                None => {
                    add_to(&mut traefik_http_idx);
                    add_to(&mut traefik_https_idx);
                }
            }
        }
        Self {
            http: RouterTable::default(),
            https: None,
            default_backend: None,
            traefik_routes: routes,
            traefik_http_idx,
            traefik_https_idx,
        }
    }

    /// Returns true when this router uses Traefik v3 dynamic rule evaluation.
    #[cfg(feature = "pangolin")]
    #[inline]
    pub fn has_traefik_routes(&self) -> bool {
        !self.traefik_routes.is_empty()
    }

    /// Match an incoming request against Traefik v3 dynamic rules (honoring priority, listener
    /// protocol, Host/HostRegexp, Path/PathPrefix/PathRegexp, ClientIP, Headers, Method, Query).
    ///
    /// An error if that takes more work than `budget` allows, so that the route is unknown. Use the
    /// same one if a request is matched twice.
    ///
    /// Uses O(1) exact-host indexing merged in priority order with fallback rules, and decodes
    /// `%2F` / strips `:port` / canonicalizes `client_ip` once per request.
    #[cfg(feature = "pangolin")]
    pub fn find_traefik_route<'a>(
        &'a self,
        q: &TraefikRouteQuery<'a>,
        budget: &RegexBudget,
    ) -> Result<Option<RouteMatch<'a>>, RoutingLimit> {
        let index = if q.is_tls {
            &self.traefik_https_idx
        } else {
            &self.traefik_http_idx
        };
        let clean_host = q.host.map(crate::pangolin::rule::strip_host_port);
        let host_bucket: &[usize] = clean_host.and_then(|h| index.lookup_host(h)).unwrap_or(&[]);
        let fallback: &[usize] = &index.fallback;
        if host_bucket.is_empty() && fallback.is_empty() {
            return Ok(None);
        }
        let effective_path = crate::pangolin::rule::decode_encoded_slashes(q.path);
        let input = crate::pangolin::rule::RuleInput {
            host: clean_host,
            method: q.method,
            path: effective_path.as_ref(),
            headers: q.headers,
            query: q.query,
            client_ip: q.client_ip.to_canonical(),
            budget,
        };
        let try_route = |route_idx: usize| {
            let r = &self.traefik_routes[route_idx];
            let is_match = r.rule.matches_prepared(&input);
            if budget.is_exhausted() {
                return Err(routing_limit(&r.name, budget.is_spent_on_headers()));
            }
            Ok(is_match.then(|| RouteMatch {
                endpoint: &r.endpoint,
                params: SmallVec::new(),
                head_fallback_to_get: false,
            }))
        };

        // Fast path: when there are no hostless/HostRegexp fallback rules (common case), iterate
        // the exact-host bucket directly without merge logic.
        if fallback.is_empty() {
            for &route_idx in host_bucket {
                if let Some(found) = try_route(route_idx)? {
                    return Ok(Some(found));
                }
            }
            return Ok(None);
        }

        // Both slices hold strictly ascending indices into priority-sorted `self.traefik_routes`,
        // so merge-iterating by smallest index visits candidates in exact priority order.
        let (mut i, mut j) = (0usize, 0usize);
        while i < host_bucket.len() || j < fallback.len() {
            let route_idx = if i < host_bucket.len() && j < fallback.len() {
                let a = host_bucket[i];
                let b = fallback[j];
                if a <= b {
                    i += 1;
                    if a == b {
                        j += 1;
                    }
                    a
                } else {
                    j += 1;
                    b
                }
            } else if i < host_bucket.len() {
                let a = host_bucket[i];
                i += 1;
                a
            } else {
                let b = fallback[j];
                j += 1;
                b
            };
            if let Some(found) = try_route(route_idx)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    #[inline]
    fn table(&self, is_tls: bool) -> &RouterTable {
        if is_tls {
            self.https.as_ref().unwrap_or(&self.http)
        } else {
            &self.http
        }
    }

    /// Returns `true` when at least one route has host/subdomain scoping configured.
    #[inline]
    pub fn has_host_routes(&self) -> bool {
        #[cfg(feature = "pangolin")]
        if !self.traefik_routes.is_empty() {
            return true;
        }
        self.http.has_host_routes || self.https.as_ref().is_some_and(|t| t.has_host_routes)
    }

    /// The host to find a route for, or none if no route has one.
    #[inline]
    pub(crate) fn host_to_find<'h>(&self, host: Option<&'h str>) -> Option<&'h str> {
        host.filter(|_| self.has_host_routes())
    }

    /// Returns `true` when unscoped (hostless) routes or a `default_backend` exist.
    #[inline]
    pub fn has_unscoped_routes(&self) -> bool {
        !self.http.default_routes.is_empty()
            || self
                .https
                .as_ref()
                .is_some_and(|t| !t.default_routes.is_empty())
            || self.default_backend.is_some()
    }

    /// Returns `true` when `raw_host` matches any configured exact or wildcard host tier.
    /// An error if finding out takes too much work.
    pub fn host_is_configured(&self, raw_host: &str) -> Result<bool, RoutingLimit> {
        #[cfg(feature = "pangolin")]
        if !self.traefik_routes.is_empty() {
            let budget = RegexBudget::default();
            for r in &self.traefik_routes {
                match r.rule.matches_host_only(raw_host, &budget) {
                    Ok(true) => return Ok(true),
                    Ok(false) => {}
                    Err(_) => return Err(routing_limit(&r.name, false)),
                }
            }
            return Ok(false);
        }
        Ok(self.http.host_is_configured(raw_host)
            || self
                .https
                .as_ref()
                .is_some_and(|t| t.host_is_configured(raw_host)))
    }

    /// Return the configured catch-all `default_backend` (used only after explicit routes and 405 checks).
    #[inline]
    pub fn default_backend(&self) -> Option<&Arc<CompiledEndpoint>> {
        self.default_backend.as_ref()
    }

    /// The `default_backend`, unless the most specific pattern that matches `host` excludes it.
    #[inline]
    pub fn default_backend_for(
        &self,
        is_tls: bool,
        host: Option<&str>,
    ) -> Option<&Arc<CompiledEndpoint>> {
        self.default_backend
            .as_ref()
            .filter(|_| self.table(is_tls).allows_default_backend(host))
    }

    /// Match an incoming request against explicit routes (shared table / HTTP tier).
    #[inline]
    pub fn find<'a>(
        &'a self,
        host: Option<&str>,
        method: &Method,
        path: &'a str,
    ) -> Option<RouteMatch<'a>> {
        self.find_for_protocol(false, host, method, path)
    }

    /// Match an incoming request against explicit routes scoped to the listener's TLS state.
    #[inline]
    pub fn find_for_protocol<'a>(
        &'a self,
        is_tls: bool,
        host: Option<&str>,
        method: &Method,
        path: &'a str,
    ) -> Option<RouteMatch<'a>> {
        self.table(is_tls).find(host, method, path, None, None)
    }

    /// Match an incoming request evaluating host, listener protocol, method, path, header, and query predicates.
    #[inline]
    pub fn find_for_request<'a>(
        &'a self,
        is_tls: bool,
        host: Option<&str>,
        method: &Method,
        path: &'a str,
        headers: &HeaderMap,
        query: Option<&str>,
    ) -> Option<RouteMatch<'a>> {
        self.table(is_tls)
            .find(host, method, path, Some(headers), query)
    }

    /// Return all HTTP methods valid for `(host, path)` (used to populate the `Allow` header on 405).
    pub fn allowed_methods_for_path(&self, host: Option<&str>, path: &str) -> Vec<Method> {
        self.allowed_methods_for_path_protocol(false, host, path)
    }

    pub fn allowed_methods_for_path_protocol(
        &self,
        is_tls: bool,
        host: Option<&str>,
        path: &str,
    ) -> Vec<Method> {
        self.table(is_tls)
            .allowed_methods_for_path(host, path, None, None)
    }

    pub fn allowed_methods_for_request(
        &self,
        is_tls: bool,
        host: Option<&str>,
        path: &str,
        headers: &HeaderMap,
        query: Option<&str>,
    ) -> Vec<Method> {
        self.table(is_tls)
            .allowed_methods_for_path(host, path, Some(headers), query)
    }

    /// Resolve the target endpoint for an `OPTIONS` CORS preflight request.
    pub fn find_for_preflight(
        &self,
        host: Option<&str>,
        path: &str,
        requested_method: Option<&Method>,
    ) -> Option<&Arc<CompiledEndpoint>> {
        self.find_for_preflight_protocol(false, host, path, requested_method)
    }

    pub fn find_for_preflight_protocol(
        &self,
        is_tls: bool,
        host: Option<&str>,
        path: &str,
        requested_method: Option<&Method>,
    ) -> Option<&Arc<CompiledEndpoint>> {
        self.table(is_tls)
            .find_for_preflight(host, path, requested_method)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;
    use crate::metrics::Metrics;

    #[test]
    fn head_falls_back_to_get_and_allowed_methods_includes_head() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/items/{id}"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/items/{id}"
  - path: "/items/{id}"
    method: "POST"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/items/{id}"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let metrics = Arc::new(Metrics::new());
        let compiled = crate::config::compiled::CompiledGateway::compile(&cfg, &metrics).unwrap();
        let router = Router::build(&compiled.endpoints).unwrap();

        assert!(!router.has_host_routes());

        let head_match = router.find(None, &Method::HEAD, "/items/42").unwrap();
        assert!(head_match.head_fallback_to_get);
        assert_eq!(head_match.endpoint.method, "GET");

        let get_match = router.find(None, &Method::GET, "/items/42").unwrap();
        assert!(!get_match.head_fallback_to_get);

        assert!(router.find(None, &Method::DELETE, "/items/42").is_none());
        let allowed = router.allowed_methods_for_path(None, "/items/42");
        assert_eq!(allowed, vec![Method::GET, Method::HEAD, Method::POST]);
    }

    #[test]
    fn host_and_subdomain_precedence_and_isolation() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - hosts: ["api.example.com"]
    path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - hosts: ["admin.example.com"]
    path: "/v1/data"
    method: "POST"
    backends:
      - hosts: ["http://127.0.0.1:9002"]
  - hosts: ["*.tenant.example.com"]
    path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9003"]
  - hosts: ["*.example.com"]
    path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9004"]
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9005"]
  - path: "/shared"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9006"]
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let metrics = Arc::new(Metrics::new());
        let compiled = crate::config::compiled::CompiledGateway::compile(&cfg, &metrics).unwrap();
        let router = Router::build(&compiled.endpoints).unwrap();

        assert!(router.has_host_routes());

        // Exact host beats wildcard and default (case-insensitive, port-stripped, trailing dot stripped)
        let m = router
            .find(Some("API.Example.COM:8080"), &Method::GET, "/v1/data")
            .unwrap();
        assert_eq!(m.endpoint.backends[0].hosts[0], "http://127.0.0.1:9001");

        let m_fqdn = router
            .find(Some("api.example.com."), &Method::GET, "/v1/data")
            .unwrap();
        assert_eq!(
            m_fqdn.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9001"
        );

        // Longer wildcard suffix (*.tenant.example.com) beats shorter wildcard (*.example.com)
        let m_nested = router
            .find(Some("acme.tenant.example.com"), &Method::GET, "/v1/data")
            .unwrap();
        assert_eq!(
            m_nested.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9003"
        );

        // Multi-level subdomain under *.tenant.example.com also matches longest suffix
        let m_deep = router
            .find(Some("a.b.tenant.example.com"), &Method::GET, "/v1/data")
            .unwrap();
        assert_eq!(
            m_deep.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9003"
        );

        // Shorter wildcard (*.example.com) matches other subdomains
        let m_wild = router
            .find(Some("blog.example.com"), &Method::GET, "/v1/data")
            .unwrap();
        assert_eq!(
            m_wild.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9004"
        );

        // Apex domain does NOT match *.example.com; falls back to default route
        let m_apex = router
            .find(Some("example.com"), &Method::GET, "/v1/data")
            .unwrap();
        assert_eq!(
            m_apex.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9005"
        );

        // Unknown host falls back to default route
        let m_other = router
            .find(Some("other.org"), &Method::GET, "/v1/data")
            .unwrap();
        assert_eq!(
            m_other.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9005"
        );

        // Missing Host falls back to default route
        let m_none = router.find(None, &Method::GET, "/v1/data").unwrap();
        assert_eq!(
            m_none.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9005"
        );

        // Unmatched path on exact host falls through to default route
        let m_shared = router
            .find(Some("api.example.com"), &Method::GET, "/shared")
            .unwrap();
        assert_eq!(
            m_shared.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9006"
        );

        // Method isolation: POST /v1/data is only on admin.example.com, not api.example.com
        assert!(router
            .find(Some("api.example.com"), &Method::POST, "/v1/data")
            .is_none());
        let allowed_api = router.allowed_methods_for_path(Some("api.example.com"), "/v1/data");
        assert_eq!(allowed_api, vec![Method::GET, Method::HEAD]);

        let allowed_admin = router.allowed_methods_for_path(Some("admin.example.com"), "/v1/data");
        assert_eq!(allowed_admin, vec![Method::GET, Method::HEAD, Method::POST]);
    }

    #[test]
    fn normalize_request_host_handles_ports_ipv6_and_fqdn() {
        let norm = |s: &str| with_normalized_host(s, |h| Some(h.to_string()));
        assert_eq!(
            norm("API.Example.COM:8080").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(norm("api.example.com.").as_deref(), Some("api.example.com"));
        assert_eq!(norm("[::1]:8080").as_deref(), Some("[::1]"));
        assert_eq!(norm("[0:0:0:0:0:0:0:1]:443").as_deref(), Some("[::1]"));
        assert_eq!(norm("[2001:0DB8::1]").as_deref(), Some("[2001:db8::1]"));
        assert!(norm("").is_none());
        assert!(norm(":8080").is_none());
        assert!(norm("api.example.com:0").is_none());
        assert!(norm("api.example.com:+80").is_none());
        assert!(norm("[::1]:+443").is_none());
        assert!(norm("api.example.com:65536").is_none());
        assert!(norm("api.example.com:9999999999999").is_none());
        assert!(norm("api.example.com:abc").is_none());
        assert!(norm("[::1").is_none());
        assert!(norm("[::gggg]").is_none());
        // Adversarial injection / malformed labels
        assert!(norm(".example.com").is_none());
        assert!(norm("..example.com").is_none());
        assert!(norm("foo..example.com").is_none());
        assert!(norm("api.example.com..").is_none());
        assert!(norm("-bad.example.com").is_none());
        assert!(norm("bad-.example.com").is_none());
        assert!(norm("user@sub.example.com").is_none());
        assert!(norm("evil.com/x.example.com").is_none());
        assert!(norm("//evil.com/path?.example.com").is_none());
        assert!(norm(" api.example.com").is_none());
        // Length limits enforced even for all-lowercase hosts (anti-DoS)
        let huge_lower = "a.".repeat(2000) + "example.com";
        assert!(norm(&huge_lower).is_none());
        let overlong_label = format!("{}.example.com", "a".repeat(64));
        assert!(norm(&overlong_label).is_none());
    }

    #[test]
    fn ipv6_canonical_matching_any_precedence_and_preflight_host_precedence() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - hosts: ["[0:0:0:0:0:0:0:1]"]
    path: "/v6"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - hosts: ["api.example.com"]
    path: "/items"
    method: "ANY"
    cors:
      disabled: true
    backends:
      - hosts: ["http://127.0.0.1:9002"]
  - path: "/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9003"]
  - hosts: ["strict.example.com"]
    path: "/preflight"
    method: "GET"
    cors:
      disabled: true
    backends:
      - hosts: ["http://127.0.0.1:9004"]
  - path: "/preflight"
    method: "OPTIONS"
    cors:
      allow_origins: ["*"]
    backends:
      - hosts: ["http://127.0.0.1:9005"]
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let metrics = Arc::new(Metrics::new());
        let compiled = crate::config::compiled::CompiledGateway::compile(&cfg, &metrics).unwrap();
        let router = Router::build(&compiled.endpoints).unwrap();

        // Canonical IPv6 matches non-canonical config and vice versa
        let m_v6 = router
            .find(Some("[::1]:8080"), &Method::GET, "/v6")
            .unwrap();
        assert_eq!(m_v6.endpoint.backends[0].hosts[0], "http://127.0.0.1:9001");

        // Exact host ANY beats default GET
        let m_any = router
            .find(Some("api.example.com"), &Method::GET, "/items")
            .unwrap();
        assert_eq!(m_any.endpoint.backends[0].hosts[0], "http://127.0.0.1:9002");

        // Preflight fallback: exact host GET (cors disabled) beats default OPTIONS (cors *)
        let pf = router
            .find_for_preflight(
                Some("strict.example.com"),
                "/preflight",
                Some(&Method::DELETE),
            )
            .unwrap();
        assert!(
            pf.cors.is_none(),
            "exact host endpoint must win over lower-tier OPTIONS in find_for_preflight"
        );
        assert_eq!(pf.backends[0].hosts[0], "http://127.0.0.1:9004");

        let pf_none = router
            .find_for_preflight(Some("strict.example.com"), "/preflight", None)
            .unwrap();
        assert!(pf_none.cors.is_none());
        assert_eq!(pf_none.backends[0].hosts[0], "http://127.0.0.1:9004");
    }

    #[test]
    fn k8s_prefix_exact_precedence_and_default_backend() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
default_backend:
  hosts: ["http://127.0.0.1:9999"]
endpoints:
  - path: "/api"
    path_type: "exact"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - path: "/api"
    path_type: "prefix"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9002"]
  - path: "/api/v1/"
    path_type: "prefix"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9003"]
  - path: "/any-prefix"
    path_type: "prefix"
    method: "ANY"
    backends:
      - hosts: ["http://127.0.0.1:9004"]
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let metrics = Arc::new(Metrics::new());
        let compiled = crate::config::compiled::CompiledGateway::compile(&cfg, &metrics).unwrap();
        let router = Router::build_with_default_backend(
            &compiled.endpoints,
            compiled.default_backend.clone(),
        )
        .unwrap();

        // Exact /api beats Prefix /api
        let m_exact = router.find(None, &Method::GET, "/api").unwrap();
        assert_eq!(
            m_exact.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9001"
        );

        // /api/ and /api/v2 match Prefix /api
        let m_slash = router.find(None, &Method::GET, "/api/").unwrap();
        assert_eq!(
            m_slash.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9002"
        );
        let m_v2 = router.find(None, &Method::GET, "/api/v2/items").unwrap();
        assert_eq!(m_v2.endpoint.backends[0].hosts[0], "http://127.0.0.1:9002");

        // Longest prefix /api/v1 beats /api (trailing slash normalized)
        let m_v1 = router.find(None, &Method::GET, "/api/v1").unwrap();
        assert_eq!(m_v1.endpoint.backends[0].hosts[0], "http://127.0.0.1:9003");
        let m_v1_sub = router.find(None, &Method::GET, "/api/v1/users").unwrap();
        assert_eq!(
            m_v1_sub.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9003"
        );

        // Segment boundary: /api/v10 must NOT match /api/v1, falls back to /api
        let m_v10 = router.find(None, &Method::GET, "/api/v10/users").unwrap();
        assert_eq!(m_v10.endpoint.backends[0].hosts[0], "http://127.0.0.1:9002");

        // Segment boundary: /apiv2 must NOT match /api -> find returns None, default_backend catches it
        assert!(router.find(None, &Method::GET, "/apiv2").is_none());
        let def_ep = router.default_backend().unwrap();
        assert_eq!(def_ep.backends[0].hosts[0], "http://127.0.0.1:9999");
        assert_eq!(&*def_ep.metrics_key, "DEFAULT");
        // Method mismatch on /api still reports GET/HEAD in allowed_methods_for_path (for 405)
        assert!(router.find(None, &Method::POST, "/api").is_none());
        let allowed = router.allowed_methods_for_path(None, "/api");
        assert!(allowed.contains(&Method::GET));
        assert!(allowed.contains(&Method::HEAD));

        // HEAD falls back to GET on Prefix routes
        let m_head = router.find(None, &Method::HEAD, "/api/v1/users").unwrap();
        assert_eq!(
            m_head.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9003"
        );
        assert!(m_head.head_fallback_to_get);

        // ANY prefix matches POST
        let m_any = router.find(None, &Method::POST, "/any-prefix/x").unwrap();
        assert_eq!(m_any.endpoint.backends[0].hosts[0], "http://127.0.0.1:9004");

        // Distinct metrics keys for Exact /api vs Prefix /api
        assert_ne!(m_exact.endpoint.metrics_key, m_slash.endpoint.metrics_key);
    }

    #[test]
    fn gateway_api_header_query_matching_and_precedence() {
        let yaml = r#"
version: 1
endpoints:
  - path: /items
    path_type: prefix
    method: ANY
    backends:
      - hosts: ["http://127.0.0.1:9100"]
  - path: /items
    path_type: prefix
    method: ANY
    match_query_params:
      - name: version
        value: "v2 beta"
    backends:
      - hosts: ["http://127.0.0.1:9101"]
  - path: /items
    path_type: prefix
    method: ANY
    match_headers:
      - name: X-Env
        value: canary
    backends:
      - hosts: ["http://127.0.0.1:9102"]
  - path: /items
    path_type: prefix
    method: ANY
    match_headers:
      - name: X-Env
        value: canary
    match_query_params:
      - name: version
        value: "v2 beta"
    backends:
      - hosts: ["http://127.0.0.1:9103"]
"#;
        let cfg: GatewayConfig = serde_saphyr::from_str(yaml).unwrap();
        crate::config::validate::validate_config(&cfg).unwrap();
        let metrics = Metrics::new();
        let compiled = crate::config::compiled::CompiledGateway::compile(&cfg, &metrics).unwrap();
        let router = Router::build(&compiled.endpoints).unwrap();

        let empty = HeaderMap::new();
        let m_def = router
            .find_for_request(false, None, &Method::GET, "/items/1", &empty, None)
            .unwrap();
        assert_eq!(m_def.endpoint.backends[0].hosts[0], "http://127.0.0.1:9100");

        // Percent-decoded query value matches, and Gateway API FIRST-value-only semantics apply
        let m_q = router
            .find_for_request(
                false,
                None,
                &Method::GET,
                "/items/1",
                &empty,
                Some("version=v2%20beta&version=v1"),
            )
            .unwrap();
        assert_eq!(m_q.endpoint.backends[0].hosts[0], "http://127.0.0.1:9101");

        let m_q_first_mismatch = router
            .find_for_request(
                false,
                None,
                &Method::GET,
                "/items/1",
                &empty,
                Some("version=v1&version=v2%20beta"),
            )
            .unwrap();
        assert_eq!(
            m_q_first_mismatch.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9100"
        );

        // Header match beats query-only match; header+query beats header-only
        let mut canary_hdrs = HeaderMap::new();
        canary_hdrs.append("x-env", http::HeaderValue::from_static("stable"));
        canary_hdrs.append("x-env", http::HeaderValue::from_static("canary"));
        let m_h = router
            .find_for_request(false, None, &Method::GET, "/items/1", &canary_hdrs, None)
            .unwrap();
        assert_eq!(m_h.endpoint.backends[0].hosts[0], "http://127.0.0.1:9102");

        let m_hq = router
            .find_for_request(
                false,
                None,
                &Method::GET,
                "/items/1",
                &canary_hdrs,
                Some("version=v2%20beta"),
            )
            .unwrap();
        assert_eq!(m_hq.endpoint.backends[0].hosts[0], "http://127.0.0.1:9103");
    }

    #[test]
    fn exact_early_exit_and_prefix_pruning_preserve_gateway_precedence() {
        let yaml = r#"
endpoints:
  - path: /exact
    path_type: exact
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:9201"] }]
  - path: /exact
    path_type: exact
    method: ANY
    match_headers: [{ name: x-env, value: canary }]
    backends: [{ hosts: ["http://127.0.0.1:9202"] }]
  - path: /
    path_type: prefix
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:9203"] }]
  - path: /api
    path_type: prefix
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:9204"] }]
  - path: /api
    path_type: prefix
    method: ANY
    match_headers: [{ name: x-env, value: canary }]
    backends: [{ hosts: ["http://127.0.0.1:9205"] }]
  - path: /api/v1
    path_type: prefix
    method: ANY
    backends: [{ hosts: ["http://127.0.0.1:9206"] }]
  - path: /head
    path_type: prefix
    method: HEAD
    backends: [{ hosts: ["http://127.0.0.1:9207"] }]
  - path: /head/v1
    path_type: prefix
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:9208"] }]
  - path: /head/v1/deep
    path_type: prefix
    method: ANY
    backends: [{ hosts: ["http://127.0.0.1:9209"] }]
"#;
        let cfg: GatewayConfig = serde_saphyr::from_str(yaml).unwrap();
        let metrics = Metrics::new();
        let compiled = crate::config::compiled::CompiledGateway::compile(&cfg, &metrics).unwrap();
        let router = Router::build(&compiled.endpoints).unwrap();

        let mut canary = HeaderMap::new();
        canary.insert("x-env", http::HeaderValue::from_static("canary"));

        // Exact: explicit GET beats ANY even when ANY has header match; HEAD->GET beats ANY; POST hits ANY
        let m_exact_get = router
            .find_for_request(false, None, &Method::GET, "/exact", &canary, None)
            .unwrap();
        assert_eq!(
            m_exact_get.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9201"
        );
        assert!(!m_exact_get.head_fallback_to_get);

        let m_exact_head = router
            .find_for_request(false, None, &Method::HEAD, "/exact", &canary, None)
            .unwrap();
        assert_eq!(
            m_exact_head.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9201"
        );
        assert!(m_exact_head.head_fallback_to_get);

        let m_exact_post = router
            .find_for_request(false, None, &Method::POST, "/exact", &canary, None)
            .unwrap();
        assert_eq!(
            m_exact_post.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9202"
        );

        // Prefix "/": len=1 > min_len_exclusive=0 must still match
        let m_root = router
            .find_for_request(false, None, &Method::GET, "/other", &canary, None)
            .unwrap();
        assert_eq!(
            m_root.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9203"
        );

        // Equal-length prefix: explicit GET /api beats ANY /api+header
        let m_api = router
            .find_for_request(false, None, &Method::GET, "/api/x", &canary, None)
            .unwrap();
        assert_eq!(m_api.endpoint.backends[0].hosts[0], "http://127.0.0.1:9204");

        // Strictly longer ANY /api/v1 beats shorter GET /api
        let m_api_v1 = router
            .find_for_request(false, None, &Method::GET, "/api/v1/x", &canary, None)
            .unwrap();
        assert_eq!(
            m_api_v1.endpoint.backends[0].hosts[0],
            "http://127.0.0.1:9206"
        );

        // HEAD prefix tier progression: HEAD /head < GET /head/v1 < ANY /head/v1/deep
        let m_h0 = router
            .find_for_request(false, None, &Method::HEAD, "/head/a", &canary, None)
            .unwrap();
        assert_eq!(m_h0.endpoint.backends[0].hosts[0], "http://127.0.0.1:9207");
        assert!(!m_h0.head_fallback_to_get);

        let m_h1 = router
            .find_for_request(false, None, &Method::HEAD, "/head/v1/a", &canary, None)
            .unwrap();
        assert_eq!(m_h1.endpoint.backends[0].hosts[0], "http://127.0.0.1:9208");
        assert!(m_h1.head_fallback_to_get);

        let m_h2 = router
            .find_for_request(false, None, &Method::HEAD, "/head/v1/deep/a", &canary, None)
            .unwrap();
        assert_eq!(m_h2.endpoint.backends[0].hosts[0], "http://127.0.0.1:9209");
        assert!(!m_h2.head_fallback_to_get);
    }

    #[test]
    fn scopes_stop_a_request_from_reaching_less_specific_hosts() {
        let yaml = r#"
default_backend: { hosts: ["http://127.0.0.1:9000"] }
endpoints:
  - { hosts: ["a.example.com"], path: /a, path_type: prefix, backends: [{ hosts: ["http://127.0.0.1:9001"] }] }
  - { hosts: ["*.example.com"], path: /, path_type: prefix, backends: [{ hosts: ["http://127.0.0.1:9002"] }] }
  - { hosts: ["*.com"], path: /, path_type: prefix, backends: [{ hosts: ["http://127.0.0.1:9003"] }] }
  - { path: /, path_type: prefix, backends: [{ hosts: ["http://127.0.0.1:9004"] }] }
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let compiled =
            crate::config::compiled::CompiledGateway::compile(&cfg, &Metrics::new()).unwrap();
        let build = |entries: &[(Option<&str>, u32, bool)]| {
            let http = entries
                .iter()
                .map(|(host, id, default_backend)| {
                    let scope = HostScope {
                        is_one_label: false,
                        id: *id,
                        default_backend: *default_backend,
                    };
                    (host.map(str::to_string), scope)
                })
                .collect();
            let scopes = HostScopes {
                http,
                https: BTreeMap::new(),
            };
            let default = compiled.default_backend.clone();
            Router::build_scoped(&compiled.endpoints, default, Some(&scopes)).unwrap()
        };
        let port = |router: &Router, tls: bool, host: &str, path: &str| {
            let (host, path) = (Some(host), path.to_string());
            router
                .find_for_protocol(tls, host, &Method::GET, &path)
                .map(|m| m.endpoint.backends[0].hosts[0][17..].to_string())
        };

        let router = build(&[
            (Some("a.example.com"), 1, true),
            (Some("*.example.com"), 2, true),
            (Some("empty.example.com"), 3, false),
            (Some("*.com"), 1, true),
        ]);
        assert_eq!(port(&router, false, "a.example.com", "/a").unwrap(), "9001");
        // The pattern in between belongs to another scope, the widest one to the same.
        assert_eq!(port(&router, false, "a.example.com", "/b").unwrap(), "9003");
        assert_eq!(port(&router, false, "b.example.com", "/").unwrap(), "9002");
        assert_eq!(port(&router, false, "empty.example.com", "/"), None);
        assert!(router.http.empty_hosts.contains_key("empty.example.com"));
        assert_eq!(router.http.exact_hosts.len(), 1);
        assert!(router
            .allowed_methods_for_path(Some("empty.example.com"), "/")
            .is_empty());
        assert!(router
            .find_for_preflight(Some("empty.example.com"), "/", None)
            .is_none());
        assert_eq!(port(&router, false, "other.org", "/").unwrap(), "9004");
        assert!(router
            .default_backend_for(false, Some("empty.example.com"))
            .is_none());
        assert!(router
            .default_backend_for(false, Some("a.example.com"))
            .is_some());
        assert!(router.default_backend_for(false, None).is_some());

        // Patterns without routes pass a request on to wider ones of their scope only.
        let router = build(&[
            (Some("empty.example.com"), 2, true),
            (Some("*.example.com"), 2, true),
            (Some("*.empty.org"), 3, false),
            (Some("*.b.empty.org"), 4, false),
        ]);
        assert_eq!(
            port(&router, false, "empty.example.com", "/").unwrap(),
            "9002"
        );
        assert_eq!(port(&router, false, "a.empty.org", "/"), None);
        assert_eq!(port(&router, false, "a.b.empty.org", "/"), None);
        assert_eq!(router.host_is_configured("a.empty.org"), Ok(true));
        assert!(router
            .default_backend_for(false, Some("a.b.empty.org"))
            .is_none());

        // The other protocol has no scopes.
        assert_eq!(port(&router, true, "a.example.com", "/b").unwrap(), "9002");
        assert!(router
            .default_backend_for(true, Some("empty.example.com"))
            .is_some());
    }

    #[test]
    fn a_host_with_one_route_stays_small() {
        assert!(std::mem::size_of::<MethodRouter>() <= 1200);
    }
}
