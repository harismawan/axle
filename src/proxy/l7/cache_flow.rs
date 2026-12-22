use super::{
    build_forwarding_headers, error_json, extract_request_host, extract_trusted_xf_host,
    finalize_buffered_response, resolve_effective_scheme, GatewayState, ProxyBody,
    RequestDispatchCtx, UpstreamCachePolicy,
};
use crate::config::compiled::{CompiledEndpoint, HeaderFilter};
use crate::config::OutputEncoding;
use crate::middleware::cache::{
    CacheLookup, CachedResponse, CoalesceOutcome, CoalesceRole, InFlightLeader, ResponseCache,
};
use crate::middleware::compression::CompiledCompression;
use crate::proxy::l7::aggregate::execute_aggregate;
use crate::proxy::l7::byte_range;
use crate::proxy::l7::client::{
    is_forwarding_header, is_hop_by_hop_header, parse_connection_headers,
};
use crate::proxy::l7::passthrough::{
    execute_passthrough, PassthroughBody, PassthroughOpts, PassthroughReqBody, WsUpgradeMode,
};
use crate::proxy::l7::upstream::{self, UpstreamRequestCtx, UpstreamRuntime};
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT_RANGES, AGE, AUTHORIZATION, CACHE_CONTROL,
    CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, HOST, LAST_MODIFIED,
    SET_COOKIE, VARY,
};
use http::{Method, Response, StatusCode};
use smallvec::SmallVec;
use std::sync::Arc;
use std::time::Duration;
use tracing::Instrument as _;

/// Quote-aware RFC 9111 `Cache-Control` directive iterator (yields `(name, optional_value)`
/// without splitting commas inside quoted-strings like `no-cache="Set-Cookie, Authorization"`).
/// Returns `false` if a quoted string is unterminated so callers fail closed.
fn for_each_cache_control_directive<'a>(
    s: &'a str,
    mut f: impl FnMut(&'a str, Option<&'a str>),
) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut eq_pos: Option<usize> = None;
        let mut in_quotes = false;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if in_quotes => {
                    if i + 1 >= bytes.len() {
                        return false;
                    }
                    i += 2;
                }
                b'"' => {
                    in_quotes = !in_quotes;
                    i += 1;
                }
                b'=' if !in_quotes && eq_pos.is_none() => {
                    eq_pos = Some(i);
                    i += 1;
                }
                b',' if !in_quotes => break,
                _ => i += 1,
            }
        }
        if in_quotes {
            return false;
        }
        let (name, val) = match eq_pos {
            Some(eq) => {
                let k = s[start..eq].trim();
                let mut v = s[eq + 1..i].trim();
                if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                    v = &v[1..v.len() - 1];
                }
                (k, Some(v))
            }
            None => (s[start..i].trim(), None),
        };
        if !name.is_empty() {
            f(name, val);
        }
    }
    true
}

/// Parse RFC 9111 §5.1 `Age` header value(s) in whole seconds, splitting proxy-folded commas and
/// taking the conservative maximum. Returns `None` on malformed/non-UTF8 `Age` (fail closed).
fn parse_age_header(headers: &HeaderMap) -> Option<u64> {
    let mut max_age = 0u64;
    for hv in headers.get_all(AGE) {
        let s = hv.to_str().ok()?;
        for part in s.split(',') {
            let t = part.trim();
            if t.is_empty() {
                continue;
            }
            if !t.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let secs = t.parse::<u64>().unwrap_or(u64::MAX);
            max_age = max_age.max(secs);
        }
    }
    Some(max_age)
}

/// Parse RFC 9111 §3 / §4.2 / §5.2.2 shared response cacheability, effective `s-maxage`/`max-age`
/// freshness remaining (after subtracting incoming `Age`), revalidation requirements, and
/// `Authorization` opt-in directives. Fails closed on malformed headers/quotes/negative max-age.
pub(super) fn parse_response_cache_control(headers: &HeaderMap) -> UpstreamCachePolicy {
    // RFC 9111 §3.3: partial content (`Content-Range`) and `Set-Cookie` responses must not be
    // stored in the full-representation response cache.
    if headers.contains_key(SET_COOKIE) || headers.contains_key(CONTENT_RANGE) {
        return UpstreamCachePolicy::uncacheable();
    }
    for val in headers.get_all(VARY) {
        let Ok(s) = val.to_str() else {
            return UpstreamCachePolicy::uncacheable();
        };
        if s.split(',').any(|t| t.trim() == "*") {
            return UpstreamCachePolicy::uncacheable();
        }
    }

    let Some(initial_age_secs) = parse_age_header(headers) else {
        return UpstreamCachePolicy::uncacheable();
    };

    let mut s_maxage: Option<u64> = None;
    let mut max_age: Option<u64> = None;
    let mut has_public = false;
    let mut has_must_revalidate = false;
    let mut has_proxy_revalidate = false;
    let mut forbidden = false;

    for val in headers.get_all(CACHE_CONTROL) {
        let Ok(s) = val.to_str() else {
            return UpstreamCachePolicy::uncacheable();
        };
        let well_formed = for_each_cache_control_directive(s, |name, opt_val| {
            if forbidden {
                return;
            }
            if name.eq_ignore_ascii_case("no-store")
                || name.eq_ignore_ascii_case("private")
                || name.eq_ignore_ascii_case("no-cache")
            {
                forbidden = true;
                return;
            }
            if name.eq_ignore_ascii_case("public") {
                has_public = true;
                return;
            }
            if name.eq_ignore_ascii_case("must-revalidate") {
                has_must_revalidate = true;
                return;
            }
            if name.eq_ignore_ascii_case("proxy-revalidate") {
                has_proxy_revalidate = true;
                return;
            }
            if name.eq_ignore_ascii_case("s-maxage") {
                // Fail closed: missing, negative, or non-digit `s-maxage` is treated as 0 (expired).
                let secs = opt_val
                    .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                    .map_or(0, |v| v.parse::<u64>().unwrap_or(u64::MAX));
                s_maxage = Some(s_maxage.map_or(secs, |prev| prev.min(secs)));
                return;
            }
            if name.eq_ignore_ascii_case("max-age") {
                // Fail closed: missing, negative (`max-age=-1`), or non-digit `max-age` is 0.
                let secs = opt_val
                    .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                    .map_or(0, |v| v.parse::<u64>().unwrap_or(u64::MAX));
                max_age = Some(max_age.map_or(secs, |prev| prev.min(secs)));
            }
        });
        if !well_formed || forbidden {
            return UpstreamCachePolicy::uncacheable();
        }
    }

    // RFC 9111 §5.2.2.10: `s-maxage` takes precedence over `max-age` for shared caches and
    // incorporates the semantics of `proxy-revalidate`.
    let effective_max_age = if let Some(secs) = s_maxage.or(max_age) {
        let remaining = secs.saturating_sub(initial_age_secs);
        if remaining == 0 {
            return UpstreamCachePolicy::uncacheable();
        }
        Some(Duration::from_secs(remaining))
    } else {
        None
    };

    let must_revalidate = has_must_revalidate || has_proxy_revalidate || s_maxage.is_some();
    // RFC 9111 §3.5: shared caching of `Authorization` requests is permitted only on explicit
    // `public`, positive `s-maxage`, or `must-revalidate` paired with explicit origin freshness.
    let allow_shared_with_auth =
        has_public || s_maxage.is_some() || (has_must_revalidate && effective_max_age.is_some());

    UpstreamCachePolicy {
        cacheable: true,
        max_age: effective_max_age,
        initial_age_secs,
        allow_shared_with_auth,
        must_revalidate,
    }
}

/// Returns `false` if response headers forbid shared caching:
/// `Set-Cookie`, `Vary: *`, or `Cache-Control` `no-store`, `private`, `no-cache`,
/// `max-age=0`, or `s-maxage=0` (RFC 9111 §4.1 & §5.2.2).
pub fn is_response_cacheable(headers: &HeaderMap) -> bool {
    parse_response_cache_control(headers).cacheable
}

/// Returns `true` if `name` is excluded from cache keys (and therefore unsafe to `Vary` on).
#[inline]
fn is_excluded_from_cache_key(
    name: &HeaderName,
    req_id_header: &HeaderName,
    is_json: bool,
    conn_nominated: &[HeaderName],
    remove_request_headers: &[HeaderName],
) -> bool {
    let lower = name.as_str();
    name == req_id_header
        || is_hop_by_hop_header(lower)
        || is_forwarding_header(lower)
        || (is_json && lower == "accept-encoding")
        || conn_nominated.contains(name)
        || (!remove_request_headers.is_empty() && remove_request_headers.contains(name))
}

/// Endpoint-aware RFC 9111 cache policy evaluation: rejects non-2xx or `206 Partial Content`
/// statuses and responses carrying `Vary` header names (other than `Accept-Encoding`, which is
/// handled by lazy variant memoization) that are not actually incorporated into `build_cache_key`
/// for this endpoint.
pub(crate) fn evaluate_response_cache_policy_for_endpoint(
    status: StatusCode,
    headers: &HeaderMap,
    endpoint: &CompiledEndpoint,
    req_id_header: &HeaderName,
    req_headers: &HeaderMap,
) -> UpstreamCachePolicy {
    if !status.is_success() || status == StatusCode::PARTIAL_CONTENT {
        return UpstreamCachePolicy::uncacheable();
    }
    let policy = parse_response_cache_control(headers);
    if !policy.cacheable {
        return UpstreamCachePolicy::uncacheable();
    }
    let mut conn_nominated: Option<SmallVec<[HeaderName; 4]>> = None;
    let is_json = endpoint.output_encoding == OutputEncoding::Json;
    for val in headers.get_all(VARY) {
        let Ok(s) = val.to_str() else {
            return UpstreamCachePolicy::uncacheable();
        };
        for token in s.split(',') {
            let name = token.trim();
            if name.is_empty() || name.eq_ignore_ascii_case("accept-encoding") {
                continue;
            }
            let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) else {
                return UpstreamCachePolicy::uncacheable();
            };
            if hn == HOST && (endpoint.has_preserve_host || endpoint.cache_varies_by_host) {
                continue;
            }
            // Only explicit AllowList headers are serialized into `build_cache_key`; `HeaderFilter::All`
            // does not enumerate arbitrary request headers into the key, so fail closed on `Vary`.
            if !matches!(endpoint.input_headers, HeaderFilter::AllowList { .. })
                || !endpoint.input_headers.allows(&hn)
            {
                return UpstreamCachePolicy::uncacheable();
            }
            let nominated =
                conn_nominated.get_or_insert_with(|| parse_connection_headers(req_headers));
            if is_excluded_from_cache_key(
                &hn,
                req_id_header,
                is_json,
                nominated,
                &endpoint.remove_request_headers,
            ) {
                return UpstreamCachePolicy::uncacheable();
            }
        }
    }
    policy
}

/// Build a deterministic cache key including method, path, filtered query, and allowlisted
/// forwarded request headers (always excluding `request_id_header`).
pub(super) fn build_cache_key(
    endpoint: &CompiledEndpoint,
    effective_method: &Method,
    parts: &http::request::Parts,
    req_headers: &HeaderMap,
    filtered_query: Option<&str>,
    ctx: &RequestDispatchCtx<'_>,
) -> String {
    let req_id_header = ctx.req_id_header;
    let is_trusted_proxy = ctx.is_l7_trusted;
    let is_tls = ctx.is_tls;
    let path = parts.uri.path();
    let mut key = String::with_capacity(path.len() + 64);
    key.push_str(effective_method.as_str());
    key.push(':');
    key.push_str(path);
    if let Some(q) = filtered_query {
        key.push('?');
        key.push_str(q);
    }
    if endpoint.listener_protocol.is_none() {
        key.push_str("\nproto:");
        key.push_str(resolve_effective_scheme(parts, is_tls, is_trusted_proxy));
    }

    if let HeaderFilter::AllowList { sorted, .. } = &endpoint.input_headers {
        let conn_nominated = parse_connection_headers(req_headers);
        let is_json = endpoint.output_encoding == OutputEncoding::Json;
        for name in sorted {
            if is_excluded_from_cache_key(
                name,
                req_id_header,
                is_json,
                &conn_nominated,
                &endpoint.remove_request_headers,
            ) {
                continue;
            }
            let lower = name.as_str();
            for val in req_headers.get_all(name) {
                key.push('\n');
                key.push_str(lower);
                key.push(':');
                key.push_str(&String::from_utf8_lossy(val.as_bytes()));
            }
        }
    }

    if endpoint.has_preserve_host {
        if let Some(hv) = parts.headers.get(HOST) {
            key.push_str("\nhost:");
            for ch in String::from_utf8_lossy(hv.as_bytes()).chars() {
                key.push(ch.to_ascii_lowercase());
            }
        } else if let Some(auth) = parts.uri.authority() {
            key.push_str("\nhost:");
            for ch in auth.as_str().chars() {
                key.push(ch.to_ascii_lowercase());
            }
        }
    } else if endpoint.cache_varies_by_host {
        if let Some(raw_host) = extract_request_host(parts) {
            let appended = crate::router::with_normalized_host(raw_host, |norm| {
                key.push_str("\nhost:");
                key.push_str(norm);
                Some(())
            });
            if appended.is_none() {
                key.push_str("\nhost:");
                for ch in raw_host.chars() {
                    key.push(ch.to_ascii_lowercase());
                }
            }
        }
    }

    if is_trusted_proxy {
        if let Some(xfh) = extract_trusted_xf_host(&parts.headers) {
            key.push_str("\nxfh:");
            for ch in xfh.chars() {
                key.push(ch.to_ascii_lowercase());
            }
        }
    }

    key
}

pub(super) enum CachePayload<'a> {
    Owned(HeaderMap, Bytes),
    Borrowed(&'a HeaderMap, &'a Bytes),
}

impl CachePayload<'_> {
    #[inline]
    fn headers(&self) -> &HeaderMap {
        match self {
            Self::Owned(h, _) => h,
            Self::Borrowed(h, _) => h,
        }
    }

    #[inline]
    fn into_owned(self) -> (HeaderMap, Bytes) {
        match self {
            Self::Owned(h, b) => (h, b),
            Self::Borrowed(h, b) => (h.clone(), b.clone()),
        }
    }
}

pub(super) struct CacheStoreCandidate<'a> {
    pub status: StatusCode,
    pub payload: CachePayload<'a>,
    pub upstream_policy: UpstreamCachePolicy,
    pub req_id_header: &'a HeaderName,
    pub req_headers: &'a HeaderMap,
    pub req_has_authorization: bool,
}

/// Insert a cacheable buffered response into L1 (and L2 cluster cache when enabled), honoring
/// RFC 9111 `s-maxage`/`max-age` TTL clamping, incoming `Age`, and RFC 9111 §3.5 `Authorization`
/// restrictions. Defers cloning borrowed payloads until all cacheability checks pass.
#[inline]
pub(super) fn try_store_cache_entry(
    endpoint: &CompiledEndpoint,
    cache: &ResponseCache,
    key: String,
    candidate: CacheStoreCandidate<'_>,
) -> Option<Arc<CachedResponse>> {
    let CacheStoreCandidate {
        status,
        payload,
        upstream_policy,
        req_id_header,
        req_headers,
        req_has_authorization,
    } = candidate;
    if !status.is_success() || status == StatusCode::PARTIAL_CONTENT || !upstream_policy.cacheable {
        return None;
    }
    let final_headers = payload.headers();
    let final_policy = evaluate_response_cache_policy_for_endpoint(
        status,
        final_headers,
        endpoint,
        req_id_header,
        req_headers,
    );
    let effective = upstream_policy
        .combine_with_final_headers(final_policy, final_headers.contains_key(CACHE_CONTROL));
    if !effective.cacheable {
        return None;
    }
    // RFC 9111 §3.5: shared caches MUST NOT store responses to requests carrying `Authorization`
    // unless the response explicitly opts in via `public`, `s-maxage`, or `must-revalidate` with
    // explicit freshness.
    if req_has_authorization && !effective.allow_shared_with_auth {
        return None;
    }
    let fresh_for = effective
        .max_age
        .map_or_else(|| cache.ttl(), |m| cache.ttl().min(m));
    if fresh_for.is_zero() {
        return None;
    }
    let stale_for = if effective.must_revalidate {
        Duration::ZERO
    } else {
        cache.stale_while_revalidate()
    };
    let (headers, body) = payload.into_owned();
    let insert_meta = crate::middleware::cache::CacheInsertMeta {
        fresh_for,
        stale_for,
        initial_age_secs: effective.initial_age_secs,
        allow_shared_with_auth: effective.allow_shared_with_auth,
        must_revalidate: effective.must_revalidate,
    };
    if let Some(cluster_cache) = &endpoint.cluster_cache {
        let entry = cache.insert_with_metadata(key.clone(), status, headers, body, insert_meta);
        if let Some(e) = &entry {
            cluster_cache.put_detached(&key, e);
        }
        entry
    } else {
        cache.insert_with_metadata(key, status, headers, body, insert_meta)
    }
}

#[inline]
pub(super) fn complete_coalesce_leader(
    leader: InFlightLeader,
    stored_entry: Option<Arc<CachedResponse>>,
) {
    if let Some(entry) = stored_entry {
        leader.complete_cached(entry);
    } else {
        leader.complete_uncacheable();
    }
}

pub(super) enum CacheMissResolution {
    Serve(Response<ProxyBody>),
    FetchAsLeader(InFlightLeader),
    FetchUncoalesced,
}

pub(super) struct CacheMissReq<'a> {
    pub key: &'a str,
    pub parts: &'a http::request::Parts,
    pub effective_path: &'a str,
    pub req_headers: &'a HeaderMap,
    pub upstream_method: &'a Method,
    pub propagated_headers: &'a SmallVec<[(HeaderName, HeaderValue); 4]>,
    pub params: &'a [(&'a str, &'a str)],
    pub filtered_query: Option<&'a str>,
    pub is_head: bool,
    pub endpoint_deadline: tokio::time::Instant,
}

#[inline(never)]
pub(super) async fn resolve_cache_miss_or_stale(
    state: &GatewayState,
    endpoint: &Arc<CompiledEndpoint>,
    cache: &Arc<ResponseCache>,
    initial: CacheLookup,
    ctx: &RequestDispatchCtx<'_>,
    req: &CacheMissReq<'_>,
) -> CacheMissResolution {
    let mut lookup = initial;
    let mut counted_miss = false;

    loop {
        match lookup {
            CacheLookup::Fresh(cached) => {
                state.metrics.inc_cache_hit();
                let resp =
                    build_cached_response(endpoint, req.req_headers, req.is_head, &cached, "HIT")
                        .await;
                return CacheMissResolution::Serve(resp);
            }
            CacheLookup::Stale(stale) => {
                state.metrics.inc_cache_stale();
                if tokio::runtime::Handle::try_current().is_ok() {
                    if let Some(leader) = cache.try_begin_background_refresh(req.key) {
                        let forwarding_headers = build_forwarding_headers(
                            req.parts,
                            ctx.peer_ip,
                            ctx.peer_ip_header,
                            ctx.client_ip,
                            ctx.is_l7_trusted,
                            ctx.is_tls,
                            !endpoint.has_preserve_host,
                        );
                        spawn_swr_background_refresh(
                            state,
                            Arc::clone(endpoint),
                            Arc::clone(cache),
                            leader,
                            SwrRefreshSpec {
                                cache_key: req.key.to_string(),
                                upstream_method: req.upstream_method.clone(),
                                req_path: req.effective_path.to_string(),
                                req_headers: req.req_headers.clone(),
                                req_authority: req.parts.uri.authority().cloned(),
                                forwarding_headers,
                                propagated_headers: req.propagated_headers.clone(),
                                params: req
                                    .params
                                    .iter()
                                    .map(|&(k, v)| (k.to_string(), v.to_string()))
                                    .collect(),
                                filtered_query: req.filtered_query.map(str::to_string),
                                is_head: req.is_head,
                            },
                        );
                    }
                }
                let resp =
                    build_cached_response(endpoint, req.req_headers, req.is_head, &stale, "STALE")
                        .await;
                return CacheMissResolution::Serve(resp);
            }
            CacheLookup::Miss => {}
        }

        if !counted_miss {
            state.metrics.inc_cache_miss();
            counted_miss = true;
        }

        match cache.begin_coalesce(req.key) {
            CoalesceRole::Leader(leader) => {
                match cache.lookup(req.key) {
                    CacheLookup::Fresh(cached) => {
                        leader.complete_cached(Arc::clone(&cached));
                        state.metrics.inc_cache_hit();
                        let resp = build_cached_response(
                            endpoint,
                            req.req_headers,
                            req.is_head,
                            &cached,
                            "HIT",
                        )
                        .await;
                        return CacheMissResolution::Serve(resp);
                    }
                    CacheLookup::Stale(stale) => {
                        drop(leader);
                        lookup = CacheLookup::Stale(stale);
                        continue;
                    }
                    CacheLookup::Miss => {}
                }
                if let Some(cluster_cache) = &endpoint.cluster_cache {
                    if let Some(l2) =
                        tokio::time::timeout_at(req.endpoint_deadline, cluster_cache.get(req.key))
                            .await
                            .ok()
                            .flatten()
                    {
                        let fresh_for = l2.fresh_for.min(cache.ttl());
                        let stale_for = if l2.must_revalidate {
                            Duration::ZERO
                        } else {
                            l2.stale_for.min(cache.stale_while_revalidate())
                        };
                        let initial_age = l2.age_secs;
                        if !fresh_for.is_zero() {
                            let inserted = cache.insert_with_metadata(
                                req.key.to_string(),
                                l2.status,
                                l2.headers.clone(),
                                l2.body.clone(),
                                crate::middleware::cache::CacheInsertMeta {
                                    fresh_for,
                                    stale_for,
                                    initial_age_secs: initial_age,
                                    allow_shared_with_auth: l2.allow_shared_with_auth,
                                    must_revalidate: l2.must_revalidate,
                                },
                            );
                            state.metrics.inc_cache_hit_l2();
                            state.metrics.inc_cache_hit();
                            let resp = if let Some(cached) = inserted {
                                leader.complete_cached(Arc::clone(&cached));
                                build_cached_response(
                                    endpoint,
                                    req.req_headers,
                                    req.is_head,
                                    &cached,
                                    "HIT",
                                )
                                .await
                            } else {
                                leader.complete_uncacheable();
                                build_l2_response(
                                    endpoint,
                                    req.req_headers,
                                    req.is_head,
                                    L2ResponsePayload {
                                        status: l2.status,
                                        headers: l2.headers,
                                        body: l2.body,
                                        age_secs: initial_age,
                                        cache_status: "HIT",
                                    },
                                )
                                .await
                            };
                            return CacheMissResolution::Serve(resp);
                        } else if !stale_for.is_zero()
                            && cache
                                .insert_with_metadata(
                                    req.key.to_string(),
                                    l2.status,
                                    l2.headers,
                                    l2.body,
                                    crate::middleware::cache::CacheInsertMeta {
                                        fresh_for: Duration::ZERO,
                                        stale_for,
                                        initial_age_secs: initial_age,
                                        allow_shared_with_auth: l2.allow_shared_with_auth,
                                        must_revalidate: l2.must_revalidate,
                                    },
                                )
                                .is_some()
                        {
                            drop(leader);
                            lookup = cache.lookup(req.key);
                            continue;
                        }
                    }
                }
                return CacheMissResolution::FetchAsLeader(leader);
            }
            CoalesceRole::Bypass => {
                return CacheMissResolution::FetchUncoalesced;
            }
            CoalesceRole::Waiter(mut rx) => {
                let wait_res = match tokio::time::timeout_at(
                    req.endpoint_deadline,
                    rx.wait_for(|v| v.is_some()),
                )
                .await
                {
                    Ok(Ok(guard)) => Ok(guard.clone()),
                    Ok(Err(_)) => Ok(None),
                    Err(_) => Err(()),
                };
                match wait_res {
                    Ok(Some(CoalesceOutcome::Cached(cached))) => {
                        state.metrics.inc_cache_coalesced();
                        let resp = build_cached_response(
                            endpoint,
                            req.req_headers,
                            req.is_head,
                            &cached,
                            "COALESCED",
                        )
                        .await;
                        return CacheMissResolution::Serve(resp);
                    }
                    Ok(Some(CoalesceOutcome::Uncacheable)) => {
                        return CacheMissResolution::FetchUncoalesced;
                    }
                    Ok(None) => {
                        lookup = cache.lookup(req.key);
                        continue;
                    }
                    Err(()) => {
                        return CacheMissResolution::Serve(error_json(
                            StatusCode::GATEWAY_TIMEOUT,
                            "endpoint timeout exceeded",
                        ));
                    }
                }
            }
        }
    }
}

struct SwrRefreshSpec {
    cache_key: String,
    upstream_method: Method,
    req_path: String,
    req_headers: HeaderMap,
    req_authority: Option<http::uri::Authority>,
    forwarding_headers: SmallVec<[(HeaderName, HeaderValue); 4]>,
    propagated_headers: SmallVec<[(HeaderName, HeaderValue); 4]>,
    params: Vec<(String, String)>,
    filtered_query: Option<String>,
    is_head: bool,
}

fn spawn_swr_background_refresh(
    state: &GatewayState,
    endpoint: Arc<CompiledEndpoint>,
    cache: Arc<ResponseCache>,
    leader: InFlightLeader,
    spec: SwrRefreshSpec,
) {
    let SwrRefreshSpec {
        cache_key,
        upstream_method,
        req_path,
        req_headers,
        req_authority,
        forwarding_headers,
        propagated_headers,
        params,
        filtered_query,
        is_head,
    } = spec;
    // Capture only owned/Arc handles (NEVER Arc<GatewayState>, so GatewayState drops cleanly on reload).
    let client = state.client.clone();
    let h2_client = state.h2_client.clone();
    let fast_pool = state.fast_pool.clone();
    let fast_http2_pool = state.fast_http2_pool.clone();
    let metrics_enabled = state.config.server.metrics_enabled;
    let metrics = Arc::clone(&state.metrics);
    let req_id_header = state.config.request_id_header.clone();
    let tracing_enabled = state.config.tracing_enabled;
    let parent_span = if tracing_enabled {
        Some(tracing::Span::current())
    } else {
        None
    };
    let mut cancel_rx = state.swr_lifecycle.subscribe();

    let task_fut = async move {
        if *cancel_rx.borrow() {
            drop(leader);
            return;
        }

        let refresh_deadline =
            upstream::deadline_after(tokio::time::Instant::now(), endpoint.timeout);
        let outer_deadline = upstream::deadline_after(refresh_deadline, Duration::from_millis(50));
        let max_body = endpoint.max_body_bytes;
        let param_refs: SmallVec<[(&str, &str); 4]> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let refresh_fut = tokio::time::timeout_at(outer_deadline, async {
            let up_req = UpstreamRequestCtx {
                endpoint: &endpoint,
                method: &upstream_method,
                path: &req_path,
                headers: &req_headers,
                authority: req_authority.as_ref(),
                forwarding_headers: &forwarding_headers,
                propagated_headers: &propagated_headers,
                params: &param_refs,
                filtered_query: filtered_query.as_deref(),
                max_body_bytes: max_body,
                endpoint_deadline: refresh_deadline,
                tracing_enabled,
                client_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                retry_counter: None,
            };
            match endpoint.output_encoding {
                OutputEncoding::NoOp => {
                    let upstream_client = endpoint
                        .backends
                        .first()?
                        .select_client(&client, &h2_client);
                    let rt = UpstreamRuntime {
                        client: &client,
                        h2_client: &h2_client,
                        fast_pool: Some(&fast_pool),
                        fast_http2_pool: Some(&fast_http2_pool),
                        metrics: &metrics,
                        metrics_enabled,
                    };
                    let res = execute_passthrough(
                        upstream_client,
                        &rt,
                        &up_req,
                        PassthroughReqBody::Empty,
                        PassthroughOpts {
                            client_upgrade: None,
                            ws_mode: WsUpgradeMode::None,
                            ws_tracker: None,
                            buffer_for_cache: true,
                            preserve_content_length: is_head && upstream_method == Method::HEAD,
                        },
                    )
                    .await
                    .ok()?;
                    match res.body {
                        PassthroughBody::Buffered(body) => {
                            let upstream_cache_policy = evaluate_response_cache_policy_for_endpoint(
                                res.status,
                                &res.headers,
                                &endpoint,
                                &req_id_header,
                                &req_headers,
                            );
                            Some((res.status, res.headers, body, upstream_cache_policy))
                        }
                        PassthroughBody::Stream(_) => None,
                    }
                }
                OutputEncoding::Json => {
                    let empty_body = Bytes::new();
                    let rt = UpstreamRuntime {
                        client: &client,
                        h2_client: &h2_client,
                        fast_pool: Some(&fast_pool),
                        fast_http2_pool: None,
                        metrics: &metrics,
                        metrics_enabled,
                    };
                    let res = execute_aggregate(&rt, &up_req, &empty_body, &req_id_header)
                        .await
                        .ok()?;
                    let cap = endpoint
                        .response_headers
                        .len()
                        .saturating_add(endpoint.set_response_headers.len())
                        .saturating_add(3)
                        .min(1024);
                    let mut headers = HeaderMap::with_capacity(cap);
                    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                    Some((res.status, headers, res.body, res.upstream_cache_policy))
                }
            }
        });

        let result = tokio::select! {
            biased;
            _ = cancel_rx.changed() => {
                // GatewayState dropped on reload/shutdown: stop background refresh immediately
                // and drop `leader` to release the singleflight slot cleanly.
                drop(leader);
                return;
            }
            res = refresh_fut => res,
        };

        if let Ok(Some((status, mut headers, body, upstream_cache_policy))) = result {
            endpoint.apply_response_headers(&mut headers);
            let stored = try_store_cache_entry(
                &endpoint,
                &cache,
                cache_key,
                CacheStoreCandidate {
                    status,
                    payload: CachePayload::Owned(headers, body),
                    upstream_policy: upstream_cache_policy,
                    req_id_header: &req_id_header,
                    req_headers: &req_headers,
                    req_has_authorization: req_headers.contains_key(AUTHORIZATION),
                },
            );
            // Non-cacheable response keeps any existing stale entry intact and releases singleflight slot.
            complete_coalesce_leader(leader, stored);
        } else {
            // Upstream failure or timeout: keep existing stale entry intact until stale_until ends.
            drop(leader);
        }
    };

    if let Some(span) = parent_span {
        tokio::spawn(task_fut.instrument(span));
    } else {
        tokio::spawn(task_fut);
    }
}

#[inline]
pub(super) fn try_build_buffered_byte_range_response(
    endpoint: &CompiledEndpoint,
    req_headers: &HeaderMap,
    resp_headers: &mut HeaderMap,
    status: StatusCode,
    body: &Bytes,
    is_head: bool,
    cache_status: Option<&'static str>,
) -> Option<Response<ProxyBody>> {
    if !endpoint.cache_serves_byte_ranges {
        return None;
    }
    let make_416 = |total: u64| {
        let mut resp = byte_range::build_range_not_satisfiable_response(total);
        // Apply global/endpoint security response headers (e.g. HSTS, X-Content-Type-Options),
        // then re-enforce RFC 9110 §15.5.17 invariants so `416` can never carry representation
        // validators (`ETag`/`Last-Modified`/`Vary`) or cacheable `Cache-Control`.
        endpoint.apply_response_headers(resp.headers_mut());
        let h = resp.headers_mut();
        h.remove(ETAG);
        h.remove(LAST_MODIFIED);
        h.remove(VARY);
        h.remove(CONTENT_TYPE);
        let _ = h.try_insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h.remove(CACHE_CONTROL);
        let _ = h.try_insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.remove(CONTENT_RANGE);
        let _ = h.try_insert(
            CONTENT_RANGE,
            byte_range::format_unsatisfiable_content_range(total),
        );
        h.remove(ACCEPT_RANGES);
        if !endpoint.removes_accept_ranges {
            let _ = h.try_insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        if let Some(cs) = cache_status {
            h.remove("x-axle-cache");
            let _ = h.try_insert(
                HeaderName::from_static("x-axle-cache"),
                HeaderValue::from_static(cs),
            );
        }
        resp
    };
    let total = body.len() as u64;
    match byte_range::evaluate_response_byte_range(
        req_headers,
        resp_headers,
        status,
        total,
        is_head,
    ) {
        byte_range::ByteRangeOutcome::Ignore => None,
        byte_range::ByteRangeOutcome::Unsatisfiable => Some(make_416(total)),
        byte_range::ByteRangeOutcome::Satisfiable { start, end } => {
            let (Ok(s), Ok(e)) = (usize::try_from(start), usize::try_from(end)) else {
                return Some(make_416(total));
            };
            let Some(end_excl) = e.checked_add(1) else {
                return Some(make_416(total));
            };
            if s >= end_excl || end_excl > body.len() {
                return Some(make_416(total));
            }
            let slice = body.slice(s..end_excl);
            let cr = byte_range::format_content_range(start, end, total);

            // Evaluate compression eligibility BEFORE inserting `Content-Range` so downstream
            // caches still see `Vary: Accept-Encoding` when the full `200 OK` varies on it.
            let add_vary = endpoint
                .compression
                .as_ref()
                .is_some_and(|c| c.should_compress(body.len(), resp_headers));

            // Insert `Content-Range` before committing `206`: if `HeaderMap` is at capacity,
            // fall back cleanly to serving the full `200 OK` response.
            let prev_cl = resp_headers.remove(CONTENT_LENGTH);
            resp_headers.remove(CONTENT_RANGE);
            if resp_headers.try_insert(CONTENT_RANGE, cr).is_err() {
                if let Some(cl) = prev_cl {
                    let _ = resp_headers.try_insert(CONTENT_LENGTH, cl);
                }
                return None;
            }
            let _ = resp_headers.try_insert(CONTENT_LENGTH, HeaderValue::from(slice.len()));
            resp_headers.remove(ACCEPT_RANGES);
            let _ = resp_headers.try_insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if add_vary {
                crate::middleware::compression::ensure_vary_accept_encoding(resp_headers);
            }
            let headers = std::mem::take(resp_headers);
            Some(finalize_buffered_response(
                StatusCode::PARTIAL_CONTENT,
                headers,
                slice,
                false,
            ))
        }
    }
}

#[inline]
pub(super) fn maybe_advertise_accept_ranges(
    endpoint: &CompiledEndpoint,
    status: StatusCode,
    resp_headers: &mut HeaderMap,
) {
    if !endpoint.cache_serves_byte_ranges
        || status != StatusCode::OK
        || resp_headers.contains_key(CONTENT_ENCODING)
    {
        return;
    }
    let mut ar_count = 0usize;
    let mut single_bytes = false;
    for v in resp_headers.get_all(ACCEPT_RANGES) {
        ar_count += 1;
        let b = v.as_bytes();
        if b.split(|&c| c == b',')
            .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"none"))
        {
            return;
        }
        if ar_count == 1 && b == b"bytes" {
            single_bytes = true;
        }
    }
    if ar_count == 1 && single_bytes {
        return;
    }
    if ar_count > 0 {
        resp_headers.remove(ACCEPT_RANGES);
    }
    let _ = resp_headers.try_insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
}

#[inline]
pub(super) async fn build_cached_response(
    endpoint: &CompiledEndpoint,
    req_headers: &HeaderMap,
    is_head: bool,
    cached: &CachedResponse,
    cache_status: &'static str,
) -> Response<ProxyBody> {
    let mut resp_headers = cached.headers.clone();
    resp_headers.remove("x-axle-cache");
    let _ = resp_headers.try_insert(
        HeaderName::from_static("x-axle-cache"),
        HeaderValue::from_static(cache_status),
    );
    resp_headers.remove(AGE);
    let _ = resp_headers.try_insert(AGE, HeaderValue::from(cached.current_age_secs()));

    if let Some(range_resp) = try_build_buffered_byte_range_response(
        endpoint,
        req_headers,
        &mut resp_headers,
        cached.status,
        &cached.body,
        is_head,
        Some(cache_status),
    ) {
        return range_resp;
    }

    let out_bytes = if cached.status != StatusCode::PARTIAL_CONTENT
        && cached.status != StatusCode::RANGE_NOT_SATISFIABLE
    {
        if let Some(comp) = endpoint.compression.as_ref() {
            if let Some(enc) =
                comp.prepare_compression(cached.body.len(), req_headers, &mut resp_headers)
            {
                if let Some(compressed) = cached.get_or_compress_async(comp, enc).await {
                    if CompiledCompression::apply_compressed_headers(&mut resp_headers, enc) {
                        compressed
                    } else {
                        cached.body.clone()
                    }
                } else {
                    cached.body.clone()
                }
            } else {
                cached.body.clone()
            }
        } else {
            cached.body.clone()
        }
    } else {
        cached.body.clone()
    };

    maybe_advertise_accept_ranges(endpoint, cached.status, &mut resp_headers);
    finalize_buffered_response(cached.status, resp_headers, out_bytes, is_head)
}

struct L2ResponsePayload {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    age_secs: u64,
    cache_status: &'static str,
}

async fn build_l2_response(
    endpoint: &CompiledEndpoint,
    req_headers: &HeaderMap,
    is_head: bool,
    payload: L2ResponsePayload,
) -> Response<ProxyBody> {
    let L2ResponsePayload {
        status,
        headers: mut resp_headers,
        body,
        age_secs,
        cache_status,
    } = payload;
    resp_headers.remove("x-axle-cache");
    let _ = resp_headers.try_insert(
        HeaderName::from_static("x-axle-cache"),
        HeaderValue::from_static(cache_status),
    );
    resp_headers.remove(AGE);
    let _ = resp_headers.try_insert(AGE, HeaderValue::from(age_secs));
    if let Some(range_resp) = try_build_buffered_byte_range_response(
        endpoint,
        req_headers,
        &mut resp_headers,
        status,
        &body,
        is_head,
        Some(cache_status),
    ) {
        return range_resp;
    }
    let out_bytes = maybe_compress_async(
        endpoint.compression.as_ref(),
        status,
        req_headers,
        &mut resp_headers,
        body,
    )
    .await;
    maybe_advertise_accept_ranges(endpoint, status, &mut resp_headers);
    finalize_buffered_response(status, resp_headers, out_bytes, is_head)
}

#[inline]
pub(super) async fn maybe_compress_async(
    compression: Option<&CompiledCompression>,
    status: StatusCode,
    req_headers: &HeaderMap,
    resp_headers: &mut HeaderMap,
    body: Bytes,
) -> Bytes {
    if status == StatusCode::PARTIAL_CONTENT || status == StatusCode::RANGE_NOT_SATISFIABLE {
        return body;
    }
    match compression {
        Some(comp) => {
            comp.compress_body_async(req_headers, resp_headers, body)
                .await
        }
        None => body,
    }
}
