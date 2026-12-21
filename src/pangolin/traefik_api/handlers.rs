use super::*;

pub(super) struct LiveHostHealth {
    pub(super) by_service_and_host: HashMap<(String, String), bool>,
    pub(super) by_host: HashMap<String, bool>,
}

pub(super) fn normalize_server_health_key(raw_url: &str) -> String {
    let clean = redact_url_userinfo(raw_url.trim());
    let trimmed = clean.trim_end_matches('/');
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        format!("{}://{rest}", scheme.to_ascii_lowercase())
    } else {
        trimmed.to_string()
    }
}

pub(super) fn collect_live_host_health(state: &GatewayState) -> LiveHostHealth {
    let mut by_service_and_host: HashMap<(String, String), bool> = HashMap::new();
    let mut by_host: HashMap<String, bool> = HashMap::new();

    for ep in state.config.all_endpoints() {
        let svc_name = ep
            .pangolin
            .as_deref()
            .map(|p| p.service_name.as_str())
            .filter(|s| !s.is_empty());

        for backend in &ep.backends {
            if let Some(pool) = &backend.health_pool {
                for (host, healthy) in pool.metrics_snapshot() {
                    let norm_host = normalize_server_health_key(&host);
                    if let Some(svc) = svc_name {
                        by_service_and_host
                            .entry((svc.to_string(), norm_host.clone()))
                            .and_modify(|h| *h = *h && healthy)
                            .or_insert(healthy);
                    }
                    by_host
                        .entry(norm_host)
                        .and_modify(|h| *h = *h && healthy)
                        .or_insert(healthy);
                }
            }
        }
    }

    LiveHostHealth {
        by_service_and_host,
        by_host,
    }
}

pub(super) fn apply_live_server_status(
    svc: &ApiHttpService,
    health: &LiveHostHealth,
) -> ApiHttpService {
    let mut out = svc.clone();
    if let Some(lb) = &out.load_balancer {
        let mut status_map = BTreeMap::new();
        for server in &lb.servers {
            if server.url.is_empty() {
                continue;
            }
            let norm_url = normalize_server_health_key(&server.url);
            let healthy = health
                .by_service_and_host
                .get(&(out.name.clone(), norm_url.clone()))
                .or_else(|| health.by_host.get(&norm_url))
                .copied()
                .unwrap_or(true);
            status_map.insert(
                server.url.clone(),
                if healthy { "UP" } else { "DOWN" }.to_string(),
            );
        }
        out.server_status = status_map;
    }
    out
}

#[derive(Default)]
pub(super) struct QueryFilters {
    search: Option<String>,
    status: Option<String>,
    provider: Option<String>,
    service_name: Option<String>,
    middleware_name: Option<String>,
    page: usize,
    per_page: usize,
}

pub(super) fn parse_query_filters(query: Option<&str>) -> QueryFilters {
    let mut f = QueryFilters {
        page: 1,
        per_page: DEFAULT_PER_PAGE,
        ..Default::default()
    };
    let Some(q) = query else {
        return f;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let Ok(k) = percent_decode_form(raw_k) else {
            continue;
        };
        let Ok(v) = percent_decode_form(raw_v) else {
            continue;
        };
        match k.as_str() {
            "search" if !v.is_empty() => f.search = Some(v.to_ascii_lowercase()),
            "status" if !v.is_empty() => f.status = Some(v.to_ascii_lowercase()),
            "provider" if !v.is_empty() => f.provider = Some(v.to_ascii_lowercase()),
            "serviceName" if !v.is_empty() => f.service_name = Some(v),
            "middlewareName" if !v.is_empty() => f.middleware_name = Some(v),
            "page" => {
                if let Ok(p) = v.parse::<usize>() {
                    f.page = p.max(1);
                }
            }
            "per_page" => {
                if let Ok(pp) = v.parse::<usize>() {
                    f.per_page = pp.clamp(1, MAX_PER_PAGE);
                }
            }
            _ => {}
        }
    }
    f
}

/// Percent-decode an RFC 3986 path segment (`%XX` -> UTF-8 bytes; rejects invalid escapes).
pub(crate) fn percent_decode_path_segment(input: &str) -> Result<String, ()> {
    percent_decode_inner(input, false)
}

pub(super) fn percent_decode_form(input: &str) -> Result<String, ()> {
    percent_decode_inner(input, true)
}

pub(super) fn percent_decode_inner(input: &str, plus_as_space: bool) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = crate::util::hex_nibble(bytes[i + 1]).ok_or(())?;
                let lo = crate::util::hex_nibble(bytes[i + 2]).ok_or(())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

pub(super) fn matches_name_filter(candidate: &str, filter: &str) -> bool {
    if filter.contains('@') {
        candidate.eq_ignore_ascii_case(filter)
    } else {
        candidate.eq_ignore_ascii_case(filter)
            || strip_provider_suffix(candidate).eq_ignore_ascii_case(filter)
    }
}

pub(super) fn paginate<T>(items: &[T], page: usize, per_page: usize) -> (&[T], Option<usize>) {
    let page = page.max(1);
    let per_page = per_page.clamp(1, MAX_PER_PAGE);
    let start = (page - 1).saturating_mul(per_page);
    if start >= items.len() {
        return (&[], None);
    }
    let end = start.saturating_add(per_page).min(items.len());
    let next = if end < items.len() {
        Some(page.saturating_add(1))
    } else {
        None
    };
    (&items[start..end], next)
}

pub(super) fn json_api_response<T: Serialize>(
    status: StatusCode,
    payload: &T,
    is_head: bool,
    next_page: Option<usize>,
) -> Response<ProxyBody> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let len = body.len();
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(np) = next_page {
        if let Ok(hv) = HeaderValue::from_str(&np.to_string()) {
            builder = builder.header(HeaderName::from_static("x-next-page"), hv);
        }
    }
    if is_head {
        builder
            .header(CONTENT_LENGTH, HeaderValue::from(len))
            .body(full_body(Bytes::new()))
            .unwrap()
    } else {
        builder.body(full_body(Bytes::from(body))).unwrap()
    }
}

pub(super) fn api_error(status: StatusCode, msg: &str, is_head: bool) -> Response<ProxyBody> {
    let payload = serde_json::json!({ "error": msg });
    let mut resp = json_api_response(status, &payload, is_head, None);
    if status == StatusCode::METHOD_NOT_ALLOWED {
        resp.headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
    }
    resp
}

/// Handle a Traefik v3 read-only REST API request (`/api/*`).
pub fn handle_traefik_api(state: &GatewayState, method: &Method, uri: &Uri) -> Response<ProxyBody> {
    let is_head = *method == Method::HEAD;
    if *method != Method::GET && !is_head {
        return api_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed", false);
    }

    let Some(snap_holder) = &state.traefik_api_snapshot else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Traefik API snapshot not initialized",
            is_head,
        );
    };
    let snap = snap_holder.load();
    let path = uri.path();
    let filters = parse_query_filters(uri.query());

    if path == "/api/version" {
        let payload = ApiVersion {
            version: &snap.version,
            codename: snap.codename,
            start_date: &snap.start_date,
        };
        return json_api_response(StatusCode::OK, &payload, is_head, None);
    }

    if path == "/api/overview" {
        return json_api_response(StatusCode::OK, &snap.overview, is_head, None);
    }

    if path == "/api/rawdata" {
        let health = collect_live_host_health(state);
        let services: BTreeMap<String, ApiHttpService> = snap
            .http_services
            .iter()
            .map(|(k, v)| (k.clone(), apply_live_server_status(v, &health)))
            .collect();
        let payload = ApiRawData {
            routers: &snap.http_routers,
            services,
            middlewares: &snap.http_middlewares,
            tcp_routers: &snap.tcp_routers,
            tcp_services: &snap.tcp_services,
            udp_routers: &snap.udp_routers,
            udp_services: &snap.udp_services,
        };
        return json_api_response(StatusCode::OK, &payload, is_head, None);
    }

    if let Some(resp) = try_serve_collection_or_item(
        path,
        "/api/entrypoints",
        &snap.entrypoints,
        &filters,
        is_head,
        |_| true,
    ) {
        return resp;
    }

    if let Some(resp) = try_serve_collection_or_item(
        path,
        "/api/http/routers",
        &snap.http_routers,
        &filters,
        is_head,
        |r| {
            matches_common_filters(&filters, &r.status, &r.provider)
                && filters
                    .service_name
                    .as_deref()
                    .is_none_or(|svc| matches_name_filter(&r.service, svc))
                && filters
                    .middleware_name
                    .as_deref()
                    .is_none_or(|mw| r.middlewares.iter().any(|m| matches_name_filter(m, mw)))
                && matches_search(
                    &filters,
                    &[&r.name, &r.rule, &r.service, &r.provider, &r.status],
                )
        },
    ) {
        return resp;
    }

    if path == "/api/http/services" || path == "/api/http/services/" {
        let health = collect_live_host_health(state);
        let filtered: Vec<ApiHttpService> = snap
            .http_services
            .values()
            .filter(|s| {
                matches_common_filters(&filters, &s.status, &s.provider)
                    && matches_search(&filters, &[&s.name, &s.provider, &s.status, &s.kind])
            })
            .map(|s| apply_live_server_status(s, &health))
            .collect();
        let (page_items, next) = paginate(&filtered, filters.page, filters.per_page);
        return json_api_response(StatusCode::OK, &page_items, is_head, next);
    }
    if let Some(raw_name) = path.strip_prefix("/api/http/services/") {
        if !raw_name.contains('/') {
            let Ok(name) = percent_decode_path_segment(raw_name) else {
                return api_error(StatusCode::BAD_REQUEST, "invalid URL encoding", is_head);
            };
            return match snap.http_services.get(&name) {
                Some(s) => {
                    let health = collect_live_host_health(state);
                    let with_health = apply_live_server_status(s, &health);
                    json_api_response(StatusCode::OK, &with_health, is_head, None)
                }
                None => api_error(StatusCode::NOT_FOUND, "not found", is_head),
            };
        }
    }

    if let Some(resp) = try_serve_collection_or_item(
        path,
        "/api/http/middlewares",
        &snap.http_middlewares,
        &filters,
        is_head,
        |m| {
            matches_common_filters(&filters, &m.status, &m.provider)
                && matches_search(&filters, &[&m.name, &m.provider, &m.status, &m.kind])
        },
    ) {
        return resp;
    }

    if let Some(resp) = try_serve_collection_or_item(
        path,
        "/api/tcp/routers",
        &snap.tcp_routers,
        &filters,
        is_head,
        |r| {
            matches_common_filters(&filters, &r.status, &r.provider)
                && filters
                    .service_name
                    .as_deref()
                    .is_none_or(|svc| matches_name_filter(&r.service, svc))
                && matches_search(&filters, &[&r.name, &r.rule, &r.service, &r.provider])
        },
    ) {
        return resp;
    }

    if let Some(resp) = try_serve_collection_or_item(
        path,
        "/api/tcp/services",
        &snap.tcp_services,
        &filters,
        is_head,
        |s| {
            matches_common_filters(&filters, &s.status, &s.provider)
                && matches_search(&filters, &[&s.name, &s.provider, &s.status])
        },
    ) {
        return resp;
    }

    if let Some(resp) = try_serve_collection_or_item(
        path,
        "/api/udp/routers",
        &snap.udp_routers,
        &filters,
        is_head,
        |r| {
            matches_common_filters(&filters, &r.status, &r.provider)
                && filters
                    .service_name
                    .as_deref()
                    .is_none_or(|svc| matches_name_filter(&r.service, svc))
                && matches_search(&filters, &[&r.name, &r.service, &r.provider])
        },
    ) {
        return resp;
    }

    if let Some(resp) = try_serve_collection_or_item(
        path,
        "/api/udp/services",
        &snap.udp_services,
        &filters,
        is_head,
        |s| {
            matches_common_filters(&filters, &s.status, &s.provider)
                && matches_search(&filters, &[&s.name, &s.provider, &s.status])
        },
    ) {
        return resp;
    }

    api_error(StatusCode::NOT_FOUND, "not found", is_head)
}

pub(super) fn matches_common_filters(filters: &QueryFilters, status: &str, provider: &str) -> bool {
    filters
        .status
        .as_deref()
        .is_none_or(|st| status.eq_ignore_ascii_case(st))
        && filters
            .provider
            .as_deref()
            .is_none_or(|prov| provider.eq_ignore_ascii_case(prov))
}

pub(super) fn matches_search(filters: &QueryFilters, fields: &[&str]) -> bool {
    filters
        .search
        .as_deref()
        .is_none_or(|q| fields.iter().any(|f| f.to_ascii_lowercase().contains(q)))
}

pub(super) fn try_serve_collection_or_item<T: Serialize>(
    path: &str,
    base: &str,
    map: &BTreeMap<String, T>,
    filters: &QueryFilters,
    is_head: bool,
    predicate: impl Fn(&T) -> bool,
) -> Option<Response<ProxyBody>> {
    if let Some(rest) = path.strip_prefix(base) {
        if rest.is_empty() || rest == "/" {
            let filtered: Vec<&T> = map.values().filter(|item| predicate(item)).collect();
            let (page_items, next) = paginate(&filtered, filters.page, filters.per_page);
            return Some(json_api_response(
                StatusCode::OK,
                &page_items,
                is_head,
                next,
            ));
        }
        if let Some(raw_name) = rest.strip_prefix('/') {
            if !raw_name.contains('/') {
                let Ok(name) = percent_decode_path_segment(raw_name) else {
                    return Some(api_error(
                        StatusCode::BAD_REQUEST,
                        "invalid URL encoding",
                        is_head,
                    ));
                };
                return Some(match map.get(&name) {
                    Some(item) => json_api_response(StatusCode::OK, item, is_head, None),
                    None => api_error(StatusCode::NOT_FOUND, "not found", is_head),
                });
            }
        }
    }
    None
}
