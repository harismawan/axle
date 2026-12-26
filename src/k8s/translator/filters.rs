use super::*;

fn is_forbidden_modifier_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host" | "content-length" | "transfer-encoding" | "connection" | "te" | "upgrade"
    )
}

fn validate_header_kv(name: &str, value: &str) -> Option<(String, String)> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() || is_forbidden_modifier_header(&lower) {
        return None;
    }
    HeaderName::from_bytes(lower.as_bytes()).ok()?;
    HeaderValue::from_str(value).ok()?;
    Some((lower, value.to_string()))
}

fn validate_header_name_only(name: &str) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() || is_forbidden_modifier_header(&lower) {
        return None;
    }
    HeaderName::from_bytes(lower.as_bytes()).ok()?;
    Some(lower)
}

/// Of several matches for the same header, only the first one counts.
pub(super) fn parse_header_matches(
    raw: &[HttpHeaderMatch],
) -> Result<Vec<HeaderMatch>, &'static str> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen_names: HashSet<String> = HashSet::new();
    for hm in raw {
        let mt = hm
            .match_type
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Exact");
        if mt != "Exact" {
            return Err("its type is not Exact");
        }
        if hm.name.is_empty()
            || HeaderName::from_bytes(hm.name.as_bytes()).is_err()
            || HeaderValue::from_str(&hm.value).is_err()
        {
            return Err("its name or value is invalid");
        }
        if !seen_names.insert(hm.name.to_ascii_lowercase()) {
            continue;
        }
        out.push(HeaderMatch {
            name: hm.name.clone(),
            value: hm.value.clone(),
        });
    }
    Ok(out)
}

pub(super) fn parse_query_param_matches(
    raw: &[HttpQueryParamMatch],
) -> Result<Vec<QueryParamMatch>, &'static str> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen_names: HashSet<&str> = HashSet::new();
    for qm in raw {
        let mt = qm
            .match_type
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Exact");
        if mt != "Exact" {
            return Err("its type is not Exact");
        }
        if qm.name.is_empty()
            || qm.name.bytes().any(|b| b <= 0x1f || b == 0x7f)
            || qm.value.bytes().any(|b| b <= 0x1f || b == 0x7f)
        {
            return Err("its name or value is invalid");
        }
        if !seen_names.insert(qm.name.as_str()) {
            continue;
        }
        out.push(QueryParamMatch {
            name: qm.name.clone(),
            value: qm.value.clone(),
        });
    }
    Ok(out)
}

#[derive(Default)]
pub(super) struct ParsedRouteFilters {
    pub(super) shared: SharedSettings,
    pub(super) redirect: Option<RedirectConfig>,
    pub(super) rewrite_hostname: Option<String>,
    pub(super) rewrite_replace_full: Option<String>,
    pub(super) rewrite_replace_prefix: Option<String>,
    pub(super) mirrors: Vec<(HttpRequestMirrorFilter, f64)>,
}

/// As many as a rule can have filters.
const MAX_RULE_MIRRORS: usize = 16;

fn parse_mirror_percentage(m: &HttpRequestMirrorFilter) -> Result<f64, &'static str> {
    if m.percent.is_some() && m.fraction.is_some() {
        return Err("UnsupportedValue");
    }
    if let Some(p) = m.percent {
        if !(0..=100).contains(&p) {
            return Err("UnsupportedValue");
        }
        return Ok(p as f64);
    }
    if let Some(frac) = &m.fraction {
        let denom = frac.denominator.unwrap_or(100);
        if denom <= 0 || frac.numerator < 0 || frac.numerator > denom {
            return Err("UnsupportedValue");
        }
        return Ok((frac.numerator as f64 / denom as f64) * 100.0);
    }
    Ok(100.0)
}

fn apply_header_modifier(
    modifier: Option<&HttpHeaderFilter>,
    set_dst: &mut HashMap<String, String>,
    add_dst: &mut Vec<(String, String)>,
    remove_dst: &mut Vec<String>,
) -> Result<(), &'static str> {
    let Some(m) = modifier else {
        return Ok(());
    };
    for h in &m.set {
        let (k, v) = validate_header_kv(&h.name, &h.value).ok_or("UnsupportedValue")?;
        set_dst.insert(k, v);
    }
    for h in &m.add {
        let (k, v) = validate_header_kv(&h.name, &h.value).ok_or("UnsupportedValue")?;
        // Preserve multi-valued `add` entries verbatim (essential for `Set-Cookie`, which cannot
        // be comma-joined per RFC 6265 / RFC 9110).
        add_dst.push((k, v));
    }
    for r in &m.remove {
        let k = validate_header_name_only(r).ok_or("UnsupportedValue")?;
        if !remove_dst.contains(&k) {
            remove_dst.push(k);
        }
    }
    Ok(())
}

fn parse_request_mirror_filter(
    mirrors: &mut Vec<(HttpRequestMirrorFilter, f64)>,
    raw: Option<&HttpRequestMirrorFilter>,
    forbid_with_redirect: bool,
) -> Result<(), &'static str> {
    if forbid_with_redirect {
        return Err("IncompatibleFilters");
    }
    if mirrors.len() == MAX_RULE_MIRRORS {
        return Err("UnsupportedValue");
    }
    let Some(rm) = raw else {
        return Err("UnsupportedValue");
    };
    if rm.backend_ref.name.trim().is_empty() {
        return Err("UnsupportedValue");
    }
    let pct = parse_mirror_percentage(rm)?;
    mirrors.push((rm.clone(), pct));
    Ok(())
}

fn parse_path_modifier(
    modifier: &HttpPathModifier,
) -> Result<(Option<String>, Option<String>), &'static str> {
    if modifier.modifier_type == "ReplaceFullPath" {
        let val = modifier
            .replace_full_path
            .as_deref()
            .filter(|s| kube_path_error(s).is_none())
            .ok_or("UnsupportedValue")?;
        Ok((Some(val.to_string()), None))
    } else if modifier.modifier_type == "ReplacePrefixMatch" {
        let val = modifier
            .replace_prefix_match
            .as_deref()
            .map(|prefix| if prefix.is_empty() { "/" } else { prefix })
            .filter(|s| kube_path_error(s).is_none())
            .ok_or("UnsupportedValue")?;
        Ok((None, Some(val.to_string())))
    } else {
        Err("UnsupportedValue")
    }
}

struct CommonRouteFilter<'a> {
    filter_type: &'a str,
    req_hdr_mod: Option<&'a HttpHeaderFilter>,
    resp_hdr_mod: Option<&'a HttpHeaderFilter>,
    req_mirror: Option<&'a HttpRequestMirrorFilter>,
}

#[derive(Default)]
struct CommonFilterState {
    saw_req_hdr_mod: bool,
    saw_resp_hdr_mod: bool,
    saw_redirect: bool,
}

fn apply_common_route_filter(
    filter: CommonRouteFilter<'_>,
    state: &mut CommonFilterState,
    out: &mut ParsedRouteFilters,
) -> Result<bool, &'static str> {
    match filter.filter_type {
        "RequestHeaderModifier" => {
            if state.saw_req_hdr_mod {
                return Err("IncompatibleFilters");
            }
            state.saw_req_hdr_mod = true;
            apply_header_modifier(
                filter.req_hdr_mod,
                &mut out.shared.request_headers,
                &mut out.shared.add_request_headers,
                &mut out.shared.remove_request_headers,
            )?;
            Ok(true)
        }
        "ResponseHeaderModifier" => {
            if state.saw_resp_hdr_mod {
                return Err("IncompatibleFilters");
            }
            state.saw_resp_hdr_mod = true;
            apply_header_modifier(
                filter.resp_hdr_mod,
                &mut out.shared.set_response_headers,
                &mut out.shared.add_response_headers,
                &mut out.shared.remove_response_headers,
            )?;
            Ok(true)
        }
        "RequestMirror" => {
            parse_request_mirror_filter(&mut out.mirrors, filter.req_mirror, state.saw_redirect)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub(super) fn parse_grpc_route_filters(
    filters: &[GrpcRouteFilter],
) -> Result<ParsedRouteFilters, &'static str> {
    let mut out = ParsedRouteFilters::default();
    let mut state = CommonFilterState::default();
    for f in filters {
        let common = CommonRouteFilter {
            filter_type: f.filter_type.as_str(),
            req_hdr_mod: f.request_header_modifier.as_deref(),
            resp_hdr_mod: f.response_header_modifier.as_deref(),
            req_mirror: f.request_mirror.as_deref(),
        };
        if !apply_common_route_filter(common, &mut state, &mut out)? {
            return Err("UnsupportedValue");
        }
    }
    Ok(out)
}

pub(super) fn parse_http_route_filters(
    filters: &[HttpRouteFilter],
) -> Result<ParsedRouteFilters, &'static str> {
    let mut out = ParsedRouteFilters::default();
    let mut state = CommonFilterState::default();
    let mut saw_rewrite = false;

    for f in filters {
        let common = CommonRouteFilter {
            filter_type: f.filter_type.as_str(),
            req_hdr_mod: f.request_header_modifier.as_deref(),
            resp_hdr_mod: f.response_header_modifier.as_deref(),
            req_mirror: f.request_mirror.as_deref(),
        };
        if apply_common_route_filter(common, &mut state, &mut out)? {
            continue;
        }
        match f.filter_type.as_str() {
            "RequestRedirect" => {
                if state.saw_redirect || saw_rewrite {
                    return Err("IncompatibleFilters");
                }
                state.saw_redirect = true;
                let Some(rr) = &f.request_redirect else {
                    return Err("UnsupportedValue");
                };
                let scheme = match rr.scheme.as_deref() {
                    None => None,
                    Some(s) if s.eq_ignore_ascii_case("http") => Some("http".to_string()),
                    Some(s) if s.eq_ignore_ascii_case("https") => Some("https".to_string()),
                    Some(_) => return Err("UnsupportedValue"),
                };
                let hostname = match rr.hostname.as_deref() {
                    None => None,
                    Some(h) => {
                        let norm = normalize_route_host(h).map_err(|_| "UnsupportedValue")?;
                        if norm.starts_with("*.") {
                            return Err("UnsupportedValue");
                        }
                        Some(norm)
                    }
                };
                if rr.port == Some(0) {
                    return Err("UnsupportedValue");
                }
                let (path, replace_prefix) = match &rr.path {
                    None => (None, None),
                    Some(p) => parse_path_modifier(p)?,
                };
                let status_code = match rr.status_code {
                    None => 302,
                    Some(c) if matches!(c, 301 | 302 | 307 | 308) => c,
                    Some(_) => return Err("UnsupportedValue"),
                };
                out.redirect = Some(RedirectConfig {
                    status_code,
                    scheme,
                    hostname,
                    port: rr.port,
                    path,
                    replace_prefix,
                });
            }
            "URLRewrite" => {
                if state.saw_redirect || saw_rewrite {
                    return Err("IncompatibleFilters");
                }
                saw_rewrite = true;
                let Some(rw) = &f.url_rewrite else {
                    return Err("UnsupportedValue");
                };
                if let Some(h) = &rw.hostname {
                    let norm = normalize_route_host(h).map_err(|_| "UnsupportedValue")?;
                    if norm.starts_with("*.") || HeaderValue::from_str(&norm).is_err() {
                        return Err("UnsupportedValue");
                    }
                    out.rewrite_hostname = Some(norm);
                }
                if let Some(p) = &rw.path {
                    let (full, prefix) = parse_path_modifier(p)?;
                    out.rewrite_replace_full = full;
                    out.rewrite_replace_prefix = prefix;
                }
            }
            // Fail closed on unknown / unsupported filters (e.g. ExtensionRef auth/WAF)
            _ => return Err("UnsupportedValue"),
        }
    }
    if state.saw_redirect && !out.mirrors.is_empty() {
        return Err("IncompatibleFilters");
    }
    Ok(out)
}
