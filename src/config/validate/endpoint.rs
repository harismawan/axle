use super::backend::validate_backend;
use super::server::{
    validate_auth, validate_compression_default_encoding, validate_cors, validate_rate_limit,
};
use super::{
    canonical_route_protocols, check_duration_bounds, extract_route_params, is_valid_field_path,
    is_valid_path_prefix, validate_header_map, validate_header_names,
    validate_rate_limit_auth_compat, RouteConflictKey,
};
use crate::config::{
    normalize_route_host, EndpointConfig, GatewayConfig, OutputEncoding, PathType, RedirectConfig,
    StaticFilesConfig,
};
use http::header::{HeaderName, HeaderValue};
use http::Method;
use std::collections::HashSet;

pub(super) fn validate_endpoint(
    cfg: &GatewayConfig,
    ep_idx: usize,
    ep: &EndpointConfig,
    listener_mtls_enabled: bool,
    seen_routes: &mut HashSet<RouteConflictKey>,
    errors: &mut Vec<String>,
) {
    let prefix = format!("endpoints[{ep_idx}] ({})", ep.path);

    if !ep.path.starts_with('/') {
        errors.push(format!("{prefix}: path must start with '/'"));
    }

    if ep.path.chars().any(|c| c.is_control() || c.is_whitespace())
        || ep.path.contains('?')
        || ep.path.contains('#')
    {
        errors.push(format!(
            "{prefix}: path '{}' must not contain control characters, whitespace, '?', or '#'",
            ep.path
        ));
    }

    if ep.path_type != PathType::Template {
        if ep.path.contains('{') || ep.path.contains('}') {
            errors.push(format!(
                "{prefix}: path_type '{:?}' must not contain template braces '{{' or '}}'",
                ep.path_type
            ));
        }
        if !is_valid_path_prefix(&ep.path) {
            errors.push(format!(
                "{prefix}: path '{}' must not contain whitespace, '?', or '#'",
                ep.path
            ));
        }
    }

    let norm_route_path = if ep.path_type == PathType::Prefix {
        crate::config::compiled::normalize_k8s_prefix(&ep.path)
    } else {
        ep.path.clone()
    };

    let method_upper = ep.method.to_uppercase();
    if method_upper != "ANY" && Method::from_bytes(method_upper.as_bytes()).is_err() {
        errors.push(format!("{prefix}: invalid HTTP method '{}'", ep.method));
    }

    let is_prefix = ep.path_type == PathType::Prefix;
    let route_protocols = canonical_route_protocols(ep.listener_protocol);

    let mut seen_hdr_match_names: HashSet<String> = HashSet::new();
    let mut norm_hdr_matches: Vec<(String, String)> = Vec::with_capacity(ep.match_headers.len());
    for (h_idx, hm) in ep.match_headers.iter().enumerate() {
        if hm.name.is_empty() || HeaderName::from_bytes(hm.name.as_bytes()).is_err() {
            errors.push(format!(
                "{prefix}.match_headers[{h_idx}]: invalid header name '{}'",
                hm.name
            ));
        } else {
            let lower = hm.name.to_ascii_lowercase();
            if !seen_hdr_match_names.insert(lower.clone()) {
                errors.push(format!(
                    "{prefix}.match_headers[{h_idx}]: duplicate header matcher name '{}'",
                    hm.name
                ));
            }
            if HeaderValue::from_str(&hm.value).is_err() {
                errors.push(format!(
                    "{prefix}.match_headers[{h_idx}]: invalid header value for '{}'",
                    hm.name
                ));
            }
            norm_hdr_matches.push((lower, hm.value.clone()));
        }
    }
    norm_hdr_matches.sort();

    let mut seen_qp_match_names: HashSet<&str> = HashSet::new();
    let mut norm_qp_matches: Vec<(String, String)> =
        Vec::with_capacity(ep.match_query_params.len());
    for (q_idx, qm) in ep.match_query_params.iter().enumerate() {
        if qm.name.is_empty() {
            errors.push(format!(
                "{prefix}.match_query_params[{q_idx}]: query parameter name must not be empty"
            ));
        } else if qm.name.bytes().any(|b| b <= 0x1f || b == 0x7f)
            || qm.value.bytes().any(|b| b <= 0x1f || b == 0x7f)
        {
            errors.push(format!(
                    "{prefix}.match_query_params[{q_idx}]: query parameter name/value must not contain control characters"
                ));
        } else {
            if !seen_qp_match_names.insert(qm.name.as_str()) {
                errors.push(format!(
                        "{prefix}.match_query_params[{q_idx}]: duplicate query parameter matcher name '{}'",
                        qm.name
                    ));
            }
            norm_qp_matches.push((qm.name.clone(), qm.value.clone()));
        }
    }
    norm_qp_matches.sort();

    if ep.hosts.is_empty() {
        let mut dup = false;
        for &protocol in route_protocols {
            if !seen_routes.insert(RouteConflictKey {
                host: None,
                protocol,
                method: method_upper.clone(),
                is_prefix,
                path: norm_route_path.clone(),
                match_headers: norm_hdr_matches.clone(),
                match_query_params: norm_qp_matches.clone(),
            }) {
                dup = true;
            }
        }
        if dup {
            errors.push(format!(
                "{prefix}: duplicate route for {} {}",
                method_upper, ep.path
            ));
        }
    } else {
        let mut ep_seen_hosts: HashSet<String> = HashSet::with_capacity(ep.hosts.len());
        for (h_idx, raw_host) in ep.hosts.iter().enumerate() {
            match normalize_route_host(raw_host) {
                Ok(norm) => {
                    if !ep_seen_hosts.insert(norm.clone()) {
                        errors.push(format!(
                                "{prefix}.hosts[{h_idx}]: duplicate host '{raw_host}' on the same endpoint"
                            ));
                    } else {
                        let mut dup = false;
                        for &protocol in route_protocols {
                            if !seen_routes.insert(RouteConflictKey {
                                host: Some(norm.clone()),
                                protocol,
                                method: method_upper.clone(),
                                is_prefix,
                                path: norm_route_path.clone(),
                                match_headers: norm_hdr_matches.clone(),
                                match_query_params: norm_qp_matches.clone(),
                            }) {
                                dup = true;
                            }
                        }
                        if dup {
                            errors.push(format!(
                                "{prefix}: duplicate route for {} {norm}{}",
                                method_upper, ep.path
                            ));
                        }
                    }
                }
                Err(msg) => {
                    errors.push(format!("{prefix}.hosts[{h_idx}] ('{raw_host}'): {msg}"));
                }
            }
        }
    }

    if let Some(t) = ep.timeout {
        check_duration_bounds(&format!("{prefix}.timeout"), t, false, errors);
    }

    if let Some(max_b) = ep.max_body_bytes {
        if max_b == 0 {
            errors.push(format!("{prefix}: max_body_bytes must be greater than 0"));
        }
    }

    if let Some(hdrs) = &ep.input_headers {
        validate_header_names(&format!("{prefix}.input_headers"), hdrs, true, errors);
    }

    if let Some(ttl) = ep.cache_ttl {
        check_duration_bounds(&format!("{prefix}.cache_ttl"), ttl, false, errors);
    }

    if let Some(cm) = ep.cache_max_bytes {
        if cm == 0 {
            errors.push(format!("{prefix}: cache_max_bytes must be greater than 0"));
        } else if cm > cfg.server.cache_total_max_bytes {
            errors.push(format!(
                    "{prefix}: cache_max_bytes ({cm}) must not exceed server.cache_total_max_bytes ({})",
                    cfg.server.cache_total_max_bytes
                ));
        }
    }
    if let Some(comp) = &ep.compression {
        validate_compression_default_encoding(&prefix, comp, errors);
    }

    if let Some(swr) = ep.cache_stale_while_revalidate {
        check_duration_bounds(
            &format!("{prefix}.cache_stale_while_revalidate"),
            swr,
            true,
            errors,
        );
        if !swr.is_zero() && ep.cache_ttl.is_none() {
            errors.push(format!(
                "{prefix}: cache_stale_while_revalidate requires cache_ttl to be set"
            ));
        }
    }

    if let Some(cors) = &ep.cors {
        validate_cors(&format!("{prefix}.cors"), cors, errors);
    }

    if let Some(rl) = &ep.rate_limit {
        validate_rate_limit(&format!("{prefix}.rate_limit"), rl, errors);
    }

    // Validate effective rate_limit identity strategy against effective auth
    {
        let effective_rl = match &ep.rate_limit {
            Some(rl) if rl.disabled => None,
            Some(rl) => Some(rl),
            None => cfg.rate_limit.as_ref().filter(|rl| !rl.disabled),
        };
        let effective_auth = match &ep.auth {
            Some(a) if a.disabled => None,
            Some(a) => Some(a),
            None => cfg.auth.as_ref().filter(|a| !a.disabled),
        };
        validate_rate_limit_auth_compat(&prefix, false, effective_rl, effective_auth, errors);
    }

    if let Some(auth) = &ep.auth {
        validate_auth(
            &format!("{prefix}.auth"),
            auth,
            listener_mtls_enabled,
            errors,
        );
    }

    if let Some(authz) = &ep.authorization {
        let effective_auth = match &ep.auth {
            Some(a) if a.disabled => None,
            Some(a) => Some(a),
            None => cfg.auth.as_ref().filter(|a| !a.disabled),
        };
        let has_claims_auth =
            effective_auth.is_some_and(|a| a.jwt.is_some() || a.introspection.is_some());
        if !has_claims_auth {
            errors.push(format!(
                    "{prefix}.authorization requires effective 'jwt' or 'introspection' authentication (endpoint or global)"
                ));
        }
        if authz.scopes_all.is_empty()
            && authz.scopes_any.is_empty()
            && authz.roles_all.is_empty()
            && authz.roles_any.is_empty()
        {
            errors.push(format!(
                    "{prefix}.authorization must specify at least one of scopes_all, scopes_any, roles_all, or roles_any"
                ));
        }
        for (field, vals) in [
            ("scopes_all", &authz.scopes_all),
            ("scopes_any", &authz.scopes_any),
            ("roles_all", &authz.roles_all),
            ("roles_any", &authz.roles_any),
        ] {
            for (i, v) in vals.iter().enumerate() {
                if v.trim().is_empty() {
                    errors.push(format!(
                        "{prefix}.authorization.{field}[{i}] must not be empty"
                    ));
                }
            }
        }
        if !is_valid_field_path(&authz.roles_claim) {
            errors.push(format!(
                "{prefix}.authorization.roles_claim '{}' is not a valid dot-separated claim path",
                authz.roles_claim
            ));
        }
        if !is_valid_field_path(&authz.scope_claim) {
            errors.push(format!(
                "{prefix}.authorization.scope_claim '{}' is not a valid dot-separated claim path",
                authz.scope_claim
            ));
        }
    }

    validate_header_map(
        &format!("{prefix}.request_headers"),
        &ep.request_headers,
        errors,
    );
    validate_header_map(
        &format!("{prefix}.add_request_headers"),
        &ep.add_request_headers,
        errors,
    );
    validate_header_names(
        &format!("{prefix}.remove_request_headers"),
        &ep.remove_request_headers,
        false,
        errors,
    );
    validate_header_map(
        &format!("{prefix}.response_headers"),
        &ep.response_headers,
        errors,
    );
    validate_header_map(
        &format!("{prefix}.set_response_headers"),
        &ep.set_response_headers,
        errors,
    );
    validate_header_names(
        &format!("{prefix}.remove_response_headers"),
        &ep.remove_response_headers,
        false,
        errors,
    );

    if let Some(code) = ep.static_status {
        if !(400..=599).contains(&code) {
            errors.push(format!(
                "{prefix}: static_status {code} must be between 400 and 599"
            ));
        }
        if !ep.backends.is_empty() {
            errors.push(format!(
                    "{prefix}: cannot configure both 'static_status' and 'backends' on the same endpoint"
                ));
        }
        if ep.redirect.is_some() {
            errors.push(format!(
                    "{prefix}: cannot configure both 'static_status' and 'redirect' on the same endpoint"
                ));
        }
        if ep.static_files.is_some() {
            errors.push(format!(
                    "{prefix}: cannot configure both 'static_status' and 'static_files' on the same endpoint"
                ));
        }
        if ep.cache_ttl.is_some()
            || ep.cache_max_bytes.is_some()
            || ep.cache_stale_while_revalidate.is_some()
        {
            errors.push(format!(
                "{prefix}: cannot configure response caching on a 'static_status' endpoint"
            ));
        }
    } else if let Some(sf) = &ep.static_files {
        if !ep.backends.is_empty() {
            errors.push(format!(
                    "{prefix}: cannot configure both 'static_files' and 'backends' on the same endpoint"
                ));
        }
        if ep.redirect.is_some() {
            errors.push(format!(
                    "{prefix}: cannot configure both 'static_files' and 'redirect' on the same endpoint"
                ));
        }
        if ep.cache_ttl.is_some()
            || ep.cache_max_bytes.is_some()
            || ep.cache_stale_while_revalidate.is_some()
        {
            errors.push(format!(
                    "{prefix}: cannot configure response caching on a 'static_files' endpoint (use static_files.max_memory_cache_bytes)"
                ));
        }
        validate_static_files(&prefix, &ep.method, &ep.path, ep.path_type, sf, errors);
    } else if let Some(redir) = &ep.redirect {
        if !ep.backends.is_empty() {
            errors.push(format!(
                "{prefix}: cannot configure both 'redirect' and 'backends' on the same endpoint"
            ));
        }
        if ep.cache_ttl.is_some()
            || ep.cache_max_bytes.is_some()
            || ep.cache_stale_while_revalidate.is_some()
        {
            errors.push(format!(
                    "{prefix}: cannot configure response caching (cache_ttl/cache_max_bytes/cache_stale_while_revalidate) on a 'redirect' endpoint"
                ));
        }
        validate_redirect(&format!("{prefix}.redirect"), redir, ep.path_type, errors);
    } else {
        if ep.backends.is_empty() {
            errors.push(format!(
                    "{prefix}: must define at least one backend (or configure 'redirect' or 'static_files')"
                ));
        }

        if ep.output_encoding == OutputEncoding::NoOp && ep.backends.len() != 1 {
            errors.push(format!(
                "{prefix}: output_encoding 'no-op' requires exactly 1 backend (found {})",
                ep.backends.len()
            ));
        }
    }

    let route_params = extract_route_params(&ep.path);

    for (b_idx, backend) in ep.backends.iter().enumerate() {
        let b_prefix = format!("{prefix}.backends[{b_idx}]");
        validate_backend(&b_prefix, backend, &ep.path, &route_params, errors);
    }

    if let Some(mirror) = &ep.mirror {
        if !mirror.percentage.is_finite() || !(0.0..=100.0).contains(&mirror.percentage) {
            errors.push(format!(
                "{prefix}.mirror.percentage ({}) must be a finite number between 0.0 and 100.0",
                mirror.percentage
            ));
        }
        if ep.redirect.is_some() || ep.static_status.is_some() || ep.static_files.is_some() {
            errors.push(format!(
                    "{prefix}: cannot configure 'mirror' on a 'redirect', 'static_status', or 'static_files' endpoint"
                ));
        }
        validate_backend(
            &format!("{prefix}.mirror.backend"),
            &mirror.backend,
            &ep.path,
            &route_params,
            errors,
        );
    }
}

fn validate_redirect(
    prefix: &str,
    redir: &RedirectConfig,
    path_type: PathType,
    errors: &mut Vec<String>,
) {
    if !matches!(redir.status_code, 301 | 302 | 307 | 308) {
        errors.push(format!(
            "{prefix}.status_code {} must be one of 301, 302, 307, or 308",
            redir.status_code
        ));
    }
    if let Some(scheme) = &redir.scheme {
        if !matches!(scheme.as_str(), "http" | "https") {
            errors.push(format!(
                "{prefix}.scheme '{scheme}' must be 'http' or 'https'"
            ));
        }
    }
    if let Some(hostname) = &redir.hostname {
        match normalize_route_host(hostname) {
            Ok(norm) if norm.starts_with("*.") => {
                errors.push(format!(
                    "{prefix}.hostname '{hostname}' must not be a wildcard"
                ));
            }
            Ok(_) => {}
            Err(msg) => {
                errors.push(format!("{prefix}.hostname '{hostname}': {msg}"));
            }
        }
    }
    if redir.port == Some(0) {
        errors.push(format!("{prefix}.port must be between 1 and 65535"));
    }
    if redir.path.is_some() && redir.replace_prefix.is_some() {
        errors.push(format!(
            "{prefix}: cannot set both 'path' and 'replace_prefix'"
        ));
    }
    if let Some(p) = &redir.path {
        if !is_valid_path_prefix(p) {
            errors.push(format!(
                "{prefix}.path '{p}' must be a valid path starting with '/'"
            ));
        }
    }
    if let Some(rp) = &redir.replace_prefix {
        if path_type != PathType::Prefix {
            errors.push(format!(
                "{prefix}.replace_prefix requires endpoint path_type: 'prefix'"
            ));
        }
        if !is_valid_path_prefix(rp) {
            errors.push(format!(
                "{prefix}.replace_prefix '{rp}' must be a valid path starting with '/'"
            ));
        }
    }
}

fn validate_static_files(
    prefix: &str,
    method: &str,
    ep_path: &str,
    path_type: PathType,
    sf: &StaticFilesConfig,
    errors: &mut Vec<String>,
) {
    let sf_prefix = format!("{prefix}.static_files");
    let upper_method = method.to_ascii_uppercase();
    if !matches!(upper_method.as_str(), "GET" | "HEAD" | "ANY") {
        errors.push(format!(
            "{prefix}: static_files endpoints only support GET, HEAD, or ANY method (got '{method}')"
        ));
    }
    if path_type == PathType::Template && !extract_route_params(ep_path).is_empty() {
        errors.push(format!(
            "{prefix}: static_files endpoint path '{ep_path}' must not contain template parameters (use path_type: 'prefix')"
        ));
    }
    if sf.root.trim().is_empty() || sf.root.contains('\0') {
        errors.push(format!(
            "{sf_prefix}.root must be a non-empty filesystem directory path"
        ));
    } else {
        let p = std::path::Path::new(&sf.root);
        match crate::core::storage::metadata(p) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                errors.push(format!("{sf_prefix}.root '{}' is not a directory", sf.root));
            }
            Err(e) => {
                errors.push(format!(
                    "{sf_prefix}.root '{}' is not accessible: {e}",
                    sf.root
                ));
            }
        }
    }
    if !sf.index.is_empty()
        && crate::proxy::l7::static_files::parse_safe_relative_path(&sf.index).is_none()
    {
        errors.push(format!(
            "{sf_prefix}.index '{}' must be a safe relative path without '..', leading '/', or control characters",
            sf.index
        ));
    }
    if let Some(fb) = &sf.spa_fallback {
        if crate::proxy::l7::static_files::parse_safe_relative_path(fb).is_none() {
            errors.push(format!(
                "{sf_prefix}.spa_fallback '{fb}' must be a non-empty safe relative path without '..', leading '/', or control characters"
            ));
        }
    }
    if let Some(cc) = &sf.cache_control {
        if cc.is_empty() || HeaderValue::from_str(cc).is_err() {
            errors.push(format!(
                "{sf_prefix}.cache_control '{cc}' must be a non-empty valid HTTP header value"
            ));
        }
    }
    if let Some(icc) = &sf.immutable_cache_control {
        if icc.is_empty() || HeaderValue::from_str(icc).is_err() {
            errors.push(format!(
                "{sf_prefix}.immutable_cache_control '{icc}' must be a non-empty valid HTTP header value"
            ));
        }
    }
    for (i, p) in sf.immutable_prefixes.iter().enumerate() {
        if !is_valid_path_prefix(p)
            || p.contains("//")
            || p.contains('\\')
            || p.split('/').any(|seg| seg == "." || seg == "..")
        {
            errors.push(format!(
                "{sf_prefix}.immutable_prefixes[{i}] ('{p}') must be a clean normalized path starting with '/' (no '//', '\\', or dot segments)"
            ));
        }
    }
    for (i, ext) in sf.immutable_extensions.iter().enumerate() {
        if ext.is_empty() || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
            errors.push(format!(
                "{sf_prefix}.immutable_extensions[{i}] ('{ext}') must be a non-empty ASCII alphanumeric extension without leading '.'"
            ));
        }
    }
}
