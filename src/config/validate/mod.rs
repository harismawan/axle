mod backend;
mod endpoint;
mod server;
#[cfg(test)]
mod tests;

use super::{
    AuthConfig, ConfigError, GatewayConfig, ListenerProtocol, RateLimitConfig, RateLimitStrategy,
};
use http::header::{HeaderName, HeaderValue};
use std::collections::{HashMap, HashSet};

/// Canonical conflict-detection key shared between static config validation and K8s translation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RouteConflictKey {
    pub host: Option<String>,
    pub protocol: ListenerProtocol,
    pub method: String,
    pub is_prefix: bool,
    pub path: String,
    pub match_headers: Vec<(String, String)>,
    pub match_query_params: Vec<(String, String)>,
}

/// Expand an optional `ListenerProtocol` into the concrete listener protocol slice(s) it occupies.
#[inline]
pub(crate) fn canonical_route_protocols(
    protocol: Option<ListenerProtocol>,
) -> &'static [ListenerProtocol] {
    match protocol {
        Some(ListenerProtocol::Http) => &[ListenerProtocol::Http],
        Some(ListenerProtocol::Https) => &[ListenerProtocol::Https],
        None => &[ListenerProtocol::Http, ListenerProtocol::Https],
    }
}

pub(super) fn validate_header_map(
    field: &str,
    map: &HashMap<String, String>,
    errors: &mut Vec<String>,
) {
    for (k, v) in map {
        if HeaderName::from_bytes(k.as_bytes()).is_err() {
            errors.push(format!("{field}: invalid header name '{k}'"));
        }
        if HeaderValue::from_str(v).is_err() {
            errors.push(format!("{field}: invalid header value for '{k}'"));
        }
    }
}

pub(super) fn validate_header_names(
    field: &str,
    list: &[String],
    allow_wildcard: bool,
    errors: &mut Vec<String>,
) {
    for hdr in list {
        if !(allow_wildcard && hdr == "*") && HeaderName::from_bytes(hdr.as_bytes()).is_err() {
            errors.push(format!("{field}: invalid header name '{hdr}'"));
        }
    }
}

pub(super) fn validate_rate_limit_auth_compat(
    prefix: &str,
    global_only: bool,
    effective_rl: Option<&RateLimitConfig>,
    effective_auth: Option<&AuthConfig>,
    errors: &mut Vec<String>,
) {
    let Some(rl) = effective_rl else {
        return;
    };
    let rl_scope = if global_only {
        "global rate_limit"
    } else {
        "rate_limit"
    };
    let auth_scope = if global_only { "global" } else { "effective" };
    let auth_suffix = if global_only {
        ""
    } else {
        " (endpoint or global)"
    };
    match rl.strategy {
        RateLimitStrategy::ApiKey if effective_auth.is_none_or(|a| a.api_key.is_none()) => {
            errors.push(format!(
                "{prefix}: {rl_scope} strategy 'api_key' requires {auth_scope} 'api_key' authentication{auth_suffix}"
            ));
        }
        RateLimitStrategy::JwtClaim
            if effective_auth.is_none_or(|a| a.jwt.is_none() && a.introspection.is_none()) =>
        {
            errors.push(format!(
                "{prefix}: {rl_scope} strategy 'jwt_claim' requires {auth_scope} 'jwt' or 'introspection' authentication{auth_suffix}"
            ));
        }
        _ => {}
    }
}

pub(super) fn check_duration_bounds(
    field: &str,
    dur: std::time::Duration,
    allow_zero: bool,
    errors: &mut Vec<String>,
) {
    if !allow_zero && dur.is_zero() {
        errors.push(format!("{field} must be greater than 0"));
    } else if dur > super::duration::MAX_SAFE_DURATION {
        errors.push(format!("{field} exceeds maximum safe duration (365d)"));
    }
}

pub fn validate_config(cfg: &GatewayConfig) -> Result<(), ConfigError> {
    let mut errors = Vec::new();
    let listeners = server::validate_server_and_global(cfg, &mut errors);
    server::validate_l4(cfg, &listeners, &mut errors);

    let mut seen_routes: HashSet<RouteConflictKey> = HashSet::new();
    for (ep_idx, ep) in cfg.endpoints.iter().enumerate() {
        endpoint::validate_endpoint(
            cfg,
            ep_idx,
            ep,
            listeners.listener_mtls_enabled,
            &mut seen_routes,
            &mut errors,
        );
    }

    if let Some(default_backend) = &cfg.default_backend {
        let empty_params = HashSet::new();
        backend::validate_backend(
            "default_backend",
            default_backend,
            "/",
            &empty_params,
            &mut errors,
        );
        validate_rate_limit_auth_compat(
            "default_backend",
            true,
            cfg.rate_limit.as_ref().filter(|rl| !rl.disabled),
            cfg.auth.as_ref().filter(|a| !a.disabled),
            &mut errors,
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::Validation(errors))
    }
}

pub(super) fn is_valid_field_path(path: &str) -> bool {
    !path.is_empty() && path.split('.').all(|seg| !seg.is_empty())
}

pub(crate) fn is_valid_path_prefix(prefix: &str) -> bool {
    prefix.starts_with('/')
        && !prefix.contains('?')
        && !prefix.contains('#')
        && !prefix.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

/// Extract declared parameter names from a route path (supports `{name}` and `{*wildcard}`).
pub(super) fn extract_route_params(path: &str) -> HashSet<String> {
    let mut params = HashSet::new();
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            // Skip escaped literal `{{` in matchit route syntax
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            if let Some(end_rel) = path[i + 1..].find('}') {
                let raw = path[i + 1..i + 1 + end_rel].trim();
                let name = raw.strip_prefix('*').unwrap_or(raw).trim();
                if !name.is_empty() {
                    params.insert(name.to_string());
                }
                i = i + 1 + end_rel + 1;
                continue;
            }
        }
        i += 1;
    }
    params
}

/// Extract `{param}` placeholders referenced by a backend `url_pattern` (matching `CompiledUrlTemplate`).
pub(super) fn extract_url_pattern_params(pattern: &str) -> Vec<String> {
    let mut params = Vec::new();
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if let Some(end_rel) = pattern[i + 1..].find('}') {
                let name = pattern[i + 1..i + 1 + end_rel].trim().to_string();
                params.push(name);
                i = i + 1 + end_rel + 1;
                continue;
            }
        }
        i += 1;
    }
    params
}
