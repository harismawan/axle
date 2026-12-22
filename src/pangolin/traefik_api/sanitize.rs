use super::*;

pub(super) fn sanitize_badger(badger: &BadgerConfig) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    if !badger.api_base_url.is_empty() {
        map.insert(
            "apiBaseUrl".to_string(),
            serde_json::Value::String(
                crate::pangolin::access_log::redact_url_secrets(&badger.api_base_url).into_owned(),
            ),
        );
    }
    if !badger.user_session_cookie_name.is_empty() {
        map.insert(
            "userSessionCookieName".to_string(),
            serde_json::Value::String(badger.user_session_cookie_name.clone()),
        );
    }
    if !badger.resource_session_request_param.is_empty() {
        map.insert(
            "resourceSessionRequestParam".to_string(),
            serde_json::Value::String(badger.resource_session_request_param.clone()),
        );
    }
    map.insert(
        "disableForwardAuth".to_string(),
        serde_json::Value::Bool(badger.disable_forward_auth),
    );
    if !badger.trust_ip.is_empty() {
        map.insert(
            "trustip".to_string(),
            serde_json::Value::Array(
                badger
                    .trust_ip
                    .iter()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    if badger.disable_default_cf_ips {
        map.insert(
            "disableDefaultCFIPs".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    if let Some(ref h) = badger.custom_ip_header {
        map.insert(
            "customIPHeader".to_string(),
            serde_json::Value::String(h.clone()),
        );
    }
    if let Some(ref h) = badger.real_ip_header {
        map.insert(
            "realIpHeader".to_string(),
            serde_json::Value::String(h.clone()),
        );
    }
    serde_json::Value::Object(map)
}

pub(super) fn sanitize_crowdsec(cs: &CrowdSecConfig) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("enabled".to_string(), serde_json::Value::Bool(cs.enabled));
    map.insert(
        "crowdsecMode".to_string(),
        serde_json::Value::String(cs.crowdsec_mode.clone()),
    );
    map.insert(
        "defaultDecisionSeconds".to_string(),
        serde_json::Value::Number(cs.default_decision_seconds.into()),
    );
    map.insert(
        "httpTimeoutSeconds".to_string(),
        serde_json::Value::Number(cs.http_timeout_seconds.into()),
    );
    map.insert(
        "updateMaxFailure".to_string(),
        serde_json::Value::Number(cs.update_max_failure.into()),
    );
    map.insert(
        "crowdsecLapiScheme".to_string(),
        serde_json::Value::String(cs.crowdsec_lapi_scheme.clone()),
    );
    if !cs.crowdsec_lapi_host.is_empty() {
        map.insert(
            "crowdsecLapiHost".to_string(),
            serde_json::Value::String(
                crate::pangolin::access_log::redact_url_secrets(&cs.crowdsec_lapi_host)
                    .into_owned(),
            ),
        );
    }
    if !cs.crowdsec_lapi_key.is_empty() {
        map.insert(
            "crowdsecLapiKey".to_string(),
            serde_json::Value::String(REDACTED.to_string()),
        );
    }
    if !cs.crowdsec_lapi_key_file.is_empty() {
        // Never expose local filesystem key paths or file contents over the REST API.
        map.insert(
            "crowdsecLapiKeyFile".to_string(),
            serde_json::Value::String(REDACTED.to_string()),
        );
    }
    map.insert(
        "crowdsecAppsecEnabled".to_string(),
        serde_json::Value::Bool(cs.crowdsec_appsec_enabled),
    );
    if !cs.crowdsec_appsec_host.is_empty() {
        map.insert(
            "crowdsecAppsecHost".to_string(),
            serde_json::Value::String(
                crate::pangolin::access_log::redact_url_secrets(&cs.crowdsec_appsec_host)
                    .into_owned(),
            ),
        );
    }
    map.insert(
        "crowdsecAppsecFailureBlock".to_string(),
        serde_json::Value::Bool(cs.crowdsec_appsec_failure_block),
    );
    map.insert(
        "crowdsecAppsecUnreachableBlock".to_string(),
        serde_json::Value::Bool(cs.crowdsec_appsec_unreachable_block),
    );
    map.insert(
        "crowdsecAppsecBodyLimit".to_string(),
        serde_json::Value::Number((cs.crowdsec_appsec_body_limit as u64).into()),
    );
    map.insert(
        "crowdsecAppsecUnreadableBodyBlock".to_string(),
        serde_json::Value::Bool(cs.crowdsec_appsec_unreadable_body_block),
    );
    if !cs.forwarded_headers_trusted_ips.is_empty() {
        map.insert(
            "forwardedHeadersTrustedIPs".to_string(),
            serde_json::Value::Array(
                cs.forwarded_headers_trusted_ips
                    .iter()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    if !cs.client_trusted_ips.is_empty() {
        map.insert(
            "clientTrustedIPs".to_string(),
            serde_json::Value::Array(
                cs.client_trusted_ips
                    .iter()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    if cs.crowdsec_lapi_tls_insecure_verify {
        map.insert(
            "crowdsecLapiTlsInsecureVerify".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    if !cs.crowdsec_lapi_tls_certificate_authority.is_empty() {
        map.insert(
            "crowdsecLapiTlsCertificateAuthority".to_string(),
            serde_json::Value::String(REDACTED.to_string()),
        );
    }
    if !cs.crowdsec_lapi_tls_certificate_authority_file.is_empty() {
        map.insert(
            "crowdsecLapiTlsCertificateAuthorityFile".to_string(),
            serde_json::Value::String(REDACTED.to_string()),
        );
    }
    if !cs.ban_html_file_path.is_empty() {
        map.insert(
            "banHtmlFilePath".to_string(),
            serde_json::Value::String(REDACTED.to_string()),
        );
    }
    if let Some(code) = cs.ban_status_code {
        map.insert(
            "banStatusCode".to_string(),
            serde_json::Value::Number(code.into()),
        );
    }
    if let Some(code) = cs.http_code {
        map.insert(
            "httpCode".to_string(),
            serde_json::Value::Number(code.into()),
        );
    }
    if !cs.captcha_provider.is_empty() {
        map.insert(
            "captchaProvider".to_string(),
            serde_json::Value::String(cs.captcha_provider.clone()),
        );
    }
    if !cs.captcha_site_key.is_empty() {
        map.insert(
            "captchaSiteKey".to_string(),
            serde_json::Value::String(cs.captcha_site_key.clone()),
        );
    }
    if !cs.captcha_secret_key.is_empty() {
        map.insert(
            "captchaSecretKey".to_string(),
            serde_json::Value::String(REDACTED.to_string()),
        );
    }
    if !cs.captcha_html_file_path.is_empty() {
        map.insert(
            "captchaHtmlFilePath".to_string(),
            serde_json::Value::String(REDACTED.to_string()),
        );
    }
    if !cs.captcha_verify_url.is_empty() {
        map.insert(
            "captchaVerifyUrl".to_string(),
            serde_json::Value::String(
                crate::pangolin::access_log::redact_url_secrets(&cs.captcha_verify_url)
                    .into_owned(),
            ),
        );
    }
    let mut extra_keys: Vec<&String> = cs.extra.keys().collect();
    extra_keys.sort();
    for k in extra_keys {
        map.insert(k.clone(), sanitize_json_value(Some(k), &cs.extra[k]));
    }
    serde_json::Value::Object(map)
}

pub(crate) fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "www-authenticate"
            | "proxy-authenticate"
    ) || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("credential")
        || lower.contains("bearer")
        || lower.contains("private-key")
        || lower.contains("private_key")
        || lower.contains("auth")
        || lower.starts_with("x-key")
        || lower.ends_with("-key")
}

pub(super) fn sanitize_header_map(headers: &HashMap<String, String>) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    let mut keys: Vec<&String> = headers.keys().collect();
    keys.sort();
    for k in keys {
        let v = &headers[k];
        let safe_val = sanitize_string_value(v, is_sensitive_header_name(k));
        out.insert(k.clone(), serde_json::Value::String(safe_val));
    }
    serde_json::Value::Object(out)
}

pub(super) fn is_sensitive_json_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "users"
            | "usersfile"
            | "key"
            | "keyfile"
            | "cert"
            | "certfile"
            | "ca"
            | "cafile"
            | "privatekey"
            | "private_key"
            | "secret"
            | "token"
            | "password"
            | "passwd"
            | "passphrase"
            | "authorization"
            | "cookie"
            | "cookies"
            | "apikey"
            | "api_key"
            | "api-key"
    ) || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("passphrase")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("lapikey")
        || lower.contains("privatekey")
        || lower.contains("private_key")
        || lower.contains("keyfile")
        || lower.contains("key_file")
        || lower.contains("key-file")
        || lower.contains("users_file")
        || lower.contains("users-file")
        || lower.contains("certificateauthority")
        || lower.contains("filepath")
        || lower.contains("file_path")
        || lower.contains("file-path")
        || lower.contains("set-cookie")
        || lower.contains("set_cookie")
        || lower.contains("credential")
        || lower.contains("bearer")
        || lower.contains("authorization")
        || lower.ends_with("key")
        || lower.ends_with("_key")
        || lower.ends_with("-key")
}

pub(super) fn is_header_map_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.contains("headers") && !lower.contains("trusted")
}

pub(super) fn looks_like_secret_value(val: &str) -> bool {
    let trimmed = val.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("-----BEGIN ") && upper.contains("PRIVATE KEY") {
        return true;
    }
    for prefix in ["BEARER ", "BASIC ", "DIGEST "] {
        if let Some(rest) = upper.strip_prefix(prefix) {
            if rest.chars().any(|c| !c.is_whitespace()) {
                return true;
            }
        }
    }
    false
}

pub(super) fn sanitize_string_value(val: &str, force_redact: bool) -> String {
    if val.is_empty() {
        return String::new();
    }
    if force_redact || looks_like_secret_value(val) {
        return REDACTED.to_string();
    }
    if val.contains("://") && (val.contains('@') || val.contains('?')) {
        return crate::pangolin::access_log::redact_url_secrets(val).into_owned();
    }
    val.to_string()
}

/// Find the first top-level `,` outside backtick/quoted literals.
pub(super) fn split_first_unquoted_comma(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if q != b'`' && b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'`' | b'"' | b'\'' => quote = Some(b),
                b',' => return Some((&s[..i], &s[i + 1..])),
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// Redact credential literals inside Traefik `Headers(...)` / `HeadersRegexp(...)` / `Query(...)` /
/// `QueryRegexp(...)` router rules so `/api/http/routers` and `/api/rawdata` never leak static
/// API keys, bearer tokens, or query secrets.
///
/// Uses a single quote-aware scanner so matcher-like substrings inside earlier literals, whitespace
/// between the matcher name and `(`, and commas inside quoted 1-arg `Query(...)` values are all
/// handled accurately.
pub(super) fn sanitize_router_rule(rule: &str) -> String {
    if !rule.contains("Headers") && !rule.contains("Query") {
        return rule.to_string();
    }
    let bytes = rule.as_bytes();
    let mut out = String::with_capacity(rule.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        // Copy closed outer string literals verbatim without scanning their contents for matcher
        // names; if a malformed/disabled rule leaves an outer quote unclosed, fail closed so any
        // trailing `Headers(...)`/`Query(...)` credentials are never leaked.
        if b == b'`' || b == b'"' || b == b'\'' {
            let start = i;
            let q = b;
            let mut closed = false;
            i += 1;
            while i < bytes.len() {
                if q != b'`' && bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                out.push(q as char);
                out.push_str(REDACTED);
                break;
            }
            out.push_str(&rule[start..i]);
            continue;
        }
        // Scan whole-word identifiers to recognize Headers/HeadersRegexp/Query/QueryRegexp.
        if b.is_ascii_alphabetic() || b == b'_' {
            let ident_start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &rule[ident_start..i];
            let is_headers = ident == "Headers" || ident == "HeadersRegexp";
            let is_query = ident == "Query" || ident == "QueryRegexp";
            if is_headers || is_query {
                let ws_start = i;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'(' {
                    let open_idx = i;
                    let inner_start = open_idx + 1;
                    let mut j = inner_start;
                    let mut quote: Option<u8> = None;
                    let mut close_idx: Option<usize> = None;
                    while j < bytes.len() {
                        let c = bytes[j];
                        match quote {
                            Some(q) => {
                                if q != b'`' && c == b'\\' && j + 1 < bytes.len() {
                                    j += 2;
                                    continue;
                                }
                                if c == q {
                                    quote = None;
                                }
                            }
                            None => match c {
                                b'`' | b'"' | b'\'' => quote = Some(c),
                                b')' => {
                                    close_idx = Some(j);
                                    break;
                                }
                                _ => {}
                            },
                        }
                        j += 1;
                    }
                    if let Some(c_idx) = close_idx {
                        let args = &rule[inner_start..c_idx];
                        out.push_str(&rule[ident_start..=open_idx]);
                        if is_headers {
                            if let Some((k_raw, v_raw)) = split_first_unquoted_comma(args) {
                                let k_clean = k_raw
                                    .trim()
                                    .trim_matches(|c| c == '`' || c == '"' || c == '\'');
                                let v_clean = v_raw
                                    .trim()
                                    .trim_matches(|c| c == '`' || c == '"' || c == '\'');
                                if is_sensitive_header_name(k_clean)
                                    || looks_like_secret_value(v_clean)
                                {
                                    out.push_str(k_raw);
                                    out.push_str(", `");
                                    out.push_str(REDACTED);
                                    out.push('`');
                                } else {
                                    out.push_str(args);
                                }
                            } else {
                                out.push_str(args);
                            }
                        } else if let Some((k_raw, v_raw)) = split_first_unquoted_comma(args) {
                            let k_clean = k_raw
                                .trim()
                                .trim_matches(|c| c == '`' || c == '"' || c == '\'');
                            let v_clean = v_raw
                                .trim()
                                .trim_matches(|c| c == '`' || c == '"' || c == '\'');
                            if crate::pangolin::access_log::is_sensitive_query_param(k_clean)
                                || looks_like_secret_value(v_clean)
                            {
                                out.push_str(k_raw);
                                out.push_str(", `");
                                out.push_str(REDACTED);
                                out.push('`');
                            } else {
                                out.push_str(args);
                            }
                        } else {
                            let trimmed = args.trim();
                            let unquoted =
                                trimmed.trim_matches(|c| c == '`' || c == '"' || c == '\'');
                            if let Some((k, v)) = unquoted.split_once('=') {
                                if crate::pangolin::access_log::is_sensitive_query_param(k.trim())
                                    || looks_like_secret_value(v)
                                {
                                    out.push('`');
                                    out.push_str(k.trim());
                                    out.push('=');
                                    out.push_str(REDACTED);
                                    out.push('`');
                                } else {
                                    out.push_str(args);
                                }
                            } else {
                                out.push_str(args);
                            }
                        }
                        out.push(')');
                        i = c_idx + 1;
                        continue;
                    } else {
                        // Malformed/unclosed `Headers(...)`/`Query(...)` rule: fail closed so
                        // unclosed quotes or typos in disabled routers never leak credentials.
                        out.push_str(&rule[ident_start..=open_idx]);
                        out.push_str(REDACTED);
                        break;
                    }
                }
                // Not followed by balanced `(...)`: emit identifier + skipped whitespace verbatim.
                out.push_str(&rule[ident_start..ws_start]);
                i = ws_start;
                continue;
            }
            out.push_str(ident);
            continue;
        }
        // Copy non-ASCII UTF-8 character or single ASCII punctuation byte verbatim.
        let ch_len = rule[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&rule[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Recursively redact secrets in arbitrary JSON config maps (unrecognized middlewares/plugins).
pub(crate) fn sanitize_json_value(
    key_hint: Option<&str>,
    val: &serde_json::Value,
) -> serde_json::Value {
    sanitize_json_value_inner(key_hint, val, false)
}

pub(super) fn sanitize_json_value_inner(
    key_hint: Option<&str>,
    val: &serde_json::Value,
    force_redact: bool,
) -> serde_json::Value {
    let redact = force_redact || key_hint.is_some_and(is_sensitive_json_key);
    let header_map_key = key_hint.is_some_and(is_header_map_key);

    match val {
        serde_json::Value::String(s) => serde_json::Value::String(sanitize_string_value(s, redact)),
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.iter()
                .map(|elem| sanitize_json_value_inner(None, elem, redact))
                .collect(),
        ),
        serde_json::Value::Object(obj) => {
            let mut out = serde_json::Map::with_capacity(obj.len());
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort();
            for k in keys {
                let child = &obj[k];
                let child_redact = redact || (header_map_key && is_sensitive_header_name(k));
                out.insert(
                    k.clone(),
                    sanitize_json_value_inner(Some(k), child, child_redact),
                );
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}
