//! Native Traefik `forwardAuth` HTTP middleware.

use super::{is_hop_by_hop_or_framing, parse_safe_header_name};
use crate::config::{BackendTlsConfig, ServerConfig};
use crate::pangolin::traefik_types::TraefikForwardAuth;
use crate::proxy::l7::aggregate::read_limited_body;
use crate::proxy::l7::client::{
    parse_connection_headers, ParsedUpstreamTls, UpstreamBody, UpstreamClient, UpstreamProtocolMode,
};
use crate::proxy::l7::{full_body, ProxyBody};
use crate::regex_engine::{RegexBudget, SimpleRegex};
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue, LOCATION, SET_COOKIE};
use http::{Method, Request, Response, StatusCode, Uri};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

const MAX_FORWARD_AUTH_RESPONSE_BYTES: usize = 1024 * 1024; // 1 MiB
const WARN_INTERVAL_SECS: u64 = 30;
const DEFAULT_FORWARD_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct CompiledForwardAuth {
    address: Uri,
    trust_forward_header: bool,
    auth_response_headers: Arc<[HeaderName]>,
    auth_response_headers_regex: Option<Arc<SimpleRegex>>,
    auth_request_headers: Option<Arc<[HeaderName]>>,
    add_auth_cookies_to_response: Arc<[String]>,
    forward_body: bool,
    preserve_request_method: bool,
    preserve_location_header: bool,
    max_body_size: Option<usize>,
    tls: Option<Arc<ParsedUpstreamTls>>,
    custom_client: Option<UpstreamClient>,
    timeout: Duration,
    warn_throttle: Arc<crate::util::LogThrottle>,
}

impl std::fmt::Debug for CompiledForwardAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledForwardAuth")
            .field(
                "address",
                &crate::config::redact_configured_url(&self.address.to_string()),
            )
            .field("trust_forward_header", &self.trust_forward_header)
            .field("forward_body", &self.forward_body)
            .field("max_body_size", &self.max_body_size)
            .finish()
    }
}

#[derive(Default)]
pub struct ForwardAuthMutation {
    pub remove_request_headers: Vec<HeaderName>,
    pub set_request_headers: Vec<(HeaderName, HeaderValue)>,
    pub append_response_headers: Vec<(HeaderName, HeaderValue)>,
}

pub enum ForwardAuthOutcome {
    Allow(ForwardAuthMutation),
    Respond(Response<ProxyBody>),
}

/// Resolve a relative `Location` from the auth server against the auth address (Traefik default,
/// disabled by `preserveLocationHeader: true`). Returns `None` when it is already absolute or
/// cannot be resolved, in which case the header is passed through unchanged.
fn resolve_location(auth_address: &Uri, location: &HeaderValue) -> Option<HeaderValue> {
    let loc = location.to_str().ok()?.trim();
    let scheme = auth_address.scheme_str()?;
    let authority = auth_address.authority()?;
    let host_port = authority
        .as_str()
        .rsplit_once('@')
        .map_or(authority.as_str(), |(_, h)| h);
    let has_scheme = loc.split_once(':').is_some_and(|(s, _)| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    });
    if loc.is_empty() || has_scheme {
        return None;
    }
    let resolved = if loc.starts_with("//") {
        format!("{scheme}:{loc}")
    } else if loc.starts_with('/') {
        format!("{scheme}://{host_port}{loc}")
    } else if loc.starts_with('?') {
        format!("{scheme}://{host_port}{}{loc}", auth_address.path())
    } else {
        let base = auth_address.path();
        let dir = base.rsplit_once('/').map_or("", |(d, _)| d);
        format!("{scheme}://{host_port}{dir}/{loc}")
    };
    HeaderValue::from_str(&resolved).ok()
}

/// Request context passed to `CompiledForwardAuth::execute`.
pub struct ForwardAuthRequest<'a> {
    pub parts: &'a http::request::Parts,
    pub effective_headers: &'a HeaderMap,
    pub forwarded_body: Option<Bytes>,
    pub client_ip: IpAddr,
    pub is_l7_trusted: bool,
    pub host_str: &'a str,
    pub effective_scheme: &'a str,
}

impl CompiledForwardAuth {
    pub fn compile(cfg: &TraefikForwardAuth, server_cfg: &ServerConfig) -> Result<Self, String> {
        let addr_raw = cfg.address.trim();
        if addr_raw.is_empty() {
            return Err("forwardAuth.address must not be empty".to_string());
        }
        let safe_addr = crate::config::redact_configured_url(addr_raw);
        let uri: Uri = addr_raw
            .parse()
            .map_err(|e| format!("invalid forwardAuth.address '{safe_addr}': {e}"))?;
        let is_https = match uri.scheme_str() {
            Some(s) if s.eq_ignore_ascii_case("http") => false,
            Some(s) if s.eq_ignore_ascii_case("https") => true,
            _ => {
                return Err(format!(
                    "forwardAuth.address must use http:// or https:// scheme: '{safe_addr}'"
                ));
            }
        };
        if uri.authority().is_none() {
            return Err(format!("forwardAuth.address missing host: '{safe_addr}'"));
        }

        let mut auth_response_headers = Vec::new();
        for raw in &cfg.auth_response_headers {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            auth_response_headers.push(parse_safe_header_name(
                trimmed,
                "forwardAuth.authResponseHeaders",
            )?);
        }
        if let Some(hf) = cfg
            .header_field
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let hn = parse_safe_header_name(hf, "forwardAuth.headerField")?;
            if !auth_response_headers.contains(&hn) {
                auth_response_headers.push(hn);
            }
        }

        let auth_response_headers_regex = match cfg
            .auth_response_headers_regex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(pat) => {
                // Validate raw pattern first so syntax errors report cleanly and unbalanced
                // parentheses cannot escape the `(?i:...)` wrapper, then compile case-insensitively
                // because `http::HeaderName` stores canonical lowercase ASCII names.
                SimpleRegex::new(pat)
                    .map_err(|e| format!("invalid forwardAuth.authResponseHeadersRegex: {e}"))?;
                let ci_pat = format!("(?i:{pat})");
                Some(Arc::new(SimpleRegex::new(&ci_pat).map_err(|e| {
                    format!("invalid forwardAuth.authResponseHeadersRegex: {e}")
                })?))
            }
            None => None,
        };

        let auth_request_headers = if cfg.auth_request_headers.is_empty() {
            None
        } else {
            let mut list = Vec::with_capacity(cfg.auth_request_headers.len());
            for raw in &cfg.auth_request_headers {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let hn = HeaderName::from_bytes(trimmed.as_bytes()).map_err(|e| {
                    format!("invalid forwardAuth.authRequestHeaders '{trimmed}': {e}")
                })?;
                if !is_hop_by_hop_or_framing(hn.as_str()) {
                    list.push(hn);
                }
            }
            Some(list.into())
        };

        let add_auth_cookies_to_response = cfg
            .add_auth_cookies_to_response
            .iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();

        let max_body_size = match cfg.max_body_size {
            Some(n) if n >= 0 => Some(n as usize),
            _ => None,
        };

        if let Some(tls) = &cfg.tls {
            if !tls.extra.is_empty() {
                let keys: Vec<&str> = tls.extra.keys().map(String::as_str).collect();
                return Err(format!(
                    "unsupported forwardAuth.tls field(s) [{}] (fail-closed)",
                    keys.join(", ")
                ));
            }
        }

        let tls = if is_https
            && cfg
                .tls
                .as_ref()
                .and_then(|t| t.insecure_skip_verify)
                .unwrap_or(false)
        {
            let tls_cfg = BackendTlsConfig {
                insecure_skip_verify: true,
                ..Default::default()
            };
            Some(Arc::new(ParsedUpstreamTls::parse(&tls_cfg).map_err(
                |e| format!("failed to build forwardAuth TLS client: {e}"),
            )?))
        } else {
            None
        };

        Ok(Self {
            address: uri,
            trust_forward_header: cfg.trust_forward_header.unwrap_or(false),
            auth_response_headers: auth_response_headers.into(),
            auth_response_headers_regex,
            auth_request_headers,
            add_auth_cookies_to_response,
            forward_body: cfg.forward_body.unwrap_or(false),
            preserve_request_method: cfg.preserve_request_method.unwrap_or(false),
            preserve_location_header: cfg.preserve_location_header.unwrap_or(false),
            max_body_size,
            tls,
            custom_client: None,
            timeout: DEFAULT_FORWARD_AUTH_TIMEOUT,
            warn_throttle: Arc::new(crate::util::LogThrottle::new(WARN_INTERVAL_SECS)),
        }
        .with_own_state(server_cfg))
    }

    /// The same settings with a separate connection pool and log throttle, for another router.
    pub(crate) fn with_own_state(&self, server_cfg: &ServerConfig) -> Self {
        Self {
            custom_client: self
                .tls
                .as_ref()
                .map(|tls| tls.build_client(server_cfg, UpstreamProtocolMode::Auto)),
            warn_throttle: Arc::new(crate::util::LogThrottle::new(WARN_INTERVAL_SECS)),
            ..self.clone()
        }
    }

    #[inline]
    pub fn forward_body(&self) -> bool {
        self.forward_body
    }

    #[inline]
    pub fn max_body_size(&self) -> Option<usize> {
        self.max_body_size
    }

    /// Collect all incoming headers that must be stripped before forwarding upstream
    /// (anti-spoofing for `authResponseHeaders` and `authResponseHeadersRegex`).
    fn collect_spoofable_headers(&self, incoming: &HeaderMap) -> Vec<HeaderName> {
        let mut out = self.auth_response_headers.to_vec();
        if let Some(re) = &self.auth_response_headers_regex {
            let budget = RegexBudget::default();
            // If there are too many to check, the rest may be spoofed as well.
            let may_match = |name: &str| re.is_match_within(name, &budget) || budget.is_exhausted();
            for name in incoming.keys() {
                if !is_hop_by_hop_or_framing(name.as_str())
                    && may_match(name.as_str())
                    && !out.contains(name)
                {
                    out.push(name.clone());
                }
            }
        }
        out
    }

    pub async fn execute(
        &self,
        req: ForwardAuthRequest<'_>,
        default_client: &UpstreamClient,
        endpoint_deadline: tokio::time::Instant,
    ) -> ForwardAuthOutcome {
        let ForwardAuthRequest {
            parts,
            effective_headers,
            forwarded_body,
            client_ip,
            is_l7_trusted,
            host_str,
            effective_scheme,
        } = req;
        // Only trust incoming forwarding headers when BOTH `trustForwardHeader: true` AND the
        // direct peer belongs to configured `trusted_proxies` (fail closed against spoofed
        // `X-Forwarded-*` / `X-Real-IP` / `Forwarded` headers from untrusted peers).
        let effective_trust = self.trust_forward_header && is_l7_trusted;

        let method = if self.forward_body || self.preserve_request_method {
            parts.method.clone()
        } else {
            Method::GET
        };
        let req_body = match forwarded_body {
            Some(b) if self.forward_body && !b.is_empty() => UpstreamBody::full(b),
            _ => UpstreamBody::empty(),
        };

        let mut auth_req = Request::new(req_body);
        *auth_req.method_mut() = method;
        *auth_req.uri_mut() = self.address.clone();

        let conn_nominated = parse_connection_headers(effective_headers);
        let dst = auth_req.headers_mut();

        let is_untrusted_fwd_hdr = |lower: &str| {
            !effective_trust
                && matches!(
                    lower,
                    "x-real-ip" | "forwarded" | "x-forwarded-port" | "x-forwarded-prefix"
                )
        };

        match &self.auth_request_headers {
            Some(allowed) => {
                for hn in allowed.iter() {
                    let lower = hn.as_str();
                    if is_hop_by_hop_or_framing(lower)
                        || conn_nominated.iter().any(|c| c == hn)
                        || is_untrusted_fwd_hdr(lower)
                    {
                        continue;
                    }
                    for val in effective_headers.get_all(hn) {
                        let _ = dst.try_append(hn.clone(), val.clone());
                    }
                }
            }
            None => {
                for (name, val) in effective_headers.iter() {
                    let lower = name.as_str();
                    if is_hop_by_hop_or_framing(lower)
                        || conn_nominated.iter().any(|c| c == name)
                        || is_untrusted_fwd_hdr(lower)
                    {
                        continue;
                    }
                    let _ = dst.try_append(name.clone(), val.clone());
                }
            }
        }

        // X-Forwarded-* headers with anti-spoofing:
        // - `X-Forwarded-Method` and `X-Forwarded-Uri` always reflect the actual incoming request
        //   so clients behind CDNs/ALBs (which do not overwrite them) cannot spoof auth policies.
        // - `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-For` are preserved only when
        //   `effective_trust` (`trustForwardHeader: true` && peer in `trusted_proxies`) holds.
        const XF_METHOD: HeaderName = HeaderName::from_static("x-forwarded-method");
        const XF_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
        const XF_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
        const XF_URI: HeaderName = HeaderName::from_static("x-forwarded-uri");
        const XF_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

        let set_xf = |dst: &mut HeaderMap, hn: HeaderName, val: &str, trust: bool| {
            if trust && effective_headers.contains_key(&hn) {
                if !dst.contains_key(&hn) {
                    for v in effective_headers.get_all(&hn) {
                        let _ = dst.try_append(hn.clone(), v.clone());
                    }
                }
                return;
            }
            dst.remove(&hn);
            if let Ok(hv) = HeaderValue::from_str(val) {
                let _ = dst.try_insert(hn, hv);
            }
        };

        set_xf(dst, XF_METHOD, parts.method.as_str(), false);
        set_xf(dst, XF_PROTO, effective_scheme, effective_trust);
        if !host_str.is_empty() {
            set_xf(dst, XF_HOST, host_str, effective_trust);
        } else if !effective_trust {
            dst.remove(&XF_HOST);
        }
        let pq = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or(parts.uri.path());
        set_xf(dst, XF_URI, pq, false);

        let ip_str = client_ip.to_canonical().to_string();
        if effective_trust && effective_headers.contains_key(&XF_FOR) {
            // Preserve incoming X-Forwarded-For and ensure it's present on auth request
            if !dst.contains_key(&XF_FOR) {
                for v in effective_headers.get_all(&XF_FOR) {
                    let _ = dst.try_append(XF_FOR, v.clone());
                }
            }
        } else {
            dst.remove(&XF_FOR);
            if let Ok(hv) = HeaderValue::from_str(&ip_str) {
                let _ = dst.try_insert(XF_FOR, hv);
            }
        }

        let client = self.custom_client.as_ref().unwrap_or(default_client);
        let auth_deadline =
            crate::proxy::l7::upstream::deadline_after(tokio::time::Instant::now(), self.timeout)
                .min(endpoint_deadline);

        let resp = match tokio::time::timeout_at(auth_deadline, client.request(auth_req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(error = %e, suppressed, "forwardAuth subrequest failed; failing closed");
                }
                return ForwardAuthOutcome::Respond(crate::proxy::l7::error_json(
                    StatusCode::BAD_GATEWAY,
                    "forwardAuth upstream error",
                ));
            }
            Err(_) => {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        suppressed,
                        "forwardAuth subrequest timed out; failing closed"
                    );
                }
                return ForwardAuthOutcome::Respond(crate::proxy::l7::error_json(
                    StatusCode::GATEWAY_TIMEOUT,
                    "forwardAuth timeout exceeded",
                ));
            }
        };

        let status = resp.status();
        let (resp_parts, resp_body) = resp.into_parts();

        if status.is_success() {
            drop(resp_body);

            let mut mutation = ForwardAuthMutation {
                remove_request_headers: self.collect_spoofable_headers(effective_headers),
                set_request_headers: Vec::new(),
                append_response_headers: Vec::new(),
            };

            let resp_conn_nominated = parse_connection_headers(&resp_parts.headers);
            let budget = RegexBudget::default();
            for (name, val) in resp_parts.headers.iter() {
                if is_hop_by_hop_or_framing(name.as_str())
                    || resp_conn_nominated.iter().any(|c| c == name)
                {
                    continue;
                }
                let allowed_exact = self.auth_response_headers.contains(name);
                let allowed_regex = self
                    .auth_response_headers_regex
                    .as_ref()
                    .is_some_and(|re| re.is_match_within(name.as_str(), &budget));
                if allowed_exact || allowed_regex {
                    mutation
                        .set_request_headers
                        .push((name.clone(), val.clone()));
                }
            }

            if !self.add_auth_cookies_to_response.is_empty() {
                for sc in resp_parts.headers.get_all(SET_COOKIE) {
                    if let Ok(raw) = sc.to_str() {
                        if let Some((cookie_name, _)) = raw.split_once('=') {
                            let cname = cookie_name.trim();
                            if self
                                .add_auth_cookies_to_response
                                .iter()
                                .any(|want| want == cname)
                            {
                                mutation
                                    .append_response_headers
                                    .push((SET_COOKIE, sc.clone()));
                            }
                        }
                    }
                }
            }

            return ForwardAuthOutcome::Allow(mutation);
        }

        // Non-2xx: return auth server's status, safe headers, and body directly to client.
        let body_bytes = match tokio::time::timeout_at(
            auth_deadline,
            read_limited_body(resp_body, MAX_FORWARD_AUTH_RESPONSE_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(_)) => {
                return ForwardAuthOutcome::Respond(crate::proxy::l7::error_json(
                    StatusCode::BAD_GATEWAY,
                    "forwardAuth response body too large or unreadable",
                ));
            }
            Err(_) => {
                return ForwardAuthOutcome::Respond(crate::proxy::l7::error_json(
                    StatusCode::GATEWAY_TIMEOUT,
                    "forwardAuth response body timed out",
                ));
            }
        };

        let resp_conn_nominated = parse_connection_headers(&resp_parts.headers);
        let mut out_resp = Response::new(full_body(body_bytes));
        *out_resp.status_mut() = status;
        let out_hdrs = out_resp.headers_mut();
        for (name, val) in resp_parts.headers.iter() {
            if is_hop_by_hop_or_framing(name.as_str())
                || resp_conn_nominated.iter().any(|c| c == name)
            {
                continue;
            }
            if *name == LOCATION && !self.preserve_location_header {
                if let Some(abs) = resolve_location(&self.address, val) {
                    let _ = out_hdrs.try_append(LOCATION, abs);
                    continue;
                }
            }
            let _ = out_hdrs.try_append(name.clone(), val.clone());
        }
        ForwardAuthOutcome::Respond(out_resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_that_are_too_expensive_to_check_count_as_spoofed() {
        let auth = CompiledForwardAuth::compile(
            &crate::pangolin::traefik_types::TraefikForwardAuth {
                address: "http://auth.internal/".into(),
                auth_response_headers_regex: Some("(?:x{1000}){4}|^x-user-".into()),
                ..Default::default()
            },
            &ServerConfig::default(),
        )
        .unwrap();
        let spoofable = |names: &[&str]| {
            let names = names.iter().map(|name| name.parse::<HeaderName>().unwrap());
            let headers: HeaderMap = names.map(|n| (n, HeaderValue::from_static("1"))).collect();
            auth.collect_spoofable_headers(&headers).len()
        };
        assert_eq!(spoofable(&["accept", "x-user-id"]), 1);
        let long = "y".repeat(100);
        let expensive: Vec<String> = (0..40).map(|i| format!("{}{i}", "x".repeat(990))).collect();
        let mut names: Vec<&str> = expensive.iter().map(String::as_str).collect();
        names.extend([long.as_str(), "accept", "x-user-id"]);
        assert!(spoofable(&names) >= 3, "the last ones are not checked");
    }

    #[test]
    fn relative_locations_resolve_against_the_auth_address() {
        let auth: Uri = "http://user:pw@auth.internal:9000/api/verify"
            .parse()
            .unwrap();
        let resolve = |loc: &'static str| {
            resolve_location(&auth, &HeaderValue::from_static(loc))
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert_eq!(
            resolve("/login?x=http://a").as_deref(),
            Some("http://auth.internal:9000/login?x=http://a")
        );
        assert_eq!(
            resolve("login").as_deref(),
            Some("http://auth.internal:9000/api/login")
        );
        assert_eq!(
            resolve("?rd=1").as_deref(),
            Some("http://auth.internal:9000/api/verify?rd=1")
        );
        assert_eq!(
            resolve("//sso.example.com/a").as_deref(),
            Some("http://sso.example.com/a")
        );
        assert_eq!(resolve("https://sso.example.com/a"), None);
    }

    #[test]
    fn routers_sharing_an_auth_server_keep_their_own_state() {
        let cfg = TraefikForwardAuth {
            address: "http://127.0.0.1:1/".into(),
            auth_response_headers: vec!["X-User".into()],
            ..Default::default()
        };
        let a = CompiledForwardAuth::compile(&cfg, &ServerConfig::default()).unwrap();
        let b = a.with_own_state(&ServerConfig::default());
        assert!(Arc::ptr_eq(
            &a.auth_response_headers,
            &b.auth_response_headers
        ));
        assert!(!Arc::ptr_eq(&a.warn_throttle, &b.warn_throttle));
    }
}
