use crate::proxy::l7::aggregate::read_limited_body;
use crate::proxy::l7::client::{UpstreamBody, UpstreamClient};
use crate::proxy::l7::{full_body, ProxyBody};
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE,
    WWW_AUTHENTICATE,
};
use http::{Method, Request, Response, StatusCode};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;
use tracing::{debug, warn};

/// Protocol version reported to Pangolin in `/badger/verify-session`.
pub const BADGER_VERSION: &str = "1.8.0";

const DEFAULT_USER_SESSION_COOKIE_NAME: &str = "p_session_token";
const DEFAULT_RESOURCE_SESSION_REQUEST_PARAM: &str = "p_session_request";
const DEFAULT_REMOTE_USER_ID_HEADER: &str = "Remote-User-Id";
const DEFAULT_REMOTE_VIRTUAL_API_KEY_ID_HEADER: &str = "Remote-Virtual-Api-Key-Id";
const DEFAULT_REMOTE_USER_HEADER: &str = "Remote-User";
const DEFAULT_REMOTE_EMAIL_HEADER: &str = "Remote-Email";
const DEFAULT_REMOTE_NAME_HEADER: &str = "Remote-Name";
const DEFAULT_REMOTE_ROLE_HEADER: &str = "Remote-Role";

const MAX_BADGER_RESPONSE_BYTES: usize = 1024 * 1024; // 1 MiB
const DEFAULT_BADGER_TIMEOUT: Duration = Duration::from_secs(10);

/// Default Cloudflare edge IPv4 & IPv6 CIDRs (matching `fosrl/badger/ips/ips.go`).
pub const DEFAULT_CF_IPS: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Configuration for the native Pangolin Badger middleware (`fosrl/badger` v1.8.0 compatible).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BadgerConfig {
    #[serde(default)]
    pub api_base_url: String,
    #[serde(default)]
    pub user_session_cookie_name: String,
    #[serde(default)]
    pub resource_session_request_param: String,
    #[serde(default)]
    pub access_token_query_param: Option<String>,
    #[serde(default, alias = "accessTokenIdHeader")]
    pub access_token_id_header: Option<String>,
    #[serde(default)]
    pub access_token_header: Option<String>,
    #[serde(default)]
    pub disable_forward_auth: bool,
    #[serde(default, alias = "trustip")]
    pub trust_ip: Vec<String>,
    #[serde(default, alias = "disableDefaultCFIPs")]
    pub disable_default_cf_ips: bool,
    #[serde(default, alias = "customIPHeader")]
    pub custom_ip_header: Option<String>,
    #[serde(default, alias = "realIpHeader")]
    pub real_ip_header: Option<String>,
    #[serde(default, alias = "remoteUserIdHeader")]
    pub remote_user_id_header: Option<String>,
    #[serde(default, alias = "remoteVirtualApiKeyIdHeader")]
    pub remote_virtual_api_key_id_header: Option<String>,
    #[serde(default)]
    pub remote_user_header: Option<String>,
    #[serde(default)]
    pub remote_email_header: Option<String>,
    #[serde(default)]
    pub remote_name_header: Option<String>,
    #[serde(default)]
    pub remote_role_header: Option<String>,
}

/// Pre-compiled Badger middleware runtime state.
#[derive(Debug, Clone)]
pub struct CompiledBadger {
    exchange_url: String,
    verify_url: String,
    user_session_cookie_name: String,
    resource_session_request_param: String,
    access_token_query_param: Option<String>,
    access_token_id_header: Option<HeaderName>,
    access_token_header: Option<HeaderName>,
    disable_forward_auth: bool,
    trust_ips: Vec<IpNet>,
    cf_ips: Vec<IpNet>,
    custom_ip_header: Option<HeaderName>,
    real_ip_header: Option<HeaderName>,
    remote_user_id_header: HeaderName,
    remote_virtual_api_key_id_header: HeaderName,
    remote_user_header: HeaderName,
    remote_email_header: HeaderName,
    remote_name_header: HeaderName,
    remote_role_header: HeaderName,
    timeout: Duration,
    warn_throttle: std::sync::Arc<crate::util::LogThrottle>,
}

/// Request and response mutations emitted by Badger when a request is allowed upstream.
#[derive(Debug, Default)]
pub struct BadgerMutation {
    pub real_ip: String,
    pub set_request_headers: Vec<(HeaderName, HeaderValue)>,
    pub remove_request_headers: Vec<HeaderName>,
    /// If `Some(opt_query)`, replaces the request query string (`None` strips query completely).
    pub rewritten_query: Option<Option<String>>,
    /// Headers (`Set-Cookie` and `data.responseHeaders`) to append to the client response.
    pub append_response_headers: Vec<(HeaderName, HeaderValue)>,
}

/// Result of executing the Badger middleware on an incoming request.
pub enum BadgerOutcome {
    Forward(BadgerMutation),
    Respond(Response<ProxyBody>),
}

#[derive(Serialize)]
struct ExchangeSessionBody<'a> {
    #[serde(rename = "requestToken")]
    request_token: &'a str,
    #[serde(rename = "host")]
    request_host: &'a str,
    #[serde(rename = "requestIp")]
    request_ip: &'a str,
}

#[derive(Deserialize)]
struct ExchangeSessionResponse {
    data: ExchangeSessionData,
}

#[derive(Deserialize, Default)]
struct ExchangeSessionData {
    #[serde(default)]
    valid: bool,
    #[serde(default)]
    cookie: Option<String>,
    #[serde(default, rename = "responseHeaders")]
    response_headers: Option<HashMap<String, String>>,
}

#[derive(Serialize)]
struct VerifyBody<'a> {
    sessions: HashMap<String, String>,
    #[serde(rename = "originalRequestURL")]
    original_request_url: String,
    scheme: &'a str,
    host: &'a str,
    path: &'a str,
    method: &'a str,
    tls: bool,
    #[serde(rename = "requestIp")]
    request_ip: &'a str,
    headers: HashMap<String, String>,
    query: HashMap<String, String>,
    #[serde(rename = "badgerVersion")]
    badger_version: &'static str,
}

#[derive(Deserialize)]
struct ClientErrorResponse {
    #[serde(default, rename = "statusCode")]
    status_code: u16,
    #[serde(default, rename = "contentType")]
    content_type: String,
    #[serde(default)]
    body: String,
}

#[derive(Deserialize)]
struct VerifyResponse {
    data: VerifyData,
}

#[derive(Deserialize, Default)]
struct VerifyData {
    #[serde(default, rename = "headerAuthChallenged")]
    header_auth_challenged: bool,
    #[serde(default)]
    valid: bool,
    #[serde(default, rename = "redirectUrl")]
    redirect_url: Option<String>,
    #[serde(default, rename = "redirectPermanent")]
    redirect_permanent: Option<bool>,
    #[serde(default, rename = "userId")]
    user_id: Option<String>,
    #[serde(default, rename = "dontStripSession")]
    dont_strip_session: bool,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default, rename = "virtualApiKeyId")]
    virtual_api_key_id: Option<String>,
    #[serde(default, rename = "responseHeaders")]
    response_headers: Option<HashMap<String, String>>,
    #[serde(default, rename = "clientError")]
    client_error: Option<ClientErrorResponse>,
}

#[derive(Deserialize)]
struct CfVisitor {
    scheme: String,
}

fn parse_header_name(raw: Option<&str>, default: &'static str) -> Result<HeaderName, String> {
    let s = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default);
    HeaderName::from_bytes(s.as_bytes()).map_err(|e| format!("invalid header name '{s}': {e}"))
}

fn parse_opt_header_name(raw: Option<&str>) -> Result<Option<HeaderName>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => HeaderName::from_bytes(s.as_bytes())
            .map(Some)
            .map_err(|e| format!("invalid header name '{s}': {e}")),
        None => Ok(None),
    }
}

/// Normalize IPv4-mapped IPv6 CIDRs (`::ffff:10.0.0.0/104`) into canonical IPv4 CIDRs so
/// `.contains(&peer_ip.to_canonical())` matches consistently across IPv4 & dual-stack IPv6 sockets.
pub(crate) fn canonicalize_ip_net(net: IpNet) -> IpNet {
    crate::util::canonicalize_ip_net(net)
}

fn parse_ip_or_cidr(raw: &str) -> Result<IpNet, String> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(canonicalize_ip_net(net));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(ip.to_canonical()));
    }
    Err(format!("invalid trustip CIDR '{trimmed}'"))
}

impl CompiledBadger {
    pub fn compile(
        cfg: &BadgerConfig,
        fallback_api_base_url: Option<&str>,
    ) -> Result<Self, String> {
        let api_base = if !cfg.api_base_url.trim().is_empty() {
            cfg.api_base_url.trim().trim_end_matches('/').to_string()
        } else if let Some(fb) = fallback_api_base_url {
            fb.trim().trim_end_matches('/').to_string()
        } else {
            String::new()
        };

        let user_session_cookie_name = if !cfg.user_session_cookie_name.trim().is_empty() {
            cfg.user_session_cookie_name.trim().to_string()
        } else {
            DEFAULT_USER_SESSION_COOKIE_NAME.to_string()
        };

        let resource_session_request_param =
            if !cfg.resource_session_request_param.trim().is_empty() {
                cfg.resource_session_request_param.trim().to_string()
            } else {
                DEFAULT_RESOURCE_SESSION_REQUEST_PARAM.to_string()
            };

        if !cfg.disable_forward_auth && api_base.is_empty() {
            return Err("badger apiBaseUrl is required when forward auth is enabled".to_string());
        }

        let mut trust_ips = Vec::new();
        for cidr in &cfg.trust_ip {
            trust_ips.push(parse_ip_or_cidr(cidr)?);
        }
        let mut cf_ips = Vec::new();
        if !cfg.disable_default_cf_ips {
            for cidr in DEFAULT_CF_IPS {
                if let Ok(net) = cidr.parse::<IpNet>() {
                    cf_ips.push(canonicalize_ip_net(net));
                }
            }
        }

        Ok(Self {
            exchange_url: format!("{api_base}/badger/exchange-session"),
            verify_url: format!("{api_base}/badger/verify-session"),
            user_session_cookie_name,
            resource_session_request_param,
            access_token_query_param: cfg
                .access_token_query_param
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
            access_token_id_header: parse_opt_header_name(cfg.access_token_id_header.as_deref())?,
            access_token_header: parse_opt_header_name(cfg.access_token_header.as_deref())?,
            disable_forward_auth: cfg.disable_forward_auth,
            trust_ips,
            cf_ips,
            custom_ip_header: parse_opt_header_name(cfg.custom_ip_header.as_deref())?,
            real_ip_header: parse_opt_header_name(cfg.real_ip_header.as_deref())?,
            remote_user_id_header: parse_header_name(
                cfg.remote_user_id_header.as_deref(),
                DEFAULT_REMOTE_USER_ID_HEADER,
            )?,
            remote_virtual_api_key_id_header: parse_header_name(
                cfg.remote_virtual_api_key_id_header.as_deref(),
                DEFAULT_REMOTE_VIRTUAL_API_KEY_ID_HEADER,
            )?,
            remote_user_header: parse_header_name(
                cfg.remote_user_header.as_deref(),
                DEFAULT_REMOTE_USER_HEADER,
            )?,
            remote_email_header: parse_header_name(
                cfg.remote_email_header.as_deref(),
                DEFAULT_REMOTE_EMAIL_HEADER,
            )?,
            remote_name_header: parse_header_name(
                cfg.remote_name_header.as_deref(),
                DEFAULT_REMOTE_NAME_HEADER,
            )?,
            remote_role_header: parse_header_name(
                cfg.remote_role_header.as_deref(),
                DEFAULT_REMOTE_ROLE_HEADER,
            )?,
            timeout: DEFAULT_BADGER_TIMEOUT,
            warn_throttle: std::sync::Arc::new(crate::util::LogThrottle::new(30)),
        })
    }

    #[inline]
    pub fn is_forward_auth_disabled(&self) -> bool {
        self.disable_forward_auth
    }

    #[inline]
    fn is_trusted_ip(&self, ip: IpAddr) -> bool {
        let canon = ip.to_canonical();
        self.trust_ips.iter().any(|net| net.contains(&canon))
            || self.cf_ips.iter().any(|net| net.contains(&canon))
    }

    fn is_cloudflare_ip(&self, ip: IpAddr) -> bool {
        let canon = ip.to_canonical();
        self.cf_ips.iter().any(|net| net.contains(&canon))
    }

    /// Extract the real client IP from a single-IP (`CF-Connecting-IP`) or multi-hop
    /// (`X-Forwarded-For`) header by walking occurrences and comma-separated entries right-to-left,
    /// skipping trusted proxies and failing closed on malformed or non-UTF-8 entries.
    fn extract_real_ip_from_header(&self, headers: &HeaderMap, hdr: &HeaderName) -> Option<String> {
        let mut last_valid: Option<IpAddr> = None;
        for hv in headers.get_all(hdr).iter().rev() {
            let Ok(raw) = hv.to_str() else {
                return last_valid.map(|ip| ip.to_string());
            };
            for part in raw.rsplit(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    return last_valid.map(|ip| ip.to_string());
                }
                let Ok(ip) = trimmed.parse::<IpAddr>() else {
                    return last_valid.map(|ip| ip.to_string());
                };
                let canon = ip.to_canonical();
                if !self.is_trusted_ip(canon) {
                    return Some(canon.to_string());
                }
                last_valid = Some(canon);
            }
        }
        last_valid.map(|ip| ip.to_string())
    }

    fn resolve_real_ip(&self, peer_ip: IpAddr, headers: &HeaderMap) -> (String, bool, bool, bool) {
        let canon_peer = peer_ip.to_canonical();
        let is_cf = self.is_cloudflare_ip(canon_peer);
        let is_explicit_trust = self.trust_ips.iter().any(|net| net.contains(&canon_peer));
        let is_trusted = is_cf || is_explicit_trust;
        if is_explicit_trust {
            if let Some(custom_hdr) = &self.custom_ip_header {
                if let Some(val) = self.extract_real_ip_from_header(headers, custom_hdr) {
                    return (val, true, is_cf, true);
                }
            }
        }
        if is_cf {
            const CF_CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");
            if let Some(cf_ip) = self.extract_real_ip_from_header(headers, &CF_CONNECTING_IP) {
                return (cf_ip, true, true, is_explicit_trust);
            }
        }
        (canon_peer.to_string(), is_trusted, is_cf, is_explicit_trust)
    }

    /// Apply IP & scheme headers and return the effective external scheme (`"http"` or `"https"`).
    #[allow(clippy::too_many_arguments)]
    fn apply_ip_headers(
        &self,
        headers: &HeaderMap,
        real_ip: &str,
        is_trusted: bool,
        is_cf: bool,
        is_explicit_trust: bool,
        is_tls: bool,
        mutation: &mut BadgerMutation,
    ) -> &'static str {
        let mut scheme = if is_tls { "https" } else { "http" };

        if let Ok(ip_hv) = HeaderValue::from_str(real_ip) {
            if is_trusted {
                let cf_scheme = if is_cf {
                    headers
                        .get_all("cf-visitor")
                        .iter()
                        .next_back()
                        .and_then(|v| v.to_str().ok())
                        .and_then(|raw| serde_json::from_str::<CfVisitor>(raw).ok())
                        .and_then(|parsed| {
                            if parsed.scheme.eq_ignore_ascii_case("https") {
                                Some("https")
                            } else if parsed.scheme.eq_ignore_ascii_case("http") {
                                Some("http")
                            } else {
                                None
                            }
                        })
                } else {
                    // Non-Cloudflare trusted proxy: strip spoofable CF-* headers.
                    mutation
                        .remove_request_headers
                        .push(HeaderName::from_static("cf-visitor"));
                    mutation
                        .remove_request_headers
                        .push(HeaderName::from_static("cf-connecting-ip"));
                    None
                };
                let xfp_scheme = headers
                    .get_all("x-forwarded-proto")
                    .iter()
                    .next_back()
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.rsplit(',').next())
                    .map(str::trim)
                    .and_then(|xfp| {
                        if xfp.eq_ignore_ascii_case("https") {
                            Some("https")
                        } else if xfp.eq_ignore_ascii_case("http") {
                            Some("http")
                        } else {
                            None
                        }
                    });
                if let Some(resolved) = cf_scheme.or(xfp_scheme) {
                    scheme = resolved;
                }
                mutation.set_request_headers.push((
                    HeaderName::from_static("x-forwarded-proto"),
                    HeaderValue::from_static(scheme),
                ));
                mutation
                    .set_request_headers
                    .push((HeaderName::from_static("x-forwarded-for"), ip_hv.clone()));
                mutation
                    .set_request_headers
                    .push((HeaderName::from_static("x-real-ip"), ip_hv.clone()));
                // Cloudflare forwards arbitrary client headers unmodified: strip spoofable
                // `custom_ip_header` when peer matched only Cloudflare CIDRs, not `trust_ip`.
                if !is_explicit_trust {
                    if let Some(custom_hdr) = &self.custom_ip_header {
                        mutation.remove_request_headers.push(custom_hdr.clone());
                    }
                }
            } else {
                // Untrusted peer: overwrite XFF/XFP/X-Real-Ip and strip spoofable proxy headers.
                mutation
                    .set_request_headers
                    .push((HeaderName::from_static("x-forwarded-for"), ip_hv.clone()));
                mutation.set_request_headers.push((
                    HeaderName::from_static("x-forwarded-proto"),
                    HeaderValue::from_static(scheme),
                ));
                mutation
                    .set_request_headers
                    .push((HeaderName::from_static("x-real-ip"), ip_hv.clone()));
                mutation
                    .remove_request_headers
                    .push(HeaderName::from_static("cf-visitor"));
                mutation
                    .remove_request_headers
                    .push(HeaderName::from_static("cf-connecting-ip"));
                if let Some(custom_hdr) = &self.custom_ip_header {
                    mutation.remove_request_headers.push(custom_hdr.clone());
                }
            }

            if let Some(real_hdr) = &self.real_ip_header {
                mutation.set_request_headers.push((real_hdr.clone(), ip_hv));
            }
        }
        scheme
    }

    /// Execute Badger middleware on an incoming request.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute(
        &self,
        parts: &http::request::Parts,
        peer_ip: IpAddr,
        host: &str,
        is_tls: bool,
        client: &UpstreamClient,
        endpoint_deadline: tokio::time::Instant,
    ) -> BadgerOutcome {
        let (real_ip, is_trusted, is_cf, is_explicit_trust) =
            self.resolve_real_ip(peer_ip, &parts.headers);
        let mut mutation = BadgerMutation {
            real_ip: real_ip.clone(),
            ..Default::default()
        };
        let scheme = self.apply_ip_headers(
            &parts.headers,
            &real_ip,
            is_trusted,
            is_cf,
            is_explicit_trust,
            is_tls,
            &mut mutation,
        );

        if self.disable_forward_auth {
            return BadgerOutcome::Forward(mutation);
        }

        let path = parts.uri.path();
        let raw_query = parts.uri.query();
        let query_pairs = parse_query_pairs(raw_query);

        let had_access_token_query = self
            .access_token_query_param
            .as_deref()
            .is_some_and(|p| query_pairs.iter().any(|(k, v)| k == p && !v.is_empty()));

        // 1. Exchange session request token (`p_session_request`) if present in query string.
        if let Some((_, req_token)) = query_pairs
            .iter()
            .find(|(k, v)| k == &self.resource_session_request_param && !v.is_empty())
        {
            let body = ExchangeSessionBody {
                request_token: req_token,
                request_host: host,
                request_ip: &real_ip,
            };
            let json_bytes = match serde_json::to_vec(&body) {
                Ok(b) => b,
                Err(e) => {
                    warn!(error = %e, "badger failed to serialize exchange-session request");
                    return BadgerOutcome::Respond(plain_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Internal Server Error",
                    ));
                }
            };
            let resp = match post_json(
                client,
                &self.exchange_url,
                json_bytes,
                self.timeout,
                endpoint_deadline,
            )
            .await
            {
                Ok(r) => r,
                Err(e) => {
                    if let Some(suppressed) = self.warn_throttle.should_log() {
                        warn!(
                            error = %e,
                            url = %crate::config::redact_url_userinfo(&self.exchange_url),
                            suppressed,
                            "badger exchange-session HTTP call failed"
                        );
                    }
                    return BadgerOutcome::Respond(plain_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Internal Server Error",
                    ));
                }
            };

            if resp.status.is_server_error() {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(status = %resp.status, suppressed, "badger exchange-session returned 5xx");
                }
                return BadgerOutcome::Respond(plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal Server Error",
                ));
            }
            if resp.status.is_success() {
                let parsed: ExchangeSessionResponse = match serde_json::from_slice(&resp.body) {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(suppressed) = self.warn_throttle.should_log() {
                            warn!(error = %e, suppressed, "badger failed to decode exchange-session JSON");
                        }
                        return BadgerOutcome::Respond(plain_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Internal Server Error",
                        ));
                    }
                };

                let cookie_opt = parsed.data.cookie.filter(|c| !c.is_empty());
                if cookie_opt.is_some()
                    || (parsed.data.valid && resp.headers.contains_key(SET_COOKIE))
                {
                    let cleaned_query =
                        strip_raw_query_params(raw_query, &[&self.resource_session_request_param]);
                    let redirect_url = build_full_url(scheme, host, path, cleaned_query.as_deref());
                    let mut builder = Response::builder()
                        .status(StatusCode::FOUND)
                        .header(LOCATION, redirect_url);
                    for hv in resp.headers.get_all(SET_COOKIE) {
                        builder = builder.header(SET_COOKIE, hv.clone());
                    }
                    if let Some(cookie) = cookie_opt {
                        if let Ok(hv) = HeaderValue::from_str(&cookie) {
                            builder = builder.header(SET_COOKIE, hv);
                        }
                    }
                    if let Some(extra) = parsed.data.response_headers {
                        for (k, v) in extra.into_iter().take(MAX_BADGER_EXTRA_HEADERS) {
                            if let (Ok(hn), Ok(hv)) = (
                                HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_str(&v),
                            ) {
                                if is_unsafe_badger_resp_header(&hn) {
                                    continue;
                                }
                                builder = builder.header(hn, hv);
                            }
                        }
                    }
                    debug!("badger exchanged session token and issued redirect");
                    return BadgerOutcome::Respond(
                        builder.body(full_body(Bytes::new())).unwrap_or_else(|_| {
                            plain_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
                        }),
                    );
                }
            }
            // Non-2xx (4xx invalid/expired exchange token) or empty cookie falls through to verify-session.
        }

        // 2. Verify session (`POST {apiBaseUrl}/badger/verify-session`).
        let cookies = extract_session_cookies(&parts.headers, &self.user_session_cookie_name);
        let original_request_url = build_full_url(scheme, host, path, raw_query);

        // Reject duplicate authentication headers fail-closed to prevent header smuggling between
        // Pangolin verify-session and upstream backends.
        let mut auth_check_headers: smallvec::SmallVec<[&HeaderName; 3]> =
            smallvec::smallvec![&http::header::AUTHORIZATION];
        if let Some(ref hn) = self.access_token_header {
            auth_check_headers.push(hn);
        }
        if let Some(ref hn) = self.access_token_id_header {
            auth_check_headers.push(hn);
        }
        for hn in auth_check_headers {
            if parts.headers.get_all(hn).iter().count() > 1 {
                return BadgerOutcome::Respond(plain_error(
                    StatusCode::BAD_REQUEST,
                    "Bad Request: duplicate authentication header",
                ));
            }
        }

        // Build effective headers snapshot reflecting IP header sanitization computed above,
        // combining duplicate headers per RFC 9110 §5.3 (`"; "` for Cookie, `", "` otherwise).
        let mut req_headers_map: HashMap<String, String> =
            HashMap::with_capacity(parts.headers.len() + 4);
        for (name, val) in &parts.headers {
            if let Ok(s) = val.to_str() {
                let canon = canonical_http_header_name(name.as_str());
                let sep = if name == http::header::COOKIE {
                    "; "
                } else {
                    ", "
                };
                req_headers_map
                    .entry(canon)
                    .and_modify(|existing| {
                        existing.push_str(sep);
                        existing.push_str(s);
                    })
                    .or_insert_with(|| s.to_string());
            }
        }
        for rm in &mutation.remove_request_headers {
            req_headers_map.remove(&canonical_http_header_name(rm.as_str()));
        }
        for (name, val) in &mutation.set_request_headers {
            if let Ok(s) = val.to_str() {
                req_headers_map.insert(canonical_http_header_name(name.as_str()), s.to_string());
            }
        }

        let mut query_map = HashMap::with_capacity(query_pairs.len());
        for (k, v) in &query_pairs {
            query_map.entry(k.clone()).or_insert_with(|| v.clone());
        }

        let verify_body = VerifyBody {
            sessions: cookies,
            original_request_url,
            scheme: "",
            host,
            path,
            method: parts.method.as_str(),
            tls: is_tls || scheme == "https",
            request_ip: &real_ip,
            headers: req_headers_map,
            query: query_map,
            badger_version: BADGER_VERSION,
        };

        let json_bytes = match serde_json::to_vec(&verify_body) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %e, "badger failed to serialize verify-session request");
                return BadgerOutcome::Respond(plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal Server Error",
                ));
            }
        };

        let resp = match post_json(
            client,
            &self.verify_url,
            json_bytes,
            self.timeout,
            endpoint_deadline,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        error = %e,
                        url = %crate::config::redact_url_userinfo(&self.verify_url),
                        suppressed,
                        "badger verify-session HTTP call failed"
                    );
                }
                return BadgerOutcome::Respond(plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal Server Error",
                ));
            }
        };

        let mut extra_resp_headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        let mut received_set_cookie = false;
        for hv in resp.headers.get_all(SET_COOKIE) {
            received_set_cookie = true;
            extra_resp_headers.push((SET_COOKIE, hv.clone()));
        }

        if resp.status != StatusCode::OK {
            if let Some(suppressed) = self.warn_throttle.should_log() {
                warn!(status = %resp.status, suppressed, "badger verify-session returned non-200");
            }
            return BadgerOutcome::Respond(attach_headers(
                plain_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
                &extra_resp_headers,
            ));
        }

        let parsed: VerifyResponse = match serde_json::from_slice(&resp.body) {
            Ok(v) => v,
            Err(e) => {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(error = %e, suppressed, "badger failed to decode verify-session JSON");
                }
                return BadgerOutcome::Respond(attach_headers(
                    plain_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
                    &extra_resp_headers,
                ));
            }
        };

        // Always strip client-supplied identity headers to prevent spoofing.
        mutation
            .remove_request_headers
            .push(self.remote_user_header.clone());
        mutation
            .remove_request_headers
            .push(self.remote_email_header.clone());
        mutation
            .remove_request_headers
            .push(self.remote_name_header.clone());
        mutation
            .remove_request_headers
            .push(self.remote_role_header.clone());
        mutation
            .remove_request_headers
            .push(self.remote_user_id_header.clone());
        mutation
            .remove_request_headers
            .push(self.remote_virtual_api_key_id_header.clone());

        const MAX_BADGER_EXTRA_HEADERS: usize = 128;
        if let Some(resp_hdrs) = parsed.data.response_headers {
            for (k, v) in resp_hdrs.into_iter().take(MAX_BADGER_EXTRA_HEADERS) {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    if is_unsafe_badger_resp_header(&hn) {
                        continue;
                    }
                    extra_resp_headers.push((hn, hv));
                }
            }
        }

        // Case 1: Header auth challenge (Basic Auth + optional HTML redirect fallback).
        if parsed.data.header_auth_challenged {
            let mut builder = Response::builder().status(StatusCode::UNAUTHORIZED).header(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"pangolin\""),
            );
            let resp =
                if let Some(redirect_url) = parsed.data.redirect_url.filter(|u| !u.is_empty()) {
                    let html = render_redirect_page(&redirect_url);
                    builder = builder.header(
                        CONTENT_TYPE,
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    builder.body(full_body(Bytes::from(html))).unwrap()
                } else {
                    builder
                        .header(
                            CONTENT_TYPE,
                            HeaderValue::from_static("text/plain; charset=utf-8"),
                        )
                        .body(full_body(Bytes::from_static(b"Unauthorized\n")))
                        .unwrap()
                };
            return BadgerOutcome::Respond(attach_headers(resp, &extra_resp_headers));
        }

        // Case 2: Explicit redirect URL from Pangolin.
        if let Some(redirect_url) = parsed.data.redirect_url.filter(|u| !u.is_empty()) {
            let status = match parsed.data.redirect_permanent {
                Some(true) => StatusCode::PERMANENT_REDIRECT,
                Some(false) => StatusCode::TEMPORARY_REDIRECT,
                None => StatusCode::FOUND,
            };
            let resp = Response::builder()
                .status(status)
                .header(LOCATION, redirect_url)
                .body(full_body(Bytes::new()))
                .unwrap_or_else(|_| {
                    plain_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
                });
            return BadgerOutcome::Respond(attach_headers(resp, &extra_resp_headers));
        }

        // Case 3: Valid session -> allow request upstream!
        if parsed.data.valid {
            if had_access_token_query && received_set_cookie && parts.method == Method::GET {
                if let Some(at_param) = self.access_token_query_param.as_deref() {
                    let cleaned = strip_raw_query_params(raw_query, &[at_param]);
                    let clean_url = build_full_url(scheme, host, path, cleaned.as_deref());
                    let resp = Response::builder()
                        .status(StatusCode::FOUND)
                        .header(LOCATION, clean_url)
                        .body(full_body(Bytes::new()))
                        .unwrap_or_else(|_| {
                            plain_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
                        });
                    return BadgerOutcome::Respond(attach_headers(resp, &extra_resp_headers));
                }
            }

            if let Some(v) = parsed.data.user_id.as_deref() {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    mutation
                        .set_request_headers
                        .push((self.remote_user_id_header.clone(), hv));
                }
            }
            if let Some(v) = parsed.data.username.as_deref() {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    mutation
                        .set_request_headers
                        .push((self.remote_user_header.clone(), hv));
                }
            }
            if let Some(v) = parsed.data.email.as_deref() {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    mutation
                        .set_request_headers
                        .push((self.remote_email_header.clone(), hv));
                }
            }
            if let Some(v) = parsed.data.name.as_deref() {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    mutation
                        .set_request_headers
                        .push((self.remote_name_header.clone(), hv));
                }
            }
            if let Some(v) = parsed.data.role.as_deref() {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    mutation
                        .set_request_headers
                        .push((self.remote_role_header.clone(), hv));
                }
            }
            if let Some(v) = parsed.data.virtual_api_key_id.as_deref() {
                if let Ok(hv) = HeaderValue::from_str(v) {
                    mutation
                        .set_request_headers
                        .push((self.remote_virtual_api_key_id_header.clone(), hv));
                }
            }

            if !parsed.data.dont_strip_session {
                let mut strip_params: Vec<&str> = vec![&self.resource_session_request_param];
                if let Some(at) = self.access_token_query_param.as_deref() {
                    strip_params.push(at);
                }
                let had_strip_param = query_pairs
                    .iter()
                    .any(|(k, _)| strip_params.iter().any(|s| k == s));
                if had_strip_param {
                    mutation.rewritten_query =
                        Some(strip_raw_query_params(raw_query, &strip_params));
                }

                if parts.headers.contains_key(COOKIE) {
                    match strip_session_cookies(&parts.headers, &self.user_session_cookie_name) {
                        CookieStripResult::Unchanged => {}
                        CookieStripResult::RemoveAll => {
                            mutation.remove_request_headers.push(COOKIE);
                        }
                        CookieStripResult::Replace(new_val) => {
                            if let Ok(hv) = HeaderValue::from_str(&new_val) {
                                mutation.set_request_headers.push((COOKIE, hv));
                            }
                        }
                    }
                }

                if let Some(h) = &self.access_token_id_header {
                    mutation.remove_request_headers.push(h.clone());
                }
                if let Some(h) = &self.access_token_header {
                    mutation.remove_request_headers.push(h.clone());
                }
            }

            mutation.append_response_headers = extra_resp_headers;
            return BadgerOutcome::Forward(mutation);
        }

        // Case 4: Custom client error response from Pangolin.
        if let Some(ce) = parsed.data.client_error.filter(|c| !c.body.is_empty()) {
            let status = StatusCode::from_u16(ce.status_code).unwrap_or(StatusCode::UNAUTHORIZED);
            let ct = if ce.content_type.is_empty() {
                "application/json"
            } else {
                &ce.content_type
            };
            let resp = Response::builder()
                .status(status)
                .header(CONTENT_TYPE, ct)
                .body(full_body(Bytes::from(ce.body)))
                .unwrap_or_else(|_| plain_error(StatusCode::UNAUTHORIZED, "Unauthorized"));
            return BadgerOutcome::Respond(attach_headers(resp, &extra_resp_headers));
        }

        BadgerOutcome::Respond(attach_headers(
            plain_error(StatusCode::UNAUTHORIZED, "Unauthorized"),
            &extra_resp_headers,
        ))
    }
}

struct SimpleHttpResp {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

#[inline]
fn is_unsafe_badger_resp_header(hn: &HeaderName) -> bool {
    let lower = hn.as_str();
    crate::middleware::traefik_http::is_hop_by_hop_or_framing(lower)
        || *hn == http::header::CONTENT_LENGTH
        || *hn == http::header::CONNECTION
}

async fn post_json(
    client: &UpstreamClient,
    url: &str,
    body: Vec<u8>,
    timeout: Duration,
    endpoint_deadline: tokio::time::Instant,
) -> Result<SimpleHttpResp, String> {
    let req = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(UpstreamBody::full(Bytes::from(body)))
        .map_err(|e| format!("failed to build request: {e}"))?;

    let deadline = crate::proxy::l7::upstream::deadline_after(tokio::time::Instant::now(), timeout)
        .min(endpoint_deadline);
    let resp = tokio::time::timeout_at(deadline, client.request(req))
        .await
        .map_err(|_| "badger API request timed out".to_string())?
        .map_err(|e| format!("badger API transport error: {e}"))?;

    let status = resp.status();
    let headers = resp.headers().clone();
    let body = tokio::time::timeout_at(
        deadline,
        read_limited_body(resp.into_body(), MAX_BADGER_RESPONSE_BYTES),
    )
    .await
    .map_err(|_| "badger API response body timed out".to_string())?
    .map_err(|e| format!("badger API body read error: {e:?}"))?;

    Ok(SimpleHttpResp {
        status,
        headers,
        body,
    })
}

fn plain_error(status: StatusCode, msg: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )
        .body(full_body(Bytes::from(format!("{msg}\n"))))
        .unwrap()
}

fn attach_headers(
    mut resp: Response<ProxyBody>,
    headers: &[(HeaderName, HeaderValue)],
) -> Response<ProxyBody> {
    for (k, v) in headers {
        if resp.headers_mut().try_append(k.clone(), v.clone()).is_err() {
            warn!("badger response header map reached MAX_SIZE; truncating extra headers");
            break;
        }
    }
    resp
}

fn build_full_url(scheme: &str, host: &str, path: &str, query: Option<&str>) -> String {
    if host.is_empty() {
        // Avoid emitting scheme-relative/open-redirect URLs like `https:////evil.com` on
        // hostless HTTP/1.0 requests: normalize to a single leading `/`.
        let safe_path = path.trim_start_matches('/');
        return match query {
            Some(q) if !q.is_empty() => format!("/{safe_path}?{q}"),
            _ => format!("/{safe_path}"),
        };
    }
    match query {
        Some(q) if !q.is_empty() => format!("{scheme}://{host}{path}?{q}"),
        _ => format!("{scheme}://{host}{path}"),
    }
}

fn parse_query_pairs(query: Option<&str>) -> Vec<(String, String)> {
    let Some(q) = query else {
        return Vec::new();
    };
    if q.is_empty() {
        return Vec::new();
    }
    q.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (decode_form_component(k), decode_form_component(v)),
            None => (decode_form_component(part), String::new()),
        })
        .collect()
}

/// Remove only query parameters whose decoded key matches `exclude`, preserving every other raw
/// segment verbatim (no re-encoding of `+`, valueless `?debug` flags, or presigned URL signatures).
fn strip_raw_query_params(raw_query: Option<&str>, exclude: &[&str]) -> Option<String> {
    let q = raw_query?;
    if q.is_empty() {
        return None;
    }
    let mut kept = Vec::new();
    for segment in q.split('&') {
        if segment.is_empty() {
            continue;
        }
        let raw_key = segment.split_once('=').map(|(k, _)| k).unwrap_or(segment);
        let decoded_key = decode_form_component(raw_key);
        if !exclude.iter().any(|ex| decoded_key == *ex) {
            kept.push(segment);
        }
    }
    if kept.is_empty() {
        None
    } else {
        Some(kept.join("&"))
    }
}

fn decode_form_component(s: &str) -> String {
    crate::util::form_urldecode(s.as_bytes())
}

pub(crate) fn percent_encode_component(input: &str) -> String {
    crate::util::percent_encode_unreserved(input)
}

fn extract_session_cookies(headers: &HeaderMap, prefix: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for hv in headers.get_all(COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((name, val)) = trimmed.split_once('=') {
                let name = name.trim();
                if name.starts_with(prefix) {
                    out.insert(name.to_string(), val.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    out
}

enum CookieStripResult {
    Unchanged,
    RemoveAll,
    Replace(String),
}

fn strip_session_cookies(headers: &HeaderMap, prefix: &str) -> CookieStripResult {
    let mut remaining = Vec::new();
    let mut stripped_any = false;
    for hv in headers.get_all(COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let name = trimmed
                .split_once('=')
                .map(|(n, _)| n.trim())
                .unwrap_or(trimmed);
            if name.starts_with(prefix) {
                stripped_any = true;
            } else {
                remaining.push(trimmed);
            }
        }
    }
    if !stripped_any {
        CookieStripResult::Unchanged
    } else if remaining.is_empty() {
        CookieStripResult::RemoveAll
    } else {
        CookieStripResult::Replace(remaining.join("; "))
    }
}

fn canonical_http_header_name(lower: &str) -> String {
    let mut out = String::with_capacity(lower.len());
    let mut upper_next = true;
    for ch in lower.chars() {
        if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
        if ch == '-' {
            upper_next = true;
        }
    }
    out
}

fn html_escape(input: &str) -> String {
    crate::util::html_escape(input)
}

/// Sanitize redirect URLs embedded into HTML/JS: allow only `https://`, `http://`, or
/// single-slash relative paths (`/foo`, rejecting `//evil.com`, `/\evil.com`, control chars, `javascript:`, `data:`).
fn sanitize_redirect_url(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return "/";
    }
    if trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
        || (trimmed.starts_with('/') && !trimmed.starts_with("//") && !trimmed.starts_with("/\\"))
    {
        trimmed
    } else {
        "/"
    }
}

/// Serialize a JS string literal safely for embedding inside `<script>...</script>`, escaping
/// `<`, `>`, `&`, `\u{2028}`, and `\u{2029}` to prevent `</script>` breakout XSS.
fn js_safe_string_literal(s: &str) -> String {
    let raw = serde_json::to_string(s).unwrap_or_else(|_| "\"/\"".to_string());
    raw.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn render_redirect_page(redirect_url: &str) -> String {
    let safe_url = sanitize_redirect_url(redirect_url);
    let escaped_href = html_escape(safe_url);
    let escaped_js = js_safe_string_literal(safe_url);
    format!(
        r#"<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Redirecting...</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
            background-color: #f5f5f5;
        }}
        .container {{
            text-align: center;
            padding: 2rem;
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        a {{
            color: #0066cc;
            text-decoration: none;
        }}
        a:hover {{
            text-decoration: underline;
        }}
    </style>
</head>
<body>
    <div class="container">
        <p>Redirecting...</p>
        <p>If you are not redirected automatically, <a href="{escaped_href}">click here</a>.</p>
    </div>
    <script>
        window.location.href = {escaped_js};
    </script>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn badger_resolves_cf_real_ip_ipv4_mapped_and_strips_spoofed_headers() {
        let compiled = CompiledBadger::compile(
            &BadgerConfig {
                disable_forward_auth: true,
                custom_ip_header: Some("X-My-Proxy-Ip".into()),
                real_ip_header: Some("X-Custom-Client-Ip".into()),
                trust_ip: vec!["10.0.0.1".into()],
                ..Default::default()
            },
            None,
        )
        .unwrap();

        let mut hdrs = HeaderMap::new();
        hdrs.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.42"));
        hdrs.insert(
            "cf-visitor",
            HeaderValue::from_static(r#"{"scheme":"https"}"#),
        );
        hdrs.insert("x-my-proxy-ip", HeaderValue::from_static("198.51.100.77"));

        // 1. Trusted Cloudflare-only peer (`::ffff:173.245.48.5`) must NOT trust client-spoofable
        // `custom_ip_header`, must resolve exclusively from `CF-Connecting-IP`, and must strip `custom_ip_header`.
        let cf_peer_v6: IpAddr = "::ffff:173.245.48.5".parse().unwrap();
        let (ip, trusted, is_cf, explicit_trust) = compiled.resolve_real_ip(cf_peer_v6, &hdrs);
        assert!(trusted);
        assert!(is_cf);
        assert!(!explicit_trust);
        assert_eq!(ip, "203.0.113.42");
        let mut m = BadgerMutation::default();
        let scheme =
            compiled.apply_ip_headers(&hdrs, &ip, trusted, is_cf, explicit_trust, false, &mut m);
        assert_eq!(scheme, "https");
        assert!(m
            .set_request_headers
            .iter()
            .any(|(k, v)| k == "x-forwarded-for" && v == "203.0.113.42"));
        assert!(m
            .set_request_headers
            .iter()
            .any(|(k, v)| k == "x-forwarded-proto" && v == "https"));
        assert!(m
            .remove_request_headers
            .contains(&HeaderName::from_static("x-my-proxy-ip")));

        // 2. Explicit `trust_ip` peer honors `custom_ip_header` and strips CF-* headers.
        let local_proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let (ip_t, trusted_t, is_cf_t, explicit_t) = compiled.resolve_real_ip(local_proxy, &hdrs);
        assert!(trusted_t);
        assert!(!is_cf_t);
        assert!(explicit_t);
        assert_eq!(ip_t, "198.51.100.77");
        let mut m_t = BadgerMutation::default();
        let _ = compiled.apply_ip_headers(
            &hdrs, &ip_t, trusted_t, is_cf_t, explicit_t, false, &mut m_t,
        );
        assert!(m_t
            .set_request_headers
            .iter()
            .any(|(k, v)| k == "x-forwarded-for" && v == "198.51.100.77"));

        // 3. Untrusted peer -> ignores & strips CF-* AND custom_ip_header, overwrites XFF/XFP
        let untrusted_peer: IpAddr = "198.51.100.9".parse().unwrap();
        let (ip2, trusted2, is_cf2, explicit2) = compiled.resolve_real_ip(untrusted_peer, &hdrs);
        assert!(!trusted2);
        assert!(!is_cf2);
        assert!(!explicit2);
        assert_eq!(ip2, "198.51.100.9");
        let mut m2 = BadgerMutation::default();
        let scheme2 =
            compiled.apply_ip_headers(&hdrs, &ip2, trusted2, is_cf2, explicit2, false, &mut m2);
        assert_eq!(scheme2, "http");
        assert!(m2
            .remove_request_headers
            .contains(&HeaderName::from_static("cf-connecting-ip")));
        assert!(m2
            .remove_request_headers
            .contains(&HeaderName::from_static("cf-visitor")));
        assert!(m2
            .remove_request_headers
            .contains(&HeaderName::from_static("x-my-proxy-ip")));
        assert!(m2
            .set_request_headers
            .iter()
            .any(|(k, v)| k == "x-forwarded-for" && v == "198.51.100.9"));
    }

    #[test]
    fn badger_prevents_script_breakout_and_javascript_scheme_xss() {
        let html_xss =
            render_redirect_page("https://login.example.com/?next=</script><svg/onload=alert(1)>");
        assert!(!html_xss.contains("</script><svg"));
        assert!(html_xss.contains("\\u003c/script\\u003e"));

        let html_js = render_redirect_page("javascript:alert(1)");
        assert!(!html_js.contains("javascript:"));
        assert!(html_js.contains("href=\"/\""));
    }

    #[test]
    fn badger_preserves_raw_query_segments_when_stripping_session_param() {
        let cleaned = strip_raw_query_params(
            Some("debug&sig=a+b%2Fc&p_session_request=secret&k=1"),
            &["p_session_request"],
        );
        assert_eq!(cleaned.as_deref(), Some("debug&sig=a+b%2Fc&k=1"));
    }

    #[test]
    fn badger_extracts_and_strips_only_session_cookies() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            COOKIE,
            HeaderValue::from_static(
                "app_cookie=keep; p_session_token_1=abc; theme=dark; p_session_token=xyz",
            ),
        );

        let extracted = extract_session_cookies(&hdrs, "p_session_token");
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted.get("p_session_token").unwrap(), "xyz");
        assert_eq!(extracted.get("p_session_token_1").unwrap(), "abc");

        match strip_session_cookies(&hdrs, "p_session_token") {
            CookieStripResult::Replace(v) => assert_eq!(v, "app_cookie=keep; theme=dark"),
            _ => panic!("expected Replace"),
        }
    }
}
