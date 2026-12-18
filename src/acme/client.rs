//! Pure-Rust RFC 8555 ACME v2 client supporting HTTP-01, TLS-ALPN-01 (RFC 8737), DNS-01
//! challenges, and External Account Binding (RFC 8555 §7.3.4) over Axle's `UpstreamClient`.

use crate::acme::challenge::AcmeChallengeStore;
use crate::acme::crypto::{build_eab_jws, generate_tls_alpn01_cert, AcmeEabConfig, P256Key};
use crate::acme::dns::{Dns01Provider, DEFAULT_DNS_PROPAGATION_DELAY};
use crate::proxy::l7::aggregate::read_limited_body;
use crate::proxy::l7::client::{UpstreamBody, UpstreamClient};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
use base64::Engine as _;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderValue, CONTENT_TYPE, LOCATION, RETRY_AFTER, USER_AGENT};
use http::{Method, Request, StatusCode};
use parking_lot::Mutex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info};

pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

const ACME_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ACME_BODY_BYTES: usize = 2 * 1024 * 1024;
const AUTHZ_POLL_ATTEMPTS: usize = 30;
const AUTHZ_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// ACME challenge validation method selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AcmeChallengeType {
    /// Automatically choose `dns-01` for wildcards or when a DNS provider is configured, else
    /// `http-01` when plain HTTP listener is enabled, else `tls-alpn-01`.
    #[default]
    Auto,
    Http01,
    TlsAlpn01,
    Dns01,
}

impl AcmeChallengeType {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "http01" | "http-01" => Ok(Self::Http01),
            "tlsalpn01" | "tls-alpn-01" | "alpn01" | "alpn-01" => Ok(Self::TlsAlpn01),
            "dns01" | "dns-01" => Ok(Self::Dns01),
            other => Err(format!(
                "invalid ACME challenge '{other}' (expected auto, http01, tlsalpn01, or dns01)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Http01 => "http01",
            Self::TlsAlpn01 => "tlsalpn01",
            Self::Dns01 => "dns01",
        }
    }
}

/// Options controlling how [`AcmeClient::issue_certificate_with_options`] selects and executes
/// authorization challenges.
#[derive(Debug, Clone, Copy)]
pub struct AcmeIssueOptions {
    pub challenge_type: AcmeChallengeType,
    pub http_listener_enabled: bool,
    pub dns_propagation_delay: Duration,
}

impl Default for AcmeIssueOptions {
    fn default() -> Self {
        Self {
            challenge_type: AcmeChallengeType::Auto,
            http_listener_enabled: true,
            dns_propagation_delay: DEFAULT_DNS_PROPAGATION_DELAY,
        }
    }
}

/// Error returned by `AcmeClient::issue_certificate`, preserving any server-provided
/// `Retry-After` hint (HTTP `Retry-After` header or Let's Encrypt `429` problem detail).
#[derive(Debug, Clone)]
pub struct AcmeIssueError {
    pub message: String,
    pub retry_after: Option<Duration>,
}

impl std::fmt::Display for AcmeIssueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<String> for AcmeIssueError {
    fn from(message: String) -> Self {
        Self {
            message,
            retry_after: None,
        }
    }
}

fn acme_http_err(context: &str, resp: &AcmeHttpResp) -> AcmeIssueError {
    let retry_after = if resp.status == StatusCode::TOO_MANY_REQUESTS
        || resp.status == StatusCode::SERVICE_UNAVAILABLE
    {
        parse_retry_after(&resp.headers, &resp.body, SystemTime::now())
    } else {
        None
    };
    AcmeIssueError {
        message: format!(
            "{context} ({}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        ),
        retry_after,
    }
}

fn parse_ascii_digits_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn parse_ascii_digits_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn parse_ascii_digits_i64(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Extract a retry delay from an ACME 429/503 response (`Retry-After` header delta-seconds or
/// IMF-fixdate, falling back to Let's Encrypt's `"retry after YYYY-MM-DD HH:MM:SS UTC"` detail).
/// Adds a 2-second safety margin when derived from an absolute timestamp to account for clock skew.
pub(crate) fn parse_retry_after(
    headers: &HeaderMap,
    body: &[u8],
    now: SystemTime,
) -> Option<Duration> {
    let now_secs = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
    if let Some(raw) = headers.get(RETRY_AFTER).and_then(|v| v.to_str().ok()) {
        let trimmed = raw.trim();
        if let Some(secs) = parse_ascii_digits_u64(trimmed) {
            return Some(Duration::from_secs(secs));
        }
        if let Some(target_secs) = parse_imf_fixdate_unix(trimmed) {
            return Some(Duration::from_secs(
                target_secs.saturating_sub(now_secs).saturating_add(2),
            ));
        }
    }
    if let Ok(text) = std::str::from_utf8(body) {
        if let Some(target_secs) = parse_le_retry_after_utc(text) {
            return Some(Duration::from_secs(
                target_secs.saturating_sub(now_secs).saturating_add(2),
            ));
        }
    }
    None
}

/// Howard Hinnant's civil-to-days algorithm (inverse of civil-from-days), returning Unix seconds.
fn civil_utc_to_unix(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<u64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day == 0 || day > max_day || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(u64::from(hour) * 3_600 + u64::from(min) * 60 + u64::from(sec))?;
    Some(secs)
}

/// Parse RFC 7231 IMF-fixdate (e.g. `Fri, 18 Dec 2026 07:12:08 GMT`).
fn parse_imf_fixdate_unix(raw: &str) -> Option<u64> {
    let (_, rest) = raw.split_once(',')?;
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 5 || !parts[4].eq_ignore_ascii_case("GMT") {
        return None;
    }
    let day: u32 = parse_ascii_digits_u32(parts[0])?;
    let month: u32 = match parts[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parse_ascii_digits_i64(parts[2])?;
    let mut hms = parts[3].split(':');
    let hour: u32 = parse_ascii_digits_u32(hms.next()?)?;
    let min: u32 = parse_ascii_digits_u32(hms.next()?)?;
    let sec: u32 = parse_ascii_digits_u32(hms.next()?)?;
    if hms.next().is_some() {
        return None;
    }
    civil_utc_to_unix(year, month, day, hour, min, sec)
}

/// Parse Let's Encrypt rate-limit detail snippet `retry after YYYY-MM-DD HH:MM:SS UTC`,
/// scanning all occurrences safely across arbitrary UTF-8 input.
fn parse_le_retry_after_utc(text: &str) -> Option<u64> {
    let marker = "retry after ";
    let lower = text.to_ascii_lowercase();
    let mut search_start = 0usize;
    while let Some(rel) = lower.get(search_start..)?.find(marker) {
        let start = search_start + rel + marker.len();
        search_start = start;
        let Some(tail) = text.get(start..) else {
            break;
        };
        if tail.len() < 23 {
            break;
        }
        let Some(candidate) = tail.get(..23) else {
            continue;
        };
        if !candidate.is_ascii() {
            continue;
        }
        let bytes = candidate.as_bytes();
        if !candidate[19..23].eq_ignore_ascii_case(" UTC")
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[10] != b' '
            || bytes[13] != b':'
            || bytes[16] != b':'
        {
            continue;
        }
        let Some(year) = parse_ascii_digits_i64(&candidate[0..4]) else {
            continue;
        };
        let Some(month) = parse_ascii_digits_u32(&candidate[5..7]) else {
            continue;
        };
        let Some(day) = parse_ascii_digits_u32(&candidate[8..10]) else {
            continue;
        };
        let Some(hour) = parse_ascii_digits_u32(&candidate[11..13]) else {
            continue;
        };
        let Some(min) = parse_ascii_digits_u32(&candidate[14..16]) else {
            continue;
        };
        let Some(sec) = parse_ascii_digits_u32(&candidate[17..19]) else {
            continue;
        };
        if let Some(secs) = civil_utc_to_unix(year, month, day, hour, min, sec) {
            return Some(secs);
        }
    }
    None
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    pub new_nonce: String,
    #[serde(rename = "newAccount")]
    pub new_account: String,
    #[serde(rename = "newOrder")]
    pub new_order: String,
}

#[derive(Debug, Deserialize)]
struct OrderResponse {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    #[serde(default)]
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthzResponse {
    status: String,
    identifier: Identifier,
    #[serde(default)]
    wildcard: bool,
    #[serde(default)]
    challenges: Vec<Challenge>,
}

#[derive(Debug, Deserialize)]
struct Identifier {
    value: String,
}

#[derive(Debug, Deserialize)]
struct Challenge {
    #[serde(rename = "type")]
    challenge_type: String,
    url: String,
    token: String,
    #[serde(default)]
    status: String,
}

struct AcmeHttpResp {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

pub struct AcmeClient {
    http: UpstreamClient,
    directory_url: String,
    directory: AcmeDirectory,
    account_key: P256Key,
    account_kid: String,
    cached_nonce: Mutex<Option<String>>,
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Validate that an ACME directory URL uses `https://` (or `http://` only for local loopback tests),
/// rejects embedded userinfo, and returns a canonical `(scheme, canonical_host:effective_port)` origin.
fn validate_acme_directory_url(url: &str) -> Result<(String, String), String> {
    let uri: http::Uri = url
        .parse()
        .map_err(|e| format!("invalid ACME URL '{url}': {e}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| format!("ACME URL '{url}' is missing scheme"))?
        .to_ascii_lowercase();
    let authority = uri
        .authority()
        .ok_or_else(|| format!("ACME URL '{url}' is missing authority"))?;
    if authority.as_str().contains('@') {
        return Err("ACME URL must not contain embedded userinfo".to_string());
    }
    let raw_host = authority.host();
    if scheme != "https" && !(scheme == "http" && is_loopback_host(raw_host)) {
        return Err(format!(
            "ACME URL '{url}' must use https:// (plaintext http:// is only allowed for loopback)"
        ));
    }
    let effective_port = authority
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let trimmed_ip = raw_host.trim_start_matches('[').trim_end_matches(']');
    let canon_host = if let Ok(v6) = trimmed_ip.parse::<std::net::Ipv6Addr>() {
        format!("[{v6}]")
    } else if let Ok(v4) = trimmed_ip.parse::<std::net::Ipv4Addr>() {
        v4.to_string()
    } else {
        raw_host.trim_end_matches('.').to_ascii_lowercase()
    };
    Ok((scheme, format!("{canon_host}:{effective_port}")))
}

/// Validate every server-supplied ACME URL against the configured directory origin to prevent
/// SSRF and plaintext downgrade attacks from malicious/compromised ACME responses.
fn validate_acme_endpoint_url(
    url: &str,
    expected_scheme: &str,
    expected_authority: &str,
) -> Result<(), String> {
    let (scheme, authority) = validate_acme_directory_url(url)?;
    if scheme != expected_scheme || authority != expected_authority {
        return Err(format!(
            "ACME server returned URL '{url}' outside configured directory origin '{expected_scheme}://{expected_authority}'"
        ));
    }
    Ok(())
}

struct ChallengeCleanupGuard<'a> {
    store: &'a AcmeChallengeStore,
    domain: String,
    token: String,
}

impl Drop for ChallengeCleanupGuard<'_> {
    fn drop(&mut self) {
        self.store.remove_for_domain(&self.domain, &self.token);
    }
}

impl AcmeClient {
    /// Initialize an ACME v2 client, fetch the directory, and register or reuse the account `kid`.
    pub async fn init(
        http: UpstreamClient,
        directory_url: &str,
        email: &str,
        account_key: P256Key,
        existing_kid: Option<String>,
    ) -> Result<Self, String> {
        Self::init_with_eab(http, directory_url, email, account_key, existing_kid, None).await
    }

    /// Initialize an ACME v2 client with optional External Account Binding (RFC 8555 §7.3.4).
    pub async fn init_with_eab(
        http: UpstreamClient,
        directory_url: &str,
        email: &str,
        account_key: P256Key,
        existing_kid: Option<String>,
        eab: Option<&AcmeEabConfig>,
    ) -> Result<Self, String> {
        let (expected_scheme, expected_authority) = validate_acme_directory_url(directory_url)?;
        let dir_resp = raw_get(&http, directory_url).await?;
        if !dir_resp.status.is_success() {
            return Err(format!(
                "ACME directory '{directory_url}' returned HTTP {}",
                dir_resp.status
            ));
        }
        let directory: AcmeDirectory = serde_json::from_slice(&dir_resp.body)
            .map_err(|e| format!("failed to parse ACME directory JSON: {e}"))?;
        validate_acme_endpoint_url(&directory.new_nonce, &expected_scheme, &expected_authority)?;
        validate_acme_endpoint_url(
            &directory.new_account,
            &expected_scheme,
            &expected_authority,
        )?;
        validate_acme_endpoint_url(&directory.new_order, &expected_scheme, &expected_authority)?;

        let mut client = Self {
            http,
            directory_url: directory_url.to_string(),
            directory,
            account_key,
            account_kid: existing_kid.unwrap_or_default(),
            cached_nonce: Mutex::new(None),
        };

        if client.account_kid.is_empty() {
            let contact = if email.trim().is_empty() {
                vec![]
            } else {
                vec![format!("mailto:{}", email.trim())]
            };
            let url = client.directory.new_account.clone();
            let mut payload = serde_json::json!({
                "termsOfServiceAgreed": true,
                "contact": contact,
            });
            if let Some(eab_cfg) = eab {
                let eab_jws = build_eab_jws(eab_cfg, &url, &client.account_key.jwk_json())?;
                payload["externalAccountBinding"] = eab_jws;
            }
            let resp = client.jws_post(&url, Some(&payload), true).await?;
            if !resp.status.is_success() {
                return Err(format!(
                    "ACME newAccount failed ({}): {}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                ));
            }
            let kid = resp
                .headers
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(String::from)
                .ok_or_else(|| "ACME newAccount response missing Location header".to_string())?;
            validate_acme_endpoint_url(&kid, &expected_scheme, &expected_authority)?;
            client.account_kid = kid;
            info!(
                directory = %client.directory_url,
                kid = %client.account_kid,
                "registered ACME v2 account"
            );
        }

        Ok(client)
    }

    pub fn account_kid(&self) -> &str {
        &self.account_kid
    }

    pub fn account_thumbprint(&self) -> String {
        self.account_key.jwk_thumbprint()
    }

    pub fn directory_url(&self) -> &str {
        &self.directory_url
    }

    /// Issue a certificate covering `domains` using default `Auto` challenge selection.
    pub async fn issue_certificate(
        &self,
        domains: &[String],
        challenge_store: &AcmeChallengeStore,
        dns_provider: Option<&Dns01Provider>,
    ) -> Result<(Vec<u8>, Vec<u8>), AcmeIssueError> {
        self.issue_certificate_with_options(
            domains,
            challenge_store,
            dns_provider,
            AcmeIssueOptions::default(),
        )
        .await
    }

    /// Issue a certificate covering `domains` (e.g. `["app.example.com"]` or
    /// `["*.example.com", "example.com"]`) returning `(cert_chain_pem, leaf_key_pem)`.
    pub async fn issue_certificate_with_options(
        &self,
        domains: &[String],
        challenge_store: &AcmeChallengeStore,
        dns_provider: Option<&Dns01Provider>,
        opts: AcmeIssueOptions,
    ) -> Result<(Vec<u8>, Vec<u8>), AcmeIssueError> {
        if domains.is_empty() {
            return Err("cannot issue ACME certificate for empty domain list"
                .to_string()
                .into());
        }

        let identifiers: Vec<serde_json::Value> = domains
            .iter()
            .map(|d| serde_json::json!({ "type": "dns", "value": d }))
            .collect();
        let order_payload = serde_json::json!({ "identifiers": identifiers });
        let order_resp = self
            .jws_post(&self.directory.new_order, Some(&order_payload), false)
            .await?;
        if !order_resp.status.is_success() {
            return Err(acme_http_err("ACME newOrder failed", &order_resp));
        }
        let order_url = order_resp
            .headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(String::from)
            .ok_or_else(|| "ACME newOrder response missing Location header".to_string())?;
        let mut order: OrderResponse = serde_json::from_slice(&order_resp.body)
            .map_err(|e| format!("failed to parse ACME newOrder JSON: {e}"))?;

        let thumbprint = self.account_key.jwk_thumbprint();

        // Fulfill each authorization challenge
        for authz_url in &order.authorizations {
            let authz_resp = self.jws_post(authz_url, None, false).await?;
            if !authz_resp.status.is_success() {
                return Err(acme_http_err("ACME authz fetch failed", &authz_resp));
            }
            let authz: AuthzResponse = serde_json::from_slice(&authz_resp.body)
                .map_err(|e| format!("failed to parse ACME authz JSON: {e}"))?;
            if authz.status == "valid" {
                continue;
            }

            let authz_domain = authz
                .identifier
                .value
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let matches_requested = !authz_domain.is_empty()
                && domains.iter().any(|d| {
                    let norm = d.trim().trim_end_matches('.').to_ascii_lowercase();
                    let bare = norm.strip_prefix("*.").unwrap_or(&norm);
                    bare == authz_domain
                });
            if !matches_requested {
                return Err(format!(
                    "ACME server returned authorization identifier '{}' not in requested domains",
                    authz.identifier.value
                )
                .into());
            }

            let is_wildcard = authz.wildcard
                || domains.iter().any(|d| {
                    let norm = d.trim().trim_end_matches('.').to_ascii_lowercase();
                    norm.strip_prefix("*.") == Some(authz_domain.as_str())
                });

            let selected = if is_wildcard {
                if matches!(
                    opts.challenge_type,
                    AcmeChallengeType::Http01 | AcmeChallengeType::TlsAlpn01
                ) {
                    return Err(format!(
                        "wildcard domain '{}' requires dns-01 challenge (cannot use {})",
                        authz.identifier.value,
                        opts.challenge_type.as_str()
                    )
                    .into());
                }
                AcmeChallengeType::Dns01
            } else {
                match opts.challenge_type {
                    AcmeChallengeType::Auto => {
                        if dns_provider.is_some() {
                            AcmeChallengeType::Dns01
                        } else if opts.http_listener_enabled {
                            AcmeChallengeType::Http01
                        } else {
                            AcmeChallengeType::TlsAlpn01
                        }
                    }
                    explicit => explicit,
                }
            };

            match selected {
                AcmeChallengeType::Dns01 => {
                    let dns = dns_provider.ok_or_else(|| {
                        format!(
                            "domain '{}' requires DNS-01 challenge, but no DNS-01 provider is configured (set --acme-dns-provider / provider env vars, --acme-dns-webhook-url, or --acme-dns-hook)",
                            authz.identifier.value
                        )
                    })?;
                    let chal = authz
                        .challenges
                        .iter()
                        .find(|c| c.challenge_type == "dns-01")
                        .ok_or_else(|| {
                            format!(
                                "ACME server offered no dns-01 challenge for '{}'",
                                authz.identifier.value
                            )
                        })?;
                    if !crate::acme::challenge::is_valid_acme_token(&chal.token) {
                        return Err(format!(
                            "ACME server returned invalid dns-01 challenge token for '{}'",
                            authz.identifier.value
                        )
                        .into());
                    }
                    let key_auth = format!("{}.{thumbprint}", chal.token);
                    let txt_value = BASE64_URL.encode(Sha256::digest(key_auth.as_bytes()));
                    let handle = dns
                        .present(&self.http, &authz.identifier.value, &txt_value)
                        .await?;

                    if !opts.dns_propagation_delay.is_zero() {
                        tokio::time::sleep(opts.dns_propagation_delay).await;
                    }
                    let res = self.trigger_and_poll_authz(&chal.url, authz_url).await;
                    dns.cleanup(&self.http, handle).await;
                    res?;
                }
                AcmeChallengeType::TlsAlpn01 => {
                    let chal = authz
                        .challenges
                        .iter()
                        .find(|c| c.challenge_type == "tls-alpn-01")
                        .ok_or_else(|| {
                            format!(
                                "ACME server offered no tls-alpn-01 challenge for '{}'",
                                authz.identifier.value
                            )
                        })?;
                    if !crate::acme::challenge::is_valid_acme_token(&chal.token) {
                        return Err(format!(
                            "ACME server returned invalid tls-alpn-01 challenge token for '{}'",
                            authz.identifier.value
                        )
                        .into());
                    }
                    let key_auth = format!("{}.{thumbprint}", chal.token);
                    let cert = generate_tls_alpn01_cert(&authz.identifier.value, &key_auth)?;
                    let _alpn_guard =
                        challenge_store.insert_tls_alpn_guarded(&authz.identifier.value, cert);
                    self.trigger_and_poll_authz(&chal.url, authz_url).await?;
                }
                AcmeChallengeType::Http01 | AcmeChallengeType::Auto => {
                    if !opts.http_listener_enabled {
                        return Err(format!(
                            "domain '{}' selected http-01 ACME challenge, but plain HTTP listener is disabled (--http-listen=none); configure --acme-challenge=tlsalpn01 or dns01",
                            authz.identifier.value
                        )
                        .into());
                    }
                    let chal = authz
                        .challenges
                        .iter()
                        .find(|c| c.challenge_type == "http-01")
                        .ok_or_else(|| {
                            format!(
                                "ACME server offered no http-01 challenge for '{}'",
                                authz.identifier.value
                            )
                        })?;
                    if !crate::acme::challenge::is_valid_acme_token(&chal.token) {
                        return Err(format!(
                            "ACME server returned invalid http-01 challenge token for '{}'",
                            authz.identifier.value
                        )
                        .into());
                    }
                    let key_auth = format!("{}.{thumbprint}", chal.token);
                    challenge_store.insert_for_domain(
                        &authz.identifier.value,
                        chal.token.clone(),
                        key_auth,
                    );
                    let _cleanup_guard = ChallengeCleanupGuard {
                        store: challenge_store,
                        domain: authz.identifier.value.clone(),
                        token: chal.token.clone(),
                    };
                    self.trigger_and_poll_authz(&chal.url, authz_url).await?;
                }
            }
        }

        // Generate fresh leaf ECDSA P-256 key & CSR
        let leaf_key = P256Key::generate()?;
        let csr_der = leaf_key.build_csr_der(domains)?;
        let finalize_payload = serde_json::json!({
            "csr": BASE64_URL.encode(&csr_der),
        });
        let fin_resp = self
            .jws_post(&order.finalize, Some(&finalize_payload), false)
            .await?;
        if !fin_resp.status.is_success() {
            return Err(acme_http_err("ACME finalize failed", &fin_resp));
        }

        // Poll order until status == "valid" and certificate URL is present
        for _ in 0..AUTHZ_POLL_ATTEMPTS {
            let poll_resp = self.jws_post(&order_url, None, false).await?;
            if poll_resp.status == StatusCode::TOO_MANY_REQUESTS
                || poll_resp.status == StatusCode::SERVICE_UNAVAILABLE
            {
                return Err(acme_http_err("ACME order poll rate-limited", &poll_resp));
            }
            if poll_resp.status.is_success() {
                if let Ok(o) = serde_json::from_slice::<OrderResponse>(&poll_resp.body) {
                    order = o;
                    if order.status == "valid" && order.certificate.is_some() {
                        break;
                    }
                    if order.status == "invalid" {
                        return Err(format!(
                            "ACME order became invalid for {:?}: {}",
                            domains,
                            String::from_utf8_lossy(&poll_resp.body)
                        )
                        .into());
                    }
                }
            }
            tokio::time::sleep(AUTHZ_POLL_INTERVAL).await;
        }

        let cert_url = order
            .certificate
            .ok_or_else(|| format!("ACME order did not yield certificate URL for {domains:?}"))?;
        let cert_resp = self.jws_post(&cert_url, None, false).await?;
        if !cert_resp.status.is_success() {
            return Err(acme_http_err(
                "ACME certificate download failed",
                &cert_resp,
            ));
        }

        info!(domains = ?domains, "issued ACME v2 TLS certificate");
        Ok((
            cert_resp.body.to_vec(),
            leaf_key.to_pkcs8_pem().into_bytes(),
        ))
    }

    async fn trigger_and_poll_authz(
        &self,
        challenge_url: &str,
        authz_url: &str,
    ) -> Result<(), AcmeIssueError> {
        let empty_obj = serde_json::json!({});
        let trig = self
            .jws_post(challenge_url, Some(&empty_obj), false)
            .await?;
        if !trig.status.is_success() {
            return Err(acme_http_err("ACME challenge trigger failed", &trig));
        }

        for _ in 0..AUTHZ_POLL_ATTEMPTS {
            tokio::time::sleep(AUTHZ_POLL_INTERVAL).await;
            let resp = self.jws_post(authz_url, None, false).await?;
            if resp.status == StatusCode::TOO_MANY_REQUESTS
                || resp.status == StatusCode::SERVICE_UNAVAILABLE
            {
                return Err(acme_http_err("ACME authorization poll rate-limited", &resp));
            }
            if !resp.status.is_success() {
                continue;
            }
            let authz: AuthzResponse = serde_json::from_slice(&resp.body)
                .map_err(|e| format!("failed to parse polled ACME authz JSON: {e}"))?;
            debug!(
                domain = %authz.identifier.value,
                status = %authz.status,
                "polled ACME authorization"
            );
            match authz.status.as_str() {
                "valid" => return Ok(()),
                "invalid" | "deactivated" | "expired" | "revoked" => {
                    let details = authz
                        .challenges
                        .iter()
                        .map(|c| format!("{}:{}", c.challenge_type, c.status))
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(format!(
                        "ACME authorization failed for '{}' (status={}, challenges=[{}]): {}",
                        authz.identifier.value,
                        authz.status,
                        details,
                        String::from_utf8_lossy(&resp.body)
                    )
                    .into());
                }
                _ => {}
            }
        }
        Err("ACME authorization polling timed out".to_string().into())
    }

    async fn take_or_fetch_nonce(&self) -> Result<String, String> {
        if let Some(n) = self.cached_nonce.lock().take() {
            return Ok(n);
        }
        let req = Request::builder()
            .method(Method::HEAD)
            .uri(&self.directory.new_nonce)
            .header(USER_AGENT, HeaderValue::from_static("axle-acme/1.0"))
            .body(UpstreamBody::empty())
            .map_err(|e| format!("failed to build ACME newNonce request: {e}"))?;
        let resp = tokio::time::timeout(ACME_HTTP_TIMEOUT, self.http.request(req))
            .await
            .map_err(|_| "ACME newNonce timed out".to_string())?
            .map_err(|e| format!("ACME newNonce transport error: {e}"))?;
        resp.headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(String::from)
            .ok_or_else(|| "ACME newNonce response missing Replay-Nonce header".to_string())
    }

    fn save_nonce(&self, headers: &HeaderMap) {
        if let Some(n) = headers.get("replay-nonce").and_then(|v| v.to_str().ok()) {
            *self.cached_nonce.lock() = Some(n.to_string());
        }
    }

    async fn jws_post(
        &self,
        url: &str,
        payload: Option<&serde_json::Value>,
        use_jwk: bool,
    ) -> Result<AcmeHttpResp, String> {
        let (expected_scheme, expected_authority) =
            validate_acme_directory_url(&self.directory_url)?;
        validate_acme_endpoint_url(url, &expected_scheme, &expected_authority)?;
        for attempt in 0..2 {
            let nonce = self.take_or_fetch_nonce().await?;
            let protected_json = if use_jwk {
                serde_json::json!({
                    "alg": "ES256",
                    "jwk": self.account_key.jwk_json(),
                    "nonce": nonce,
                    "url": url,
                })
            } else {
                serde_json::json!({
                    "alg": "ES256",
                    "kid": self.account_kid,
                    "nonce": nonce,
                    "url": url,
                })
            };
            let protected_b64 = BASE64_URL.encode(
                serde_json::to_vec(&protected_json)
                    .map_err(|e| format!("failed to serialize JWS protected header: {e}"))?,
            );
            let payload_b64 = match payload {
                Some(p) => BASE64_URL.encode(
                    serde_json::to_vec(p)
                        .map_err(|e| format!("failed to serialize JWS payload: {e}"))?,
                ),
                None => String::new(), // POST-as-GET per RFC 8555 §6.3
            };
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let sig = self.account_key.sign_es256(signing_input.as_bytes())?;
            let sig_b64 = BASE64_URL.encode(sig);

            let jws_body = serde_json::json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": sig_b64,
            });
            let body_bytes = serde_json::to_vec(&jws_body).unwrap();

            let req = Request::builder()
                .method(Method::POST)
                .uri(url)
                .header(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/jose+json"),
                )
                .header(USER_AGENT, HeaderValue::from_static("axle-acme/1.0"))
                .body(UpstreamBody::full(Bytes::from(body_bytes)))
                .map_err(|e| format!("failed to build ACME POST request: {e}"))?;

            let deadline = tokio::time::Instant::now() + ACME_HTTP_TIMEOUT;
            let resp = tokio::time::timeout_at(deadline, self.http.request(req))
                .await
                .map_err(|_| format!("ACME POST '{url}' timed out"))?
                .map_err(|e| format!("ACME POST '{url}' transport error: {e}"))?;
            let status = resp.status();
            let headers = resp.headers().clone();
            self.save_nonce(&headers);
            let body = tokio::time::timeout_at(
                deadline,
                read_limited_body(resp.into_body(), MAX_ACME_BODY_BYTES),
            )
            .await
            .map_err(|_| format!("ACME POST '{url}' body read timed out"))?
            .map_err(|e| format!("ACME response body error: {e:?}"))?;

            // RFC 8555 §6.5: retry once on badNonce using the fresh Replay-Nonce header.
            if attempt == 0
                && status == StatusCode::BAD_REQUEST
                && String::from_utf8_lossy(&body).contains("badNonce")
            {
                debug!(url = %url, "ACME server returned badNonce; retrying with fresh nonce");
                continue;
            }
            return Ok(AcmeHttpResp {
                status,
                headers,
                body,
            });
        }
        unreachable!()
    }
}

async fn raw_get(http: &UpstreamClient, url: &str) -> Result<AcmeHttpResp, String> {
    let req = Request::builder()
        .method(Method::GET)
        .uri(url)
        .header(USER_AGENT, HeaderValue::from_static("axle-acme/1.0"))
        .body(UpstreamBody::empty())
        .map_err(|e| format!("failed to build GET '{url}': {e}"))?;
    let deadline = tokio::time::Instant::now() + ACME_HTTP_TIMEOUT;
    let resp = tokio::time::timeout_at(deadline, http.request(req))
        .await
        .map_err(|_| format!("ACME GET '{url}' timed out"))?
        .map_err(|e| format!("ACME GET '{url}' transport error: {e}"))?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = tokio::time::timeout_at(
        deadline,
        read_limited_body(resp.into_body(), MAX_ACME_BODY_BYTES),
    )
    .await
    .map_err(|_| format!("ACME GET '{url}' body read timed out"))?
    .map_err(|e| format!("ACME GET body error: {e:?}"))?;
    Ok(AcmeHttpResp {
        status,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_retry_after_delta_imf_fixdate_and_letsencrypt_detail() {
        // Base timestamp: 2026-12-18 07:09:16 UTC
        let base_secs = civil_utc_to_unix(2026, 12, 18, 7, 9, 16).unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(base_secs);

        // 1. Numeric Retry-After delta seconds
        let mut h = HeaderMap::new();
        h.insert(RETRY_AFTER, HeaderValue::from_static("180"));
        assert_eq!(
            parse_retry_after(&h, b"", now),
            Some(Duration::from_secs(180))
        );

        // 2. IMF-fixdate Retry-After (07:12:08 GMT = +172s + 2s skew margin = 174s)
        let mut h_date = HeaderMap::new();
        h_date.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Fri, 18 Dec 2026 07:12:08 GMT"),
        );
        assert_eq!(
            parse_retry_after(&h_date, b"", now),
            Some(Duration::from_secs(174))
        );

        // 3. Let's Encrypt 429 JSON detail without Retry-After header
        let le_body = br#"{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many failed authorizations (5) for \"gwen-llm.harismawan.com\" in the last 1h0m0s, retry after 2026-12-18 07:12:08 UTC: see https://letsencrypt.org/docs/rate-limits/","status":429}"#;
        assert_eq!(
            parse_retry_after(&HeaderMap::new(), le_body, now),
            Some(Duration::from_secs(174))
        );

        // 4. Past timestamp saturates cleanly to 2s margin (no underflow)
        let past_body = br#"{"detail":"retry after 2026-12-18 07:00:00 UTC"}"#;
        assert_eq!(
            parse_retry_after(&HeaderMap::new(), past_body, now),
            Some(Duration::from_secs(2))
        );

        // 5. Missing/unparseable returns None
        assert_eq!(parse_retry_after(&HeaderMap::new(), b"no hint", now), None);

        // 6. Leading '+' signs in numeric Retry-After or dates are rejected
        let mut h_plus = HeaderMap::new();
        h_plus.insert(RETRY_AFTER, HeaderValue::from_static("+180"));
        assert_eq!(parse_retry_after(&h_plus, b"", now), None);
        let mut h_plus_date = HeaderMap::new();
        h_plus_date.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Fri, +18 Dec 2026 07:12:08 GMT"),
        );
        assert_eq!(parse_retry_after(&h_plus_date, b"", now), None);
        assert_eq!(
            parse_retry_after(
                &HeaderMap::new(),
                b"retry after +026-12-18 07:12:08 UTC",
                now
            ),
            None
        );

        // 7. Invalid calendar dates rejected, leap-year Feb 29 accepted
        assert_eq!(civil_utc_to_unix(2026, 2, 29, 0, 0, 0), None);
        assert_eq!(civil_utc_to_unix(2026, 2, 31, 0, 0, 0), None);
        assert_eq!(civil_utc_to_unix(2026, 4, 31, 0, 0, 0), None);
        assert_eq!(civil_utc_to_unix(2100, 2, 29, 0, 0, 0), None);
        assert!(civil_utc_to_unix(2028, 2, 29, 0, 0, 0).is_some());
        assert!(civil_utc_to_unix(2000, 2, 29, 0, 0, 0).is_some());

        // 8. Multi-byte UTF-8 straddling byte indices 19 and 23 must never panic
        // 18 ASCII bytes + 4-byte emoji (bytes 18..22) + 4-byte emoji (bytes 22..26) -> straddles 19 & 23
        let utf8_straddle = "retry after 123456789012345678\u{1F600}\u{1F600} trailing";
        assert_eq!(
            parse_retry_after(&HeaderMap::new(), utf8_straddle.as_bytes(), now),
            None
        );

        // 9. Multiple "retry after " occurrences: skips malformed/UTF-8 first match and parses valid second match
        let multi_match =
            "please retry after \u{1F600}soon\u{1F600}, retry after 2026-12-18 07:12:08 UTC";
        assert_eq!(
            parse_retry_after(&HeaderMap::new(), multi_match.as_bytes(), now),
            Some(Duration::from_secs(174))
        );
    }
}
