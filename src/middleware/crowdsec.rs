//! Zero-dependency pure-Rust CrowdSec LAPI + Stream + Captcha + AppSec WAF bouncer middleware
//! for Pangolin DMZ.
//!
//! Parses the `http.middlewares.<name>.plugin.<crowdsec|bouncer|...>` YAML/JSON schema used by
//! `crowdsec-bouncer-traefik-plugin` so existing `dynamic_config.yml` files work unmodified:
//!
//! - **Real `stream` mode** (`GET /v1/decisions/stream?startup=true`, then incremental delta polls
//!   every `updateIntervalSeconds`):
//!   - Background Tokio task cleanly cancelled on `Drop` via `watch::Sender<bool>`.
//!   - Tracks both exact IP (`scope: "Ip"`) and CIDR (`scope: "Range"`, IPv4 & IPv6 with
//!     IPv4-mapped canonicalization) decisions for both `ban` and `captcha` remediations in a
//!     bounded in-memory table (up to 500k entries) with zero per-request LAPI round-trips.
//!   - Honors `updateMaxFailure` fail-closed / bounded / fail-open policy and reloads
//!     `crowdsecLapiKeyFile` on `401`/`403`.
//! - **`live` / `none` / `appsec` modes**:
//!   - Single-flight deduplication per IP, exponential failure backoff, partial oldest-entry
//!     eviction, and automatic `crowdsecLapiKeyFile` reload on `401`/`403`.
//! - **Captcha / Bot-Challenge remediation** (`turnstile`, `hcaptcha`, `recaptcha`):
//!   - Verifies provider tokens server-side and mints per-instance HMAC-SHA256 `HttpOnly; SameSite=Lax`
//!     session cookies (`crowdsec_captcha_session`) bound to `(client_ip, expires_unix)`.
//!   - Fails closed (`ban` response) if a `captcha` decision is returned without captcha configured.
//! - **Custom ban HTML / status code**, **client IP whitelist (`clientTrustedIPs`)**, and
//!   **custom LAPI/AppSec TLS** (inline PEM CA, `@file`-only CA file, `insecureVerify`, HTTPS AppSec).
//! - **AppSec WAF inspection** (`POST <scheme>://<crowdsecAppsecHost>/`) with anti-spoofing and
//!   bounded streaming body inspection.

use crate::config::ServerConfig;
use crate::middleware::trusted_proxy::TrustedProxies;
use crate::proxy::l7::client::{
    build_upstream_client, build_upstream_client_with_tls, is_hop_by_hop_header, UpstreamBody,
    UpstreamClient,
};
use crate::proxy::l7::{full_body, IncomingReqBody, ProxyBody};
use aws_lc_rs::hmac;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use http::header::{
    HeaderName, HeaderValue, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST,
    LOCATION, SET_COOKIE, USER_AGENT,
};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use smallvec::SmallVec;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tracing::{debug, info, warn};

const MAX_LAPI_CACHE_ENTRIES: usize = 65_536;
const MAX_STREAM_ENTRIES: usize = 500_000;
const MAX_LAPI_RESP_BYTES: usize = 256 * 1024;
const MAX_STREAM_RESP_BYTES: usize = 32 * 1024 * 1024;
const MAX_CAPTCHA_FORM_BYTES: usize = 16 * 1024;
const MAX_CAPTCHA_VERIFY_RESP_BYTES: usize = 64 * 1024;
const DEFAULT_APPSEC_BODY_LIMIT: usize = 10 * 1024 * 1024; // 10 MiB
const MAX_LAPI_BACKOFF_SECS: u64 = 10;
const MAX_DECISION_SECONDS: u64 = 365 * 86_400;
const CAPTCHA_COOKIE_NAME: &str = "crowdsec_captcha_session";

/// Maximum size of a `crowdsecLapiKeyFile` read from disk (4 KiB).
pub(crate) const MAX_KEY_FILE_BYTES: u64 = 4096;
/// Maximum size of a `banHTMLFilePath` / `captchaHTMLFilePath` template file (256 KiB).
pub(crate) const MAX_TEMPLATE_FILE_BYTES: u64 = 256 * 1024;
/// Maximum size of a `crowdsecLapiTLSCertificateAuthorityFile` PEM file (1 MiB).
pub(crate) const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum concurrent in-flight LAPI lookups per CrowdSec middleware instance.
const MAX_LAPI_INFLIGHT: usize = 1024;

fn default_true() -> bool {
    true
}
fn default_mode() -> String {
    "live".to_string()
}
fn default_decision_seconds() -> u64 {
    15
}
fn default_update_interval_seconds() -> u64 {
    60
}
fn default_http_timeout_seconds() -> u64 {
    5
}
fn default_lapi_scheme() -> String {
    "http".to_string()
}
fn default_appsec_body_limit() -> usize {
    DEFAULT_APPSEC_BODY_LIMIT
}
fn default_update_max_failure() -> i64 {
    0
}
fn default_captcha_grace_seconds() -> u64 {
    1800
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrowdSecConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_mode")]
    pub crowdsec_mode: String,
    #[serde(default = "default_decision_seconds")]
    pub default_decision_seconds: u64,
    #[serde(default = "default_update_interval_seconds")]
    pub update_interval_seconds: u64,
    #[serde(default = "default_http_timeout_seconds")]
    pub http_timeout_seconds: u64,
    #[serde(default = "default_update_max_failure")]
    pub update_max_failure: i64,
    #[serde(default = "default_lapi_scheme")]
    pub crowdsec_lapi_scheme: String,
    #[serde(default)]
    pub crowdsec_lapi_host: String,
    #[serde(default)]
    pub crowdsec_lapi_key: String,
    #[serde(default)]
    pub crowdsec_lapi_key_file: String,
    #[serde(default, alias = "crowdsecLapiTLSInsecureVerify")]
    pub crowdsec_lapi_tls_insecure_verify: bool,
    #[serde(default, alias = "crowdsecLapiTLSCertificateAuthority")]
    pub crowdsec_lapi_tls_certificate_authority: String,
    #[serde(default, alias = "crowdsecLapiTLSCertificateAuthorityFile")]
    pub crowdsec_lapi_tls_certificate_authority_file: String,
    #[serde(default)]
    pub crowdsec_appsec_enabled: bool,
    #[serde(default = "default_lapi_scheme")]
    pub crowdsec_appsec_scheme: String,
    #[serde(default)]
    pub crowdsec_appsec_host: String,
    #[serde(default)]
    pub crowdsec_appsec_failure_block: bool,
    #[serde(default)]
    pub crowdsec_appsec_unreachable_block: bool,
    #[serde(default = "default_appsec_body_limit")]
    pub crowdsec_appsec_body_limit: usize,
    #[serde(default)]
    pub crowdsec_appsec_unreadable_body_block: bool,
    #[serde(default, alias = "forwardedHeadersTrustedIPs")]
    pub forwarded_headers_trusted_ips: Vec<String>,
    #[serde(default, alias = "clientTrustedIPs")]
    pub client_trusted_ips: Vec<String>,
    #[serde(default)]
    pub ban_template: String,
    #[serde(default, alias = "banHTMLFilePath")]
    pub ban_html_file_path: String,
    #[serde(default)]
    pub ban_status_code: Option<u16>,
    #[serde(default)]
    pub http_code: Option<u16>,
    #[serde(default)]
    pub captcha_provider: String,
    #[serde(default)]
    pub captcha_site_key: String,
    #[serde(default)]
    pub captcha_secret_key: String,
    #[serde(default = "default_captcha_grace_seconds")]
    pub captcha_grace_period_seconds: u64,
    #[serde(default, alias = "captchaHTMLFilePath")]
    pub captcha_html_file_path: String,
    #[serde(default)]
    pub captcha_verify_url: String,
    /// Capture unsupported Traefik plugin keys so compile() can emit clear operator warnings.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl std::fmt::Debug for CrowdSecConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let safe_lapi = crate::config::redact_url_userinfo(&self.crowdsec_lapi_host);
        let safe_appsec = crate::config::redact_url_userinfo(&self.crowdsec_appsec_host);
        f.debug_struct("CrowdSecConfig")
            .field("enabled", &self.enabled)
            .field("crowdsec_mode", &self.crowdsec_mode)
            .field("default_decision_seconds", &self.default_decision_seconds)
            .field("update_interval_seconds", &self.update_interval_seconds)
            .field("http_timeout_seconds", &self.http_timeout_seconds)
            .field("update_max_failure", &self.update_max_failure)
            .field("crowdsec_lapi_scheme", &self.crowdsec_lapi_scheme)
            .field("crowdsec_lapi_host", &safe_lapi)
            .field(
                "crowdsec_lapi_key",
                &if self.crowdsec_lapi_key.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("crowdsec_lapi_key_file", &self.crowdsec_lapi_key_file)
            .field(
                "crowdsec_lapi_tls_insecure_verify",
                &self.crowdsec_lapi_tls_insecure_verify,
            )
            .field("crowdsec_appsec_enabled", &self.crowdsec_appsec_enabled)
            .field("crowdsec_appsec_scheme", &self.crowdsec_appsec_scheme)
            .field("crowdsec_appsec_host", &safe_appsec)
            .field("captcha_provider", &self.captcha_provider)
            .field(
                "captcha_secret_key",
                &if self.captcha_secret_key.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .finish()
    }
}

impl Default for CrowdSecConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            crowdsec_mode: default_mode(),
            default_decision_seconds: default_decision_seconds(),
            update_interval_seconds: default_update_interval_seconds(),
            http_timeout_seconds: default_http_timeout_seconds(),
            update_max_failure: default_update_max_failure(),
            crowdsec_lapi_scheme: default_lapi_scheme(),
            crowdsec_lapi_host: String::new(),
            crowdsec_lapi_key: String::new(),
            crowdsec_lapi_key_file: String::new(),
            crowdsec_lapi_tls_insecure_verify: false,
            crowdsec_lapi_tls_certificate_authority: String::new(),
            crowdsec_lapi_tls_certificate_authority_file: String::new(),
            crowdsec_appsec_enabled: false,
            crowdsec_appsec_scheme: default_lapi_scheme(),
            crowdsec_appsec_host: String::new(),
            crowdsec_appsec_failure_block: false,
            crowdsec_appsec_unreachable_block: false,
            crowdsec_appsec_body_limit: default_appsec_body_limit(),
            crowdsec_appsec_unreadable_body_block: false,
            forwarded_headers_trusted_ips: Vec::new(),
            client_trusted_ips: Vec::new(),
            ban_template: String::new(),
            ban_html_file_path: String::new(),
            ban_status_code: None,
            http_code: None,
            captcha_provider: String::new(),
            captcha_site_key: String::new(),
            captcha_secret_key: String::new(),
            captcha_grace_period_seconds: default_captcha_grace_seconds(),
            captcha_html_file_path: String::new(),
            captcha_verify_url: String::new(),
            extra: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrowdSecMode {
    Live,
    Stream,
    None,
    AppSec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DecisionAction {
    Allow = 0,
    Captcha = 1,
    Ban = 2,
}

impl DecisionAction {
    #[inline]
    fn merge(self, other: Self) -> Self {
        if other > self {
            other
        } else {
            self
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CachedDecision {
    action: DecisionAction,
    expires_at: Instant,
}

#[derive(Debug, Deserialize)]
struct LapiDecision {
    #[serde(default, rename = "type")]
    decision_type: String,
}

#[derive(Debug, Deserialize)]
struct StreamDecision {
    #[serde(default)]
    id: i64,
    #[serde(default, rename = "type")]
    decision_type: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    duration: String,
}

#[derive(Debug, Deserialize)]
struct StreamResponse {
    #[serde(default)]
    deleted: Option<Vec<StreamDecision>>,
    #[serde(default)]
    new: Option<Vec<StreamDecision>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptchaProvider {
    Turnstile,
    HCaptcha,
    ReCaptcha,
}

impl CaptchaProvider {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "turnstile" => Ok(Self::Turnstile),
            "hcaptcha" => Ok(Self::HCaptcha),
            "recaptcha" => Ok(Self::ReCaptcha),
            other => Err(format!(
                "unsupported captchaProvider '{other}'; expected 'turnstile', 'hcaptcha', or 'recaptcha'"
            )),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Turnstile => "turnstile",
            Self::HCaptcha => "hcaptcha",
            Self::ReCaptcha => "recaptcha",
        }
    }

    fn form_field(self) -> &'static str {
        match self {
            Self::Turnstile => "cf-turnstile-response",
            Self::HCaptcha => "h-captcha-response",
            Self::ReCaptcha => "g-recaptcha-response",
        }
    }

    fn default_verify_url(self) -> &'static str {
        match self {
            Self::Turnstile => "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            Self::HCaptcha => "https://api.hcaptcha.com/siteverify",
            Self::ReCaptcha => "https://www.google.com/recaptcha/api/siteverify",
        }
    }

    fn script_url(self) -> &'static str {
        match self {
            Self::Turnstile => "https://challenges.cloudflare.com/turnstile/v0/api.js",
            Self::HCaptcha => "https://js.hcaptcha.com/1/api.js",
            Self::ReCaptcha => "https://www.google.com/recaptcha/api.js",
        }
    }

    fn widget_class(self) -> &'static str {
        match self {
            Self::Turnstile => "cf-turnstile",
            Self::HCaptcha => "h-captcha",
            Self::ReCaptcha => "g-recaptcha",
        }
    }
}

struct CompiledCaptcha {
    provider: CaptchaProvider,
    site_key: String,
    secret_key: String,
    grace_period_secs: u64,
    verify_url: String,
    custom_html: Option<String>,
    hmac_key: hmac::Key,
}

impl CompiledCaptcha {
    fn sign_cookie_value(&self, client_ip: IpAddr, expires_unix: u64) -> String {
        let payload = format!("{}|{expires_unix}", client_ip.to_canonical());
        let tag = hmac::sign(&self.hmac_key, payload.as_bytes());
        format!("{expires_unix}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
    }

    fn verify_cookie(&self, client_ip: IpAddr, headers: &http::HeaderMap) -> bool {
        let now_unix = current_unix_secs();
        let canonical = client_ip.to_canonical();
        for hdr in headers.get_all(COOKIE) {
            let Ok(raw) = hdr.to_str() else {
                continue;
            };
            for pair in raw.split(';') {
                let Some((k, v)) = pair.trim().split_once('=') else {
                    continue;
                };
                if k.trim() != CAPTCHA_COOKIE_NAME {
                    continue;
                }
                let val = v.trim();
                let Some((exp_str, sig_b64)) = val.split_once('.') else {
                    continue;
                };
                let Ok(expires_unix) = exp_str.parse::<u64>() else {
                    continue;
                };
                if now_unix >= expires_unix {
                    continue;
                }
                let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(sig_b64.as_bytes()) else {
                    continue;
                };
                let payload = format!("{canonical}|{expires_unix}");
                if hmac::verify(&self.hmac_key, payload.as_bytes(), &sig_bytes).is_ok() {
                    return true;
                }
            }
        }
        false
    }

    fn render_html(&self, redirect_path: &str) -> String {
        let escaped_key = html_escape(&self.site_key);
        let escaped_provider = html_escape(self.provider.name());
        let escaped_redirect = html_escape(redirect_path);
        if let Some(ref tpl) = self.custom_html {
            tpl.replace("{{ .SiteKey }}", &escaped_key)
                .replace("{{.SiteKey}}", &escaped_key)
                .replace("{{ .Provider }}", &escaped_provider)
                .replace("{{.Provider}}", &escaped_provider)
                .replace("{{ .Redirect }}", &escaped_redirect)
                .replace("{{.Redirect}}", &escaped_redirect)
        } else {
            format!(
                r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verification Required</title>
<script src="{script}" async defer></script>
</head>
<body>
<main>
<h1>Please complete the security check</h1>
<form method="POST" action="{redirect}">
<div class="{widget}" data-sitekey="{site_key}"></div>
<button type="submit">Continue</button>
</form>
</main>
</body>
</html>"#,
                script = self.provider.script_url(),
                redirect = escaped_redirect,
                widget = self.provider.widget_class(),
                site_key = escaped_key,
            )
        }
    }
}

pub enum CrowdSecOutcome {
    /// Request allowed by LAPI and AppSec; returns the (possibly buffered/prefixed) body intact.
    Allow(IncomingReqBody),
    /// Request blocked by LAPI ban, captcha challenge/redirect, LAPI fail-closed, AppSec WAF rule,
    /// or body limit/read error.
    Block(Response<ProxyBody>),
}

/// Safely read a bounded regular file from disk: opens with `O_NONBLOCK` on Unix so named pipes
/// (FIFOs) never hang `open(2)`, verifies it is a regular file (rejecting device nodes like
/// `/dev/zero` or FIFOs), and caps reads at `max_bytes`.
pub(crate) fn read_bounded_regular_file(
    path: &Path,
    label: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    crate::util::read_bounded_regular_file(path, label, max_bytes, true).map_err(|e| e.to_string())
}

/// Safely read a CrowdSec API key file from disk (capped at `MAX_KEY_FILE_BYTES`).
pub(crate) fn read_bounded_key_file(path: &Path) -> Result<String, String> {
    let buf = read_bounded_regular_file(path, "crowdsecLapiKeyFile", MAX_KEY_FILE_BYTES)?;
    String::from_utf8(buf).map_err(|_| {
        format!(
            "crowdsecLapiKeyFile '{}' is not valid UTF-8",
            path.display()
        )
    })
}

const LAPI_CACHE_SHARDS: usize = 16;

struct ShardedLapiCache {
    seed: u64,
    shards: [RwLock<LapiDecisionCache>; LAPI_CACHE_SHARDS],
}

impl ShardedLapiCache {
    fn new() -> Self {
        let mut seed_bytes = [0u8; 8];
        let seed = if aws_lc_rs::rand::fill(&mut seed_bytes).is_ok() {
            u64::from_ne_bytes(seed_bytes)
        } else {
            0x517c_c1b7_2722_0a95
        };
        Self {
            seed,
            shards: std::array::from_fn(|_| RwLock::new(LapiDecisionCache::new())),
        }
    }

    #[inline]
    fn shard_idx(&self, ip: &IpAddr) -> usize {
        let h: u64 = match ip {
            IpAddr::V4(v4) => u32::from(*v4) as u64,
            IpAddr::V6(v6) => {
                let n = u128::from(*v6);
                (n as u64) ^ ((n >> 64) as u64)
            }
        };
        // Mix per-instance random seed + splitmix64 multiplier so attackers with an IPv6 /64
        // cannot predict or target a single shard.
        (((h ^ self.seed).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 60) as usize
    }

    #[inline]
    fn get(&self, ip: &IpAddr, now: Instant) -> Option<DecisionAction> {
        let shard = self.shards[self.shard_idx(ip)].read();
        shard.get(ip, now)
    }

    fn insert(&self, ip: IpAddr, decision: CachedDecision, total_max_entries: usize) {
        let per_shard = (total_max_entries / LAPI_CACHE_SHARDS).max(1);
        let mut shard = self.shards[self.shard_idx(&ip)].write();
        shard.insert(ip, decision, per_shard);
    }
}

struct LapiDecisionCache {
    entries: HashMap<IpAddr, (CachedDecision, u64)>,
    evict_queue: VecDeque<(IpAddr, u64)>,
    next_gen: u64,
}

impl LapiDecisionCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            evict_queue: VecDeque::new(),
            next_gen: 1,
        }
    }

    fn get(&self, ip: &IpAddr, now: Instant) -> Option<DecisionAction> {
        self.entries
            .get(ip)
            .filter(|(e, _)| now < e.expires_at)
            .map(|(e, _)| e.action)
    }

    fn insert(&mut self, ip: IpAddr, decision: CachedDecision, max_entries: usize) {
        let now = Instant::now();
        // O(1) amortized FIFO eviction without sorting the entire map under lock.
        while self.entries.len() >= max_entries {
            let Some((old_ip, old_gen)) = self.evict_queue.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_ip)
                .is_some_and(|(e, g)| *g == old_gen || now >= e.expires_at)
            {
                self.entries.remove(&old_ip);
            }
        }
        let gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.entries.insert(ip, (decision, gen));
        self.evict_queue.push_back((ip, gen));
        // Bound stale tombstone entries in evict_queue.
        let max_queue = max_entries.saturating_mul(2);
        while self.evict_queue.len() > max_queue {
            let Some((old_ip, old_gen)) = self.evict_queue.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_ip)
                .is_some_and(|(_, g)| *g == old_gen)
            {
                self.entries.remove(&old_ip);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Stream Mode Decision Store & Background Poller
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct StreamEntry {
    id: i64,
    action: DecisionAction,
    expires_at: Instant,
}

const STREAM_PRUNE_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
struct StreamDecisionStore {
    exact_ips: HashMap<IpAddr, SmallVec<[StreamEntry; 1]>>,
    v4_ranges: BTreeMap<u8, HashMap<u32, SmallVec<[StreamEntry; 1]>>>,
    v6_ranges: BTreeMap<u8, HashMap<u128, SmallVec<[StreamEntry; 1]>>>,
    total_entries: usize,
    last_prune: Option<Instant>,
}

enum StreamTarget {
    Ip(IpAddr),
    V4Net(u8, u32),
    V6Net(u8, u128),
}

fn canonicalize_stream_target(scope: &str, value: &str) -> Option<StreamTarget> {
    let v = value.trim();
    if v.is_empty() {
        return None;
    }
    if v.contains('/') || scope.eq_ignore_ascii_case("range") {
        let net = v.parse::<IpNet>().ok()?;
        let canonical_net = crate::util::canonicalize_ip_net(net);
        match canonical_net {
            IpNet::V4(v4) => {
                let p = v4.prefix_len();
                let mask = ipv4_prefix_mask(p);
                Some(StreamTarget::V4Net(p, u32::from(v4.network()) & mask))
            }
            IpNet::V6(v6) => {
                let p = v6.prefix_len();
                let mask = ipv6_prefix_mask(p);
                Some(StreamTarget::V6Net(p, u128::from(v6.network()) & mask))
            }
        }
    } else if scope.is_empty() || scope.eq_ignore_ascii_case("ip") {
        let ip = v.parse::<IpAddr>().ok()?;
        Some(StreamTarget::Ip(ip.to_canonical()))
    } else {
        None
    }
}

#[inline]
fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        !0u32
    } else {
        !0u32 << (32 - prefix_len)
    }
}

#[inline]
fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        !0u128
    } else {
        !0u128 << (128 - prefix_len)
    }
}

fn parse_decision_action(raw: &str) -> Option<DecisionAction> {
    if raw.eq_ignore_ascii_case("ban") {
        Some(DecisionAction::Ban)
    } else if raw.eq_ignore_ascii_case("captcha") {
        Some(DecisionAction::Captcha)
    } else {
        None
    }
}

struct ParsedStreamDelta {
    deleted: Vec<(StreamTarget, i64, Option<DecisionAction>)>,
    added: Vec<(StreamTarget, StreamEntry)>,
}

fn parse_stream_delta(
    resp: StreamResponse,
    now: Instant,
    default_ttl: Duration,
) -> ParsedStreamDelta {
    let mut deleted = Vec::new();
    if let Some(del) = resp.deleted {
        deleted.reserve(del.len());
        for d in del {
            let Some(target) = canonicalize_stream_target(&d.scope, &d.value) else {
                continue;
            };
            let action_opt = parse_decision_action(&d.decision_type);
            deleted.push((target, d.id, action_opt));
        }
    }
    let mut added = Vec::new();
    if let Some(new_items) = resp.new {
        added.reserve(new_items.len());
        for d in new_items {
            let Some(action) = parse_decision_action(&d.decision_type) else {
                continue;
            };
            let Some(target) = canonicalize_stream_target(&d.scope, &d.value) else {
                continue;
            };
            let dur = if d.duration.trim().is_empty() {
                default_ttl
            } else {
                match parse_go_duration(&d.duration) {
                    Some(dur) if !dur.is_zero() => {
                        dur.min(Duration::from_secs(MAX_DECISION_SECONDS))
                    }
                    _ => continue,
                }
            };
            let Some(expires_at) = now.checked_add(dur) else {
                continue;
            };
            added.push((
                target,
                StreamEntry {
                    id: d.id,
                    action,
                    expires_at,
                },
            ));
        }
    }
    ParsedStreamDelta { deleted, added }
}

impl StreamDecisionStore {
    fn apply_parsed_delta(&mut self, delta: ParsedStreamDelta, is_startup: bool, now: Instant) {
        if is_startup {
            self.exact_ips.clear();
            self.v4_ranges.clear();
            self.v6_ranges.clear();
            self.total_entries = 0;
            self.last_prune = Some(now);
        } else if self.total_entries > 0
            && self
                .last_prune
                .is_none_or(|t| now.saturating_duration_since(t) >= STREAM_PRUNE_INTERVAL)
        {
            self.prune_expired(now);
            self.last_prune = Some(now);
        }

        for (target, id, action_opt) in delta.deleted {
            self.remove_entry(target, id, action_opt);
        }

        let mut pruned_once = false;
        for (target, entry) in delta.added {
            if self.total_entries >= MAX_STREAM_ENTRIES && !pruned_once {
                self.prune_expired(now);
                self.last_prune = Some(now);
                pruned_once = true;
            }
            self.insert_entry(target, entry);
        }
    }

    #[cfg(test)]
    fn apply_delta(
        &mut self,
        resp: StreamResponse,
        is_startup: bool,
        now: Instant,
        default_ttl: Duration,
    ) {
        let delta = parse_stream_delta(resp, now, default_ttl);
        self.apply_parsed_delta(delta, is_startup, now);
    }

    fn insert_entry(&mut self, target: StreamTarget, entry: StreamEntry) {
        let upsert = |list: &mut SmallVec<[StreamEntry; 1]>, total: &mut usize| {
            if entry.id != 0 {
                if let Some(existing) = list.iter_mut().find(|e| e.id == entry.id) {
                    *existing = entry;
                    return;
                }
            } else if let Some(existing) = list
                .iter_mut()
                .find(|e| e.id == 0 && e.action == entry.action)
            {
                *existing = entry;
                return;
            }
            if *total >= MAX_STREAM_ENTRIES {
                return;
            }
            list.push(entry);
            *total += 1;
        };

        match target {
            StreamTarget::Ip(ip) => {
                if self.total_entries >= MAX_STREAM_ENTRIES && !self.exact_ips.contains_key(&ip) {
                    return;
                }
                let list = self.exact_ips.entry(ip).or_default();
                upsert(list, &mut self.total_entries);
            }
            StreamTarget::V4Net(prefix, net) => {
                let bucket = self.v4_ranges.entry(prefix).or_default();
                if self.total_entries >= MAX_STREAM_ENTRIES && !bucket.contains_key(&net) {
                    return;
                }
                let list = bucket.entry(net).or_default();
                upsert(list, &mut self.total_entries);
            }
            StreamTarget::V6Net(prefix, net) => {
                let bucket = self.v6_ranges.entry(prefix).or_default();
                if self.total_entries >= MAX_STREAM_ENTRIES && !bucket.contains_key(&net) {
                    return;
                }
                let list = bucket.entry(net).or_default();
                upsert(list, &mut self.total_entries);
            }
        }
    }

    fn remove_entry(&mut self, target: StreamTarget, id: i64, action: Option<DecisionAction>) {
        let remove_from = |list: &mut SmallVec<[StreamEntry; 1]>, total: &mut usize| {
            let before = list.len();
            if id != 0 {
                list.retain(|e| e.id != id);
            } else if let Some(act) = action {
                list.retain(|e| e.action != act);
            } else {
                list.clear();
            }
            let removed = before.saturating_sub(list.len());
            *total = total.saturating_sub(removed);
        };

        match target {
            StreamTarget::Ip(ip) => {
                let mut empty = false;
                if let Some(list) = self.exact_ips.get_mut(&ip) {
                    remove_from(list, &mut self.total_entries);
                    empty = list.is_empty();
                }
                if empty {
                    self.exact_ips.remove(&ip);
                }
            }
            StreamTarget::V4Net(prefix, net) => {
                remove_from_range_map(
                    &mut self.v4_ranges,
                    prefix,
                    net,
                    &mut self.total_entries,
                    remove_from,
                );
            }
            StreamTarget::V6Net(prefix, net) => {
                remove_from_range_map(
                    &mut self.v6_ranges,
                    prefix,
                    net,
                    &mut self.total_entries,
                    remove_from,
                );
            }
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let mut removed = 0usize;
        self.exact_ips.retain(|_, list| {
            let before = list.len();
            list.retain(|e| now < e.expires_at);
            removed += before - list.len();
            !list.is_empty()
        });
        self.v4_ranges.retain(|_, bucket| {
            bucket.retain(|_, list| {
                let before = list.len();
                list.retain(|e| now < e.expires_at);
                removed += before - list.len();
                !list.is_empty()
            });
            !bucket.is_empty()
        });
        self.v6_ranges.retain(|_, bucket| {
            bucket.retain(|_, list| {
                let before = list.len();
                list.retain(|e| now < e.expires_at);
                removed += before - list.len();
                !list.is_empty()
            });
            !bucket.is_empty()
        });
        self.total_entries = self.total_entries.saturating_sub(removed);
    }

    fn lookup(&self, ip: IpAddr, now: Instant) -> DecisionAction {
        let canonical = ip.to_canonical();
        let mut best = DecisionAction::Allow;

        if let Some(list) = self.exact_ips.get(&canonical) {
            for e in list {
                if now < e.expires_at {
                    best = best.merge(e.action);
                    if best == DecisionAction::Ban {
                        return DecisionAction::Ban;
                    }
                }
            }
        }

        match canonical {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                for (&prefix, bucket) in &self.v4_ranges {
                    let net = bits & ipv4_prefix_mask(prefix);
                    if let Some(list) = bucket.get(&net) {
                        for e in list {
                            if now < e.expires_at {
                                best = best.merge(e.action);
                                if best == DecisionAction::Ban {
                                    return DecisionAction::Ban;
                                }
                            }
                        }
                    }
                }
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                for (&prefix, bucket) in &self.v6_ranges {
                    let net = bits & ipv6_prefix_mask(prefix);
                    if let Some(list) = bucket.get(&net) {
                        for e in list {
                            if now < e.expires_at {
                                best = best.merge(e.action);
                                if best == DecisionAction::Ban {
                                    return DecisionAction::Ban;
                                }
                            }
                        }
                    }
                }
            }
        }

        best
    }
}

struct StreamPollerState {
    lapi_base_url: String,
    api_key: Arc<RwLock<HeaderValue>>,
    key_file: Option<PathBuf>,
    http_timeout: Duration,
    update_interval: Duration,
    default_ttl: Duration,
    update_max_failure: i64,
    client: UpstreamClient,
    store: RwLock<StreamDecisionStore>,
    startup_done: AtomicBool,
    first_poll_tx: watch::Sender<bool>,
    first_poll_rx: watch::Receiver<bool>,
    consecutive_failures: AtomicU64,
    started: AtomicBool,
    pending_stop_rx: Mutex<Option<watch::Receiver<bool>>>,
}

impl StreamPollerState {
    fn ensure_started(self: &Arc<Self>) {
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if let Some(stop_rx) = self.pending_stop_rx.lock().take() {
                let state = Arc::clone(self);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(run_stream_poller(state, stop_rx));
                } else {
                    // Restore so an async caller can start it later.
                    *self.pending_stop_rx.lock() = Some(stop_rx);
                    self.started.store(false, Ordering::Release);
                }
            }
        }
    }

    async fn try_reload_key_file(&self) -> bool {
        try_reload_key_file_shared(&self.key_file, &self.api_key).await
    }

    fn failure_policy_blocks(&self) -> bool {
        if self.update_max_failure < 0 {
            return false;
        }
        let fails = self.consecutive_failures.load(Ordering::Acquire);
        (fails as i64) > self.update_max_failure
    }
}

async fn run_stream_poller(state: Arc<StreamPollerState>, mut stop_rx: watch::Receiver<bool>) {
    let redacted_lapi = crate::config::redact_url_userinfo(&state.lapi_base_url);
    info!(
        lapi = %redacted_lapi,
        interval_secs = state.update_interval.as_secs(),
        "started CrowdSec stream mode decision poller"
    );

    let mut interval = tokio::time::interval(state.update_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if *stop_rx.borrow() {
            debug!(lapi = %redacted_lapi, "stopping CrowdSec stream mode poller");
            break;
        }

        tokio::select! {
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    debug!(lapi = %redacted_lapi, "stopping CrowdSec stream mode poller");
                    break;
                }
            }
            _ = interval.tick() => {}
        }

        tokio::select! {
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    debug!(lapi = %redacted_lapi, "stopping CrowdSec stream mode poller");
                    break;
                }
            }
            _ = poll_stream_once(&state) => {
                let _ = state.first_poll_tx.send(true);
            }
        }
    }
}

async fn poll_stream_once(state: &StreamPollerState) {
    let is_startup = !state.startup_done.load(Ordering::Acquire);
    let uri_str = if is_startup {
        format!("{}/v1/decisions/stream?startup=true", state.lapi_base_url)
    } else {
        format!("{}/v1/decisions/stream", state.lapi_base_url)
    };
    let Ok(uri) = uri_str.parse::<http::Uri>() else {
        record_stream_failure(state, "invalid CrowdSec stream URI");
        return;
    };

    let deadline = tokio::time::Instant::now() + state.http_timeout;
    let mut retried_key = false;
    let resp = loop {
        let api_key = state.api_key.read().clone();
        let mut req = Request::new(UpstreamBody::empty());
        *req.method_mut() = Method::GET;
        *req.uri_mut() = uri.clone();
        req.headers_mut()
            .insert(HeaderName::from_static("x-api-key"), api_key);
        req.headers_mut().insert(
            USER_AGENT,
            HeaderValue::from_static("axle-crowdsec-bouncer/1.0"),
        );

        let resp = match tokio::time::timeout_at(deadline, state.client.request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                debug!(error = %e, "CrowdSec stream poll transport error");
                record_stream_failure(state, "CrowdSec stream transport error");
                return;
            }
            Err(_) => {
                debug!("CrowdSec stream poll timed out");
                record_stream_failure(state, "CrowdSec stream timeout");
                return;
            }
        };

        if matches!(
            resp.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) && !retried_key
            && state.try_reload_key_file().await
        {
            retried_key = true;
            continue;
        }
        break resp;
    };

    if resp.status() != StatusCode::OK {
        debug!(
            status = resp.status().as_u16(),
            "CrowdSec stream poll returned non-200 status"
        );
        record_stream_failure(state, "CrowdSec stream non-200 status");
        return;
    }

    let body_bytes = match tokio::time::timeout_at(
        deadline,
        read_limited_resp_body(resp.into_body(), MAX_STREAM_RESP_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        _ => {
            record_stream_failure(state, "failed to read CrowdSec stream body");
            return;
        }
    };

    // Offload up-to-32 MiB JSON deserialization + CIDR/duration parsing (and full startup store
    // construction) to `spawn_blocking` so Tokio async workers are never stalled.
    enum PreparedStreamUpdate {
        StartupStore(StreamDecisionStore),
        Delta(ParsedStreamDelta),
    }
    let default_ttl = state.default_ttl;
    let now = Instant::now();
    let prepared =
        match tokio::task::spawn_blocking(move || -> Result<PreparedStreamUpdate, String> {
            let trimmed = body_bytes.trim_ascii();
            let parsed: StreamResponse = if trimmed.is_empty() || trimmed == b"null" {
                StreamResponse {
                    deleted: None,
                    new: None,
                }
            } else {
                serde_json::from_slice(trimmed).map_err(|e| e.to_string())?
            };
            let delta = parse_stream_delta(parsed, now, default_ttl);
            if is_startup {
                let mut fresh = StreamDecisionStore::default();
                fresh.apply_parsed_delta(delta, true, now);
                Ok(PreparedStreamUpdate::StartupStore(fresh))
            } else {
                Ok(PreparedStreamUpdate::Delta(delta))
            }
        })
        .await
        {
            Ok(Ok(u)) => u,
            Ok(Err(e)) => {
                debug!(error = %e, "failed to parse CrowdSec stream JSON");
                record_stream_failure(state, "invalid CrowdSec stream JSON");
                return;
            }
            Err(e) => {
                debug!(error = %e, "CrowdSec stream parse task failed");
                record_stream_failure(state, "CrowdSec stream parse task failed");
                return;
            }
        };

    {
        let mut store = state.store.write();
        match prepared {
            PreparedStreamUpdate::StartupStore(fresh) => {
                *store = fresh;
            }
            PreparedStreamUpdate::Delta(delta) => {
                store.apply_parsed_delta(delta, false, now);
            }
        }
    }
    state.consecutive_failures.store(0, Ordering::Release);
    state.startup_done.store(true, Ordering::Release);
}

fn record_stream_failure(state: &StreamPollerState, reason: &str) {
    let fails = state.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
    warn!(
        reason,
        consecutive_failures = fails,
        update_max_failure = state.update_max_failure,
        "CrowdSec stream poll failed"
    );
}

// ---------------------------------------------------------------------------
// Compiled CrowdSec Middleware
// ---------------------------------------------------------------------------

pub struct CompiledCrowdSec {
    source_config: CrowdSecConfig,
    mode: CrowdSecMode,
    lapi_enabled: bool,
    lapi_base_url: String,
    api_key: Arc<RwLock<HeaderValue>>,
    key_file: Option<PathBuf>,
    watched_file_hashes: Vec<(PathBuf, u64, [u8; 32])>,
    decision_ttl: Duration,
    http_timeout: Duration,
    update_max_failure: i64,
    consecutive_lapi_failures: AtomicU64,
    lapi_backoff_until: Mutex<Option<Instant>>,
    lapi_probe_in_flight: AtomicBool,
    lapi_cache: ShardedLapiCache,
    inflight_lapi: Mutex<HashMap<IpAddr, watch::Receiver<bool>>>,
    /// Caps total concurrent outbound LAPI requests across ALL modes (including `crowdsecMode: "none"`).
    lapi_inflight_sem: tokio::sync::Semaphore,

    stream_state: Option<Arc<StreamPollerState>>,
    stream_stop_tx: Option<watch::Sender<bool>>,

    custom_client: Option<UpstreamClient>,

    ban_status: StatusCode,
    ban_body: Bytes,
    ban_is_html: bool,

    captcha: Option<CompiledCaptcha>,

    appsec_enabled: bool,
    appsec_url: String,
    appsec_failure_block: bool,
    appsec_unreachable_block: bool,
    appsec_body_limit: usize,
    appsec_unreadable_body_block: bool,

    trusted_proxies: TrustedProxies,
    client_trusted_ips: TrustedProxies,
    warn_throttle: crate::util::LogThrottle,
}

impl Drop for CompiledCrowdSec {
    fn drop(&mut self) {
        if let Some(tx) = &self.stream_stop_tx {
            let _ = tx.send(true);
        }
    }
}

fn normalize_host_url(scheme: &str, host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        let sch = if scheme.eq_ignore_ascii_case("https") {
            "https"
        } else {
            "http"
        };
        format!("{sch}://{trimmed}")
    }
}

fn payload_too_large_response() -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::PAYLOAD_TOO_LARGE)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(full_body(Bytes::from_static(
            br#"{"error":"request body too large or unreadable"}"#,
        )))
        .unwrap()
}

fn bad_request_response(reason: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"))
        .body(full_body(Bytes::from_static(reason.as_bytes())))
        .unwrap()
}

fn client_closed_request_response(version: Version) -> Response<ProxyBody> {
    let mut b = Response::builder()
        .status(StatusCode::from_u16(499).unwrap())
        .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    if version <= Version::HTTP_11 {
        b = b.header(CONNECTION, HeaderValue::from_static("close"));
    }
    b.body(full_body(Bytes::from_static(b"client closed request")))
        .unwrap()
}

fn request_timeout_response(version: Version, reason: &'static str) -> Response<ProxyBody> {
    let mut b = Response::builder()
        .status(StatusCode::REQUEST_TIMEOUT)
        .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    if version <= Version::HTTP_11 {
        b = b.header(CONNECTION, HeaderValue::from_static("close"));
    }
    b.body(full_body(Bytes::from_static(reason.as_bytes())))
        .unwrap()
}

/// Returns `true` when `err` represents a peer transport disconnect/cancellation (TCP FIN/RST,
/// HTTP/1 premature EOF, or HTTP/2 `RST_STREAM`) rather than malformed framing or protocol syntax.
fn is_hyper_client_disconnect(err: &hyper::Error) -> bool {
    if err.is_incomplete_message() || err.is_canceled() || err.is_closed() {
        return true;
    }
    if err.is_parse() || err.is_parse_too_large() || err.is_parse_status() {
        return false;
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(src) = cur {
        if let Some(io_err) = src.downcast_ref::<std::io::Error>() {
            return matches!(
                io_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::NotConnected
            );
        }
        // Hyper H1 `dispatch.rs` emits `Error::new_body("connection error")` (leaf StringError)
        // when the socket closes mid-body, and `h2` emits `"stream error received: ..."` on peer
        // `RST_STREAM`. Restrict to leaf non-io/non-hyper sources so nested `hyper::Error(Kind::Io)`
        // continues walking to the underlying `io::Error`.
        if !src.is::<hyper::Error>() && src.source().is_none() {
            let msg = src.to_string();
            if msg == "connection error" || msg.starts_with("stream error received:") {
                return true;
            }
        }
        cur = src.source();
    }
    false
}

fn classify_channel_stream_error(msg: &str) -> AppSecReadResult {
    if msg.contains("timed out") {
        return AppSecReadResult::Timeout;
    }
    if msg.contains("Content-Length")
        || msg.contains("empty DATA")
        || msg.contains("trailer")
        || msg.contains("H3_MESSAGE_ERROR")
        || msg.contains("H3_FRAME_UNEXPECTED")
    {
        return AppSecReadResult::ReadError("stream error");
    }
    let lower = msg.to_ascii_lowercase();
    if lower.contains("reset")
        || lower.contains("closed")
        || lower.contains("connection lost")
        || lower.contains("aborted")
    {
        return AppSecReadResult::ClientAborted;
    }
    AppSecReadResult::ReadError("stream error")
}

fn http_version_code(ver: Version) -> &'static str {
    match ver {
        Version::HTTP_10 => "10",
        Version::HTTP_11 => "11",
        Version::HTTP_2 => "20",
        Version::HTTP_3 => "30",
        _ => "11",
    }
}

fn percent_encode_ip(ip: IpAddr) -> String {
    // IPv4 has digits/dots; IPv6 has hex/colons (`:` -> `%3A` for query string hygiene).
    let s = ip.to_string();
    if s.contains(':') {
        s.replace(':', "%3A")
    } else {
        s
    }
}

fn make_sensitive_api_key(raw: &str) -> Result<HeaderValue, String> {
    let mut hv = HeaderValue::from_str(raw)
        .map_err(|e| format!("invalid CrowdSec API key header value: {e}"))?;
    hv.set_sensitive(true);
    Ok(hv)
}

async fn try_reload_key_file_shared(
    key_file: &Option<PathBuf>,
    api_key: &RwLock<HeaderValue>,
) -> bool {
    let Some(path) = key_file.clone() else {
        return false;
    };
    let Ok(Ok(raw)) = tokio::task::spawn_blocking(move || read_bounded_key_file(&path)).await
    else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(new_hv) = make_sensitive_api_key(trimmed) else {
        return false;
    };
    let mut guard = api_key.write();
    if guard.as_bytes() == new_hv.as_bytes() {
        return false;
    }
    *guard = new_hv;
    warn!("reloaded rotated CrowdSec API key from crowdsecLapiKeyFile");
    true
}

struct InflightGuard<'a> {
    map: &'a Mutex<HashMap<IpAddr, watch::Receiver<bool>>>,
    ip: IpAddr,
    tx: watch::Sender<bool>,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.map.lock().remove(&self.ip);
        let _ = self.tx.send(true);
    }
}

struct ProbeGuard<'a>(&'a AtomicBool);

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl CompiledCrowdSec {
    /// Compile a `CrowdSecConfig`. Returns `Ok(None)` when `enabled: false`.
    pub fn compile(cfg: &CrowdSecConfig) -> Result<Option<Self>, String> {
        Self::compile_with_server_cfg(cfg, &ServerConfig::default())
    }

    pub fn compile_with_server_cfg(
        cfg: &CrowdSecConfig,
        server_cfg: &ServerConfig,
    ) -> Result<Option<Self>, String> {
        if !cfg.enabled {
            return Ok(None);
        }

        if !cfg.extra.is_empty() {
            let mut unsupported: Vec<&str> = cfg.extra.keys().map(String::as_str).collect();
            unsupported.sort_unstable();
            warn!(
                keys = ?unsupported,
                "CrowdSec middleware contains unsupported Traefik plugin options that will be ignored"
            );
        }

        let mut watched_file_hashes: Vec<(PathBuf, u64, [u8; 32])> = Vec::new();

        let key_file_path = cfg.crowdsec_lapi_key_file.trim();
        let (raw_key, key_file) = if !cfg.crowdsec_lapi_key.trim().is_empty() {
            (cfg.crowdsec_lapi_key.trim().to_string(), None)
        } else if !key_file_path.is_empty() {
            let content = read_bounded_key_file(Path::new(key_file_path))?
                .trim()
                .to_string();
            (content, Some(PathBuf::from(key_file_path)))
        } else {
            (String::new(), None)
        };

        if raw_key.is_empty() {
            return Err(
                "crowdsec middleware requires crowdsecLapiKey or crowdsecLapiKeyFile".into(),
            );
        }
        let api_key = Arc::new(RwLock::new(make_sensitive_api_key(&raw_key)?));

        let mode_lower = cfg.crowdsec_mode.trim().to_ascii_lowercase();
        let (mode, lapi_enabled, decision_ttl) = match mode_lower.as_str() {
            "live" => (
                CrowdSecMode::Live,
                true,
                Duration::from_secs(cfg.default_decision_seconds.clamp(1, MAX_DECISION_SECONDS)),
            ),
            "stream" => (
                CrowdSecMode::Stream,
                true,
                Duration::from_secs(cfg.default_decision_seconds.clamp(1, MAX_DECISION_SECONDS)),
            ),
            // In `crowdsec-bouncer-traefik-plugin`, `none` means "no local cache: query LAPI
            // directly on every request". Never disable LAPI checks for `none`!
            "none" => (CrowdSecMode::None, true, Duration::ZERO),
            "appsec" => {
                if !cfg.crowdsec_appsec_enabled {
                    return Err("crowdsecMode 'appsec' requires crowdsecAppsecEnabled: true".into());
                }
                (CrowdSecMode::AppSec, false, Duration::ZERO)
            }
            "alone" => {
                return Err(
                    "crowdsecMode 'alone' (CAPI-only) is not supported; use 'live', 'stream', 'none', or 'appsec'".into(),
                );
            }
            other => {
                return Err(format!(
                    "unsupported crowdsecMode '{other}'; expected 'live', 'stream', 'none', or 'appsec'"
                ));
            }
        };

        if lapi_enabled && cfg.crowdsec_lapi_host.trim().is_empty() {
            return Err(
                "crowdsec middleware requires crowdsecLapiHost when LAPI is enabled".into(),
            );
        }

        let lapi_base_url = if lapi_enabled {
            let url = normalize_host_url(&cfg.crowdsec_lapi_scheme, &cfg.crowdsec_lapi_host);
            let safe_url = crate::config::redact_url_userinfo(&url);
            let test_uri = format!("{url}/v1/decisions");
            let parsed = test_uri
                .parse::<http::Uri>()
                .map_err(|e| format!("invalid crowdsecLapiHost URI '{safe_url}': {e}"))?;
            if parsed.authority().is_none() {
                return Err(format!(
                    "invalid crowdsecLapiHost URI '{safe_url}': missing host"
                ));
            }
            url
        } else {
            String::new()
        };

        let appsec_enabled =
            cfg.crowdsec_appsec_enabled && !cfg.crowdsec_appsec_host.trim().is_empty();
        if cfg.crowdsec_appsec_enabled && cfg.crowdsec_appsec_host.trim().is_empty() {
            return Err("crowdsecAppsecEnabled is true but crowdsecAppsecHost is empty".into());
        }
        let appsec_url = if appsec_enabled {
            let url = format!(
                "{}/",
                normalize_host_url(&cfg.crowdsec_appsec_scheme, &cfg.crowdsec_appsec_host)
            );
            let safe_url = crate::config::redact_url_userinfo(&url);
            let parsed = url
                .parse::<http::Uri>()
                .map_err(|e| format!("invalid crowdsecAppsecHost URI '{safe_url}': {e}"))?;
            if parsed.authority().is_none() {
                return Err(format!(
                    "invalid crowdsecAppsecHost URI '{safe_url}': missing host"
                ));
            }
            url
        } else {
            String::new()
        };

        // Custom Ban Status & Template
        let ban_code = cfg.ban_status_code.or(cfg.http_code).unwrap_or(403);
        if !(400..=599).contains(&ban_code) {
            return Err(format!(
                "invalid crowdsec banStatusCode/httpCode {ban_code}; expected 400..=599"
            ));
        }
        let ban_status = StatusCode::from_u16(ban_code)
            .map_err(|e| format!("invalid crowdsec banStatusCode {ban_code}: {e}"))?;

        let (ban_body, ban_is_html) = if !cfg.ban_html_file_path.trim().is_empty() {
            let p = PathBuf::from(cfg.ban_html_file_path.trim());
            let raw = read_bounded_regular_file(&p, "banHTMLFilePath", MAX_TEMPLATE_FILE_BYTES)?;
            let hash: [u8; 32] = Sha256::digest(&raw).into();
            watched_file_hashes.push((p, MAX_TEMPLATE_FILE_BYTES, hash));
            let s = String::from_utf8(raw)
                .map_err(|_| "banHTMLFilePath is not valid UTF-8".to_string())?;
            (Bytes::from(s), true)
        } else if !cfg.ban_template.is_empty() {
            if cfg.ban_template.len() as u64 > MAX_TEMPLATE_FILE_BYTES {
                return Err(format!(
                    "crowdsec banTemplate exceeds {MAX_TEMPLATE_FILE_BYTES} bytes limit"
                ));
            }
            (Bytes::from(cfg.ban_template.clone()), true)
        } else {
            (Bytes::from_static(b"Forbidden"), false)
        };

        // Optional Captcha Configuration
        let captcha = if !cfg.captcha_provider.trim().is_empty() {
            let provider = CaptchaProvider::parse(&cfg.captcha_provider)?;
            let site_key = cfg.captcha_site_key.trim().to_string();
            let secret_key = cfg.captcha_secret_key.trim().to_string();
            if site_key.is_empty() || secret_key.is_empty() {
                return Err(
                    "crowdsec captchaProvider requires both captchaSiteKey and captchaSecretKey"
                        .into(),
                );
            }
            let verify_url = if cfg.captcha_verify_url.trim().is_empty() {
                provider.default_verify_url().to_string()
            } else {
                let u = cfg.captcha_verify_url.trim().to_string();
                let safe_u = crate::config::redact_url_userinfo(&u);
                let parsed = u
                    .parse::<http::Uri>()
                    .map_err(|e| format!("invalid captchaVerifyUrl '{safe_u}': {e}"))?;
                if !matches!(parsed.scheme_str(), Some("http") | Some("https"))
                    || parsed.authority().is_none()
                {
                    return Err(format!(
                        "invalid captchaVerifyUrl '{safe_u}': must be http(s) URI with host"
                    ));
                }
                u
            };
            let custom_html = if !cfg.captcha_html_file_path.trim().is_empty() {
                let p = PathBuf::from(cfg.captcha_html_file_path.trim());
                let raw =
                    read_bounded_regular_file(&p, "captchaHTMLFilePath", MAX_TEMPLATE_FILE_BYTES)?;
                let hash: [u8; 32] = Sha256::digest(&raw).into();
                watched_file_hashes.push((p, MAX_TEMPLATE_FILE_BYTES, hash));
                let html = String::from_utf8(raw)
                    .map_err(|_| "captchaHTMLFilePath is not valid UTF-8".to_string())?;
                Some(html)
            } else {
                None
            };
            let mut key_bytes = [0u8; 32];
            aws_lc_rs::rand::fill(&mut key_bytes)
                .map_err(|_| "failed to generate CrowdSec captcha HMAC key".to_string())?;
            let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
            Some(CompiledCaptcha {
                provider,
                site_key,
                secret_key,
                grace_period_secs: cfg.captcha_grace_period_seconds.clamp(60, 86_400),
                verify_url,
                custom_html,
                hmac_key,
            })
        } else {
            None
        };

        // Optional custom TLS client for LAPI / AppSec
        let has_ca_inline = !cfg
            .crowdsec_lapi_tls_certificate_authority
            .trim()
            .is_empty();
        let has_ca_file = !cfg
            .crowdsec_lapi_tls_certificate_authority_file
            .trim()
            .is_empty();
        let needs_custom_tls =
            cfg.crowdsec_lapi_tls_insecure_verify || has_ca_inline || has_ca_file;
        let custom_client = if needs_custom_tls {
            let mut pem_buf = Vec::new();
            if has_ca_inline {
                pem_buf.extend_from_slice(cfg.crowdsec_lapi_tls_certificate_authority.as_bytes());
                pem_buf.push(b'\n');
            }
            if has_ca_file {
                let p = PathBuf::from(cfg.crowdsec_lapi_tls_certificate_authority_file.trim());
                let raw = read_bounded_regular_file(
                    &p,
                    "crowdsecLapiTLSCertificateAuthorityFile",
                    MAX_CA_FILE_BYTES,
                )?;
                let hash: [u8; 32] = Sha256::digest(&raw).into();
                watched_file_hashes.push((p, MAX_CA_FILE_BYTES, hash));
                pem_buf.extend_from_slice(&raw);
                pem_buf.push(b'\n');
            }
            let ca_pem_opt = if pem_buf.is_empty() {
                None
            } else {
                Some(pem_buf.as_slice())
            };
            let client = build_upstream_client_with_tls(
                server_cfg,
                ca_pem_opt,
                cfg.crowdsec_lapi_tls_insecure_verify,
            )
            .map_err(|e| format!("invalid CrowdSec LAPI TLS config: {e}"))?;
            Some(client)
        } else {
            None
        };

        let trusted_proxies = TrustedProxies::compile(&cfg.forwarded_headers_trusted_ips)
            .map_err(|e| format!("invalid crowdsec forwardedHeadersTrustedIPs: {e}"))?;
        let client_trusted_ips = TrustedProxies::compile(&cfg.client_trusted_ips)
            .map_err(|e| format!("invalid crowdsec clientTrustedIPs: {e}"))?;

        let http_timeout = Duration::from_secs(cfg.http_timeout_seconds.max(1));

        let (stream_state, stream_stop_tx) = if mode == CrowdSecMode::Stream {
            let stream_client = custom_client
                .clone()
                .unwrap_or_else(|| build_upstream_client(server_cfg));
            let (stop_tx, stop_rx) = watch::channel(false);
            let (first_poll_tx, first_poll_rx) = watch::channel(false);
            let st = Arc::new(StreamPollerState {
                lapi_base_url: lapi_base_url.clone(),
                api_key: Arc::clone(&api_key),
                key_file: key_file.clone(),
                http_timeout,
                update_interval: Duration::from_secs(cfg.update_interval_seconds.clamp(1, 86_400)),
                default_ttl: decision_ttl,
                update_max_failure: cfg.update_max_failure,
                client: stream_client,
                store: RwLock::new(StreamDecisionStore::default()),
                startup_done: AtomicBool::new(false),
                first_poll_tx,
                first_poll_rx,
                consecutive_failures: AtomicU64::new(0),
                started: AtomicBool::new(false),
                pending_stop_rx: Mutex::new(Some(stop_rx)),
            });
            st.ensure_started();
            (Some(st), Some(stop_tx))
        } else {
            (None, None)
        };

        Ok(Some(Self {
            source_config: cfg.clone(),
            mode,
            lapi_enabled,
            lapi_base_url,
            api_key,
            key_file,
            watched_file_hashes,
            decision_ttl,
            http_timeout,
            update_max_failure: cfg.update_max_failure,
            consecutive_lapi_failures: AtomicU64::new(0),
            lapi_backoff_until: Mutex::new(None),
            lapi_probe_in_flight: AtomicBool::new(false),
            lapi_cache: ShardedLapiCache::new(),
            inflight_lapi: Mutex::new(HashMap::new()),
            lapi_inflight_sem: tokio::sync::Semaphore::new(MAX_LAPI_INFLIGHT),
            stream_state,
            stream_stop_tx,
            custom_client,
            ban_status,
            ban_body,
            ban_is_html,
            captcha,
            appsec_enabled,
            appsec_url,
            appsec_failure_block: cfg.crowdsec_appsec_failure_block,
            appsec_unreachable_block: cfg.crowdsec_appsec_unreachable_block,
            appsec_body_limit: cfg.crowdsec_appsec_body_limit,
            appsec_unreadable_body_block: cfg.crowdsec_appsec_unreadable_body_block,
            trusted_proxies,
            client_trusted_ips,
            warn_throttle: crate::util::LogThrottle::new(30),
        }))
    }

    /// Returns `true` when `cfg` matches this compiled instance (and all backing local files still
    /// hold the same content), allowing reloads to preserve LAPI caches, stream state, and counters.
    pub fn matches_config(&self, cfg: &CrowdSecConfig) -> bool {
        if &self.source_config != cfg {
            return false;
        }
        if let Some(ref path) = self.key_file {
            let Ok(disk_raw) = read_bounded_key_file(path) else {
                return false;
            };
            let current = self.api_key.read();
            if current.as_bytes() != disk_raw.trim().as_bytes() {
                return false;
            }
        }
        for (path, max_bytes, expected_hash) in &self.watched_file_hashes {
            let Ok(disk_bytes) = read_bounded_regular_file(path, "crowdsec file", *max_bytes)
            else {
                return false;
            };
            let disk_hash: [u8; 32] = Sha256::digest(&disk_bytes).into();
            if &disk_hash != expected_hash {
                return false;
            }
        }
        true
    }

    /// Re-read `crowdsecLapiKeyFile` from disk (off the async worker) when a key rotation is
    /// suspected (e.g. LAPI/AppSec returned 401/403). Returns `true` if the key changed.
    async fn try_reload_key_file(&self) -> bool {
        try_reload_key_file_shared(&self.key_file, &self.api_key).await
    }

    fn ban_response(&self) -> Response<ProxyBody> {
        let ct = if self.ban_is_html {
            HeaderValue::from_static("text/html; charset=utf-8")
        } else {
            HeaderValue::from_static("text/plain")
        };
        Response::builder()
            .status(self.ban_status)
            .header(CONTENT_TYPE, ct)
            .body(full_body(self.ban_body.clone()))
            .unwrap()
    }

    /// Resolve the real client IP for CrowdSec checks.
    /// When `forwardedHeadersTrustedIPs` is empty (edge mode), ALWAYS returns `peer_ip.to_canonical()`
    /// so clients can never spoof `X-Forwarded-For` to bypass IP bans or AppSec rules.
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, headers: &http::HeaderMap) -> IpAddr {
        let canonical_peer = peer_ip.to_canonical();
        if self.trusted_proxies.is_trusted(canonical_peer) {
            self.trusted_proxies
                .resolve_client_ip(canonical_peer, headers)
                .to_canonical()
        } else {
            canonical_peer
        }
    }

    /// Execute client IP whitelist, LAPI/stream decision (ban + captcha), and AppSec WAF inspection.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute(
        &self,
        parts: &http::request::Parts,
        incoming_body: IncomingReqBody,
        peer_ip: IpAddr,
        req_host: &str,
        is_tls: bool,
        client: &UpstreamClient,
        max_body_bytes: usize,
        body_read_deadline: tokio::time::Instant,
        read_idle_timeout: Duration,
    ) -> CrowdSecOutcome {
        let client_ip = self.resolve_client_ip(peer_ip, &parts.headers);

        // 0. Client IP whitelist bypasses LAPI ban, captcha, and AppSec.
        if self.client_trusted_ips.is_trusted(client_ip) {
            return CrowdSecOutcome::Allow(incoming_body);
        }

        let lapi_client = self.custom_client.as_ref().unwrap_or(client);

        // 1. LAPI / Stream decision check
        if self.lapi_enabled {
            let action = if self.mode == CrowdSecMode::Stream {
                self.check_stream(client_ip, body_read_deadline).await
            } else {
                self.check_lapi(client_ip, lapi_client, body_read_deadline)
                    .await
            };

            match action {
                DecisionAction::Allow => {}
                DecisionAction::Ban => {
                    return CrowdSecOutcome::Block(self.ban_response());
                }
                DecisionAction::Captcha => {
                    let effective_tls = is_tls
                        || (self.trusted_proxies.is_trusted(peer_ip.to_canonical())
                            && parts
                                .headers
                                .get_all("x-forwarded-proto")
                                .iter()
                                .next_back()
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.rsplit(',').next())
                                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https")));
                    match self
                        .handle_captcha(
                            parts,
                            incoming_body,
                            client_ip,
                            effective_tls,
                            client,
                            body_read_deadline,
                        )
                        .await
                    {
                        CaptchaOutcome::Verified(body) => {
                            // Proceed to AppSec if enabled!
                            if !self.appsec_enabled {
                                return CrowdSecOutcome::Allow(body);
                            }
                            return self
                                .check_appsec(
                                    parts,
                                    body,
                                    client_ip,
                                    req_host,
                                    lapi_client,
                                    max_body_bytes,
                                    body_read_deadline,
                                    read_idle_timeout,
                                )
                                .await;
                        }
                        CaptchaOutcome::Respond(resp) => {
                            return CrowdSecOutcome::Block(resp);
                        }
                    }
                }
            }
        }

        // 2. AppSec WAF inspection
        if !self.appsec_enabled {
            return CrowdSecOutcome::Allow(incoming_body);
        }

        self.check_appsec(
            parts,
            incoming_body,
            client_ip,
            req_host,
            lapi_client,
            max_body_bytes,
            body_read_deadline,
            read_idle_timeout,
        )
        .await
    }

    #[inline]
    fn remaining_lapi_budget(&self, deadline: tokio::time::Instant) -> Option<Duration> {
        let rem = deadline.checked_duration_since(tokio::time::Instant::now())?;
        if rem.is_zero() {
            return None;
        }
        Some(rem.min(self.http_timeout))
    }

    async fn check_stream(
        &self,
        client_ip: IpAddr,
        deadline: tokio::time::Instant,
    ) -> DecisionAction {
        let Some(ref st) = self.stream_state else {
            return DecisionAction::Ban;
        };
        st.ensure_started();

        // Wait once for the initial `startup=true` poll if it is still in-flight at boot.
        if !*st.first_poll_rx.borrow() {
            let mut rx = st.first_poll_rx.clone();
            if let Some(budget) = self.remaining_lapi_budget(deadline) {
                let _ = tokio::time::timeout(budget, rx.wait_for(|&done| done)).await;
            }
            if !*st.first_poll_rx.borrow() && self.update_max_failure == 0 {
                return DecisionAction::Ban;
            }
        }

        if st.failure_policy_blocks() {
            return DecisionAction::Ban;
        }

        let store = st.store.read();
        store.lookup(client_ip, Instant::now())
    }

    async fn handle_captcha(
        &self,
        parts: &http::request::Parts,
        incoming_body: IncomingReqBody,
        client_ip: IpAddr,
        is_tls: bool,
        client: &UpstreamClient,
        deadline: tokio::time::Instant,
    ) -> CaptchaOutcome {
        let Some(ref captcha) = self.captcha else {
            // Fail closed when LAPI returns a captcha decision without captcha configured.
            return CaptchaOutcome::Respond(self.ban_response());
        };

        if captcha.verify_cookie(client_ip, &parts.headers) {
            return CaptchaOutcome::Verified(incoming_body);
        }

        let redirect_path = sanitize_captcha_redirect(&parts.uri);

        if parts.method == Method::POST && is_form_urlencoded(&parts.headers) {
            if let Ok(form_bytes) =
                read_bounded_incoming_form(incoming_body, MAX_CAPTCHA_FORM_BYTES, deadline).await
            {
                let params = parse_form_urlencoded(&form_bytes);
                let field = captcha.provider.form_field();
                if let Some((_, token)) = params
                    .iter()
                    .find(|(k, v)| k == field && !v.trim().is_empty())
                {
                    if self
                        .verify_captcha_token(captcha, token.trim(), client_ip, client, deadline)
                        .await
                    {
                        let expires_unix =
                            current_unix_secs().saturating_add(captcha.grace_period_secs);
                        let cookie_val = captcha.sign_cookie_value(client_ip, expires_unix);
                        let secure_attr = if is_tls { "; Secure" } else { "" };
                        let set_cookie = format!(
                            "{CAPTCHA_COOKIE_NAME}={cookie_val}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure_attr}",
                            captcha.grace_period_secs
                        );
                        let mut builder = Response::builder()
                            .status(StatusCode::FOUND)
                            .header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                        if let Ok(loc) = HeaderValue::from_str(&redirect_path) {
                            builder = builder.header(LOCATION, loc);
                        } else {
                            builder = builder.header(LOCATION, HeaderValue::from_static("/"));
                        }
                        if let Ok(sc) = HeaderValue::from_str(&set_cookie) {
                            builder = builder.header(SET_COOKIE, sc);
                        }
                        let resp = builder.body(full_body(Bytes::new())).unwrap();
                        return CaptchaOutcome::Respond(resp);
                    }
                }
            }
        }

        let html = captcha.render_html(&redirect_path);
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            )
            .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
            .body(full_body(Bytes::from(html)))
            .unwrap();
        CaptchaOutcome::Respond(resp)
    }

    async fn verify_captcha_token(
        &self,
        captcha: &CompiledCaptcha,
        token: &str,
        client_ip: IpAddr,
        client: &UpstreamClient,
        deadline: tokio::time::Instant,
    ) -> bool {
        let Ok(uri) = captcha.verify_url.parse::<http::Uri>() else {
            return false;
        };
        let payload = format!(
            "secret={}&response={}&remoteip={}",
            form_urlencode(&captcha.secret_key),
            form_urlencode(token),
            form_urlencode(&client_ip.to_canonical().to_string()),
        );
        let body_bytes = Bytes::from(payload);
        let body_len = body_bytes.len();
        let mut req = Request::new(UpstreamBody::full(body_bytes));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = uri;
        req.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        req.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(body_len));
        req.headers_mut().insert(
            USER_AGENT,
            HeaderValue::from_static("axle-crowdsec-bouncer/1.0"),
        );

        let Some(budget) = self.remaining_lapi_budget(deadline) else {
            return false;
        };
        let resp = match tokio::time::timeout(budget, client.request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                warn!(error = %e, provider = captcha.provider.name(), "CrowdSec captcha verification request failed");
                return false;
            }
            Err(_) => {
                warn!(
                    provider = captcha.provider.name(),
                    "CrowdSec captcha verification timed out"
                );
                return false;
            }
        };

        if !resp.status().is_success() {
            return false;
        }
        let Some(body_budget) = self.remaining_lapi_budget(deadline) else {
            return false;
        };
        let Ok(Ok(raw)) = tokio::time::timeout(
            body_budget,
            read_limited_resp_body(resp.into_body(), MAX_CAPTCHA_VERIFY_RESP_BYTES),
        )
        .await
        else {
            return false;
        };

        #[derive(Deserialize)]
        struct VerifyResp {
            #[serde(default)]
            success: bool,
        }
        serde_json::from_slice::<VerifyResp>(&raw).is_ok_and(|v| v.success)
    }

    /// Query LAPI `/v1/decisions?ip=<ip>` (used in `live` and `none` modes).
    async fn check_lapi(
        &self,
        client_ip: IpAddr,
        client: &UpstreamClient,
        deadline: tokio::time::Instant,
    ) -> DecisionAction {
        let use_cache = !self.decision_ttl.is_zero();

        if use_cache {
            let now = Instant::now();
            if let Some(action) = self.lapi_cache.get(&client_ip, now) {
                return action;
            }
        }

        // Fast short-circuit during active LAPI outage backoff (before touching inflight or probe state).
        if let Some(until) = *self.lapi_backoff_until.lock() {
            if Instant::now() < until {
                return self.current_failure_action();
            }
        }

        // Single-flight deduplication per IP when caching is active (watch channel prevents lost wakeups).
        // Followers join any existing leader BEFORE acquiring the half-open probe slot.
        let _inflight_guard = if use_cache {
            loop {
                let maybe_rx = {
                    let mut inflight = self.inflight_lapi.lock();
                    if let Some(existing_rx) = inflight.get(&client_ip) {
                        Some(existing_rx.clone())
                    } else if inflight.len() >= MAX_LAPI_INFLIGHT {
                        drop(inflight);
                        return self.unverified_failure_action();
                    } else {
                        let (tx, rx) = watch::channel(false);
                        inflight.insert(client_ip, rx);
                        drop(inflight);
                        break Some(InflightGuard {
                            map: &self.inflight_lapi,
                            ip: client_ip,
                            tx,
                        });
                    }
                };
                if let Some(mut rx) = maybe_rx {
                    let Some(wait_budget) = self.remaining_lapi_budget(deadline) else {
                        return self.unverified_failure_action();
                    };
                    let _ = tokio::time::timeout(wait_budget, rx.wait_for(|&done| done)).await;
                    let cached = {
                        let now = Instant::now();
                        self.lapi_cache.get(&client_ip, now)
                    };
                    if let Some(action) = cached {
                        return action;
                    }
                    // If the leader failed and activated backoff, honor policy immediately.
                    if let Some(until) = *self.lapi_backoff_until.lock() {
                        if Instant::now() < until {
                            return self.current_failure_action();
                        }
                    }
                    if self.remaining_lapi_budget(deadline).is_none() {
                        return self.unverified_failure_action();
                    }
                }
            }
        } else {
            None
        };

        // Enforce global outbound LAPI concurrency cap across ALL modes (including `none`).
        let Ok(_lapi_sem_permit) = self.lapi_inflight_sem.try_acquire() else {
            return self.unverified_failure_action();
        };

        // Once the backoff window elapses, allow only a single half-open leader probe at a time.
        let _probe_guard = {
            let backoff_opt = *self.lapi_backoff_until.lock();
            if let Some(until) = backoff_opt {
                if Instant::now() < until {
                    return self.current_failure_action();
                }
                if self
                    .lapi_probe_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return self.current_failure_action();
                }
                Some(ProbeGuard(&self.lapi_probe_in_flight))
            } else {
                None
            }
        };

        let uri_str = format!(
            "{}/v1/decisions?ip={}",
            self.lapi_base_url,
            percent_encode_ip(client_ip)
        );
        let Ok(uri) = uri_str.parse::<http::Uri>() else {
            return self.handle_lapi_failure("invalid CrowdSec LAPI URI");
        };

        let mut retried_key = false;
        let resp = loop {
            let api_key = self.api_key.read().clone();
            let mut req = Request::new(UpstreamBody::empty());
            *req.method_mut() = Method::GET;
            *req.uri_mut() = uri.clone();
            req.headers_mut()
                .insert(HeaderName::from_static("x-api-key"), api_key);
            req.headers_mut().insert(
                USER_AGENT,
                HeaderValue::from_static("axle-crowdsec-bouncer/1.0"),
            );

            let Some(req_budget) = self.remaining_lapi_budget(deadline) else {
                // Local endpoint deadline already elapsed before contacting LAPI: do not poison
                // the shared global LAPI outage backoff for all other uncached clients.
                return self.unverified_failure_action();
            };
            let resp = match tokio::time::timeout(req_budget, client.request(req)).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    debug!(ip = %client_ip, error = %e, "CrowdSec LAPI request error");
                    return self.handle_lapi_failure("CrowdSec LAPI transport error");
                }
                Err(_) => {
                    debug!(ip = %client_ip, "CrowdSec LAPI request timed out");
                    if req_budget < self.http_timeout {
                        // Truncated by caller's shorter route deadline rather than LAPI timeout.
                        return self.unverified_failure_action();
                    }
                    return self.handle_lapi_failure("CrowdSec LAPI timeout");
                }
            };

            if matches!(
                resp.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ) && !retried_key
                && self.try_reload_key_file().await
            {
                retried_key = true;
                continue;
            }
            break resp;
        };

        if resp.status() != StatusCode::OK {
            debug!(
                ip = %client_ip,
                status = resp.status().as_u16(),
                "CrowdSec LAPI returned non-200 status"
            );
            return self.handle_lapi_failure("CrowdSec LAPI non-200 status");
        }

        let Some(body_budget) = self.remaining_lapi_budget(deadline) else {
            return self.unverified_failure_action();
        };
        let body_bytes = match tokio::time::timeout(
            body_budget,
            read_limited_resp_body(resp.into_body(), MAX_LAPI_RESP_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Err(_) if body_budget < self.http_timeout => {
                return self.unverified_failure_action();
            }
            _ => return self.handle_lapi_failure("failed to read CrowdSec LAPI body"),
        };

        let action = match parse_lapi_decisions(&body_bytes) {
            Ok(a) => a,
            Err(e) => {
                debug!(ip = %client_ip, error = %e, "failed to parse CrowdSec LAPI response");
                return self.handle_lapi_failure("invalid CrowdSec LAPI JSON");
            }
        };

        self.consecutive_lapi_failures.store(0, Ordering::Relaxed);
        *self.lapi_backoff_until.lock() = None;

        if use_cache {
            if let Some(expires_at) = Instant::now().checked_add(self.decision_ttl) {
                self.lapi_cache.insert(
                    client_ip,
                    CachedDecision { action, expires_at },
                    MAX_LAPI_CACHE_ENTRIES,
                );
            }
        }
        action
    }

    fn current_failure_action(&self) -> DecisionAction {
        if self.update_max_failure < 0 {
            return DecisionAction::Allow;
        }
        let fails = self.consecutive_lapi_failures.load(Ordering::Relaxed);
        if (fails as i64) <= self.update_max_failure {
            DecisionAction::Allow
        } else {
            DecisionAction::Ban
        }
    }

    /// Evaluate failure policy for an unverified request (e.g. follower deadline exhaustion or
    /// saturated inflight table) BEFORE the leader has incremented `consecutive_lapi_failures`.
    /// Ensures `updateMaxFailure: 0` strictly fails closed.
    fn unverified_failure_action(&self) -> DecisionAction {
        if self.update_max_failure < 0 {
            return DecisionAction::Allow;
        }
        let fails = self.consecutive_lapi_failures.load(Ordering::Relaxed);
        if (fails.saturating_add(1) as i64) <= self.update_max_failure {
            DecisionAction::Allow
        } else {
            DecisionAction::Ban
        }
    }

    fn handle_lapi_failure(&self, reason: &str) -> DecisionAction {
        let fails = self
            .consecutive_lapi_failures
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        // Exponential backoff: 1s, 2s, 4s, 8s, capped at MAX_LAPI_BACKOFF_SECS (10s).
        let shift = (fails.saturating_sub(1)).min(4) as u32;
        let backoff_secs = (1u64 << shift).min(MAX_LAPI_BACKOFF_SECS);
        *self.lapi_backoff_until.lock() = Some(Instant::now() + Duration::from_secs(backoff_secs));

        if self.update_max_failure < 0 {
            if let Some(suppressed) = self.warn_throttle.should_log() {
                warn!(
                    reason,
                    consecutive_failures = fails,
                    backoff_secs,
                    suppressed,
                    "CrowdSec LAPI failure (fail-open)"
                );
            }
            DecisionAction::Allow
        } else if (fails as i64) > self.update_max_failure {
            if let Some(suppressed) = self.warn_throttle.should_log() {
                warn!(
                    reason,
                    consecutive_failures = fails,
                    update_max_failure = self.update_max_failure,
                    backoff_secs,
                    suppressed,
                    "CrowdSec LAPI failure exceeded threshold (failing closed)"
                );
            }
            DecisionAction::Ban
        } else {
            if let Some(suppressed) = self.warn_throttle.should_log() {
                warn!(
                    reason,
                    consecutive_failures = fails,
                    update_max_failure = self.update_max_failure,
                    backoff_secs,
                    suppressed,
                    "CrowdSec LAPI failure within tolerance (allowing)"
                );
            }
            DecisionAction::Allow
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn check_appsec(
        &self,
        parts: &http::request::Parts,
        incoming_body: IncomingReqBody,
        client_ip: IpAddr,
        req_host: &str,
        client: &UpstreamClient,
        max_body_bytes: usize,
        body_read_deadline: tokio::time::Instant,
        read_idle_timeout: Duration,
    ) -> CrowdSecOutcome {
        let declared_cl = parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        // Enforce endpoint max_body_bytes pre-flight before buffering anything for AppSec.
        if let Some(cl) = declared_cl {
            if cl > max_body_bytes as u64 {
                return CrowdSecOutcome::Block(payload_too_large_response());
            }
        }

        let effective_limit = self.appsec_body_limit.min(max_body_bytes);

        let (inspect_bytes, returned_body): (Bytes, IncomingReqBody) = if incoming_body
            .is_end_stream()
            || (declared_cl == Some(0) && matches!(incoming_body, IncomingReqBody::Buffered(_)))
        {
            (Bytes::new(), incoming_body)
        } else {
            match read_incoming_for_appsec(
                incoming_body,
                effective_limit,
                max_body_bytes,
                body_read_deadline,
                read_idle_timeout,
            )
            .await
            {
                AppSecReadResult::Complete(buf) => {
                    // Reject requests whose actual body length mismatches a declared Content-Length.
                    if let Some(cl) = declared_cl {
                        if buf.len() as u64 != cl {
                            return CrowdSecOutcome::Block(bad_request_response(
                                "request body length does not match Content-Length",
                            ));
                        }
                    }
                    (buf.clone(), IncomingReqBody::Buffered(buf))
                }
                AppSecReadResult::ExceedsEndpointMax => {
                    return CrowdSecOutcome::Block(payload_too_large_response());
                }
                AppSecReadResult::ExceedsAppSecLimit {
                    inspect_prefix,
                    rest,
                } => {
                    if self.appsec_unreadable_body_block {
                        return CrowdSecOutcome::Block(self.ban_response());
                    }
                    (inspect_prefix, rest)
                }
                AppSecReadResult::ClientAborted => {
                    debug!(
                        ip = %client_ip,
                        "client disconnected while reading request body for CrowdSec AppSec"
                    );
                    return CrowdSecOutcome::Block(client_closed_request_response(parts.version));
                }
                AppSecReadResult::Timeout => {
                    debug!(
                        ip = %client_ip,
                        "request body read timed out for CrowdSec AppSec"
                    );
                    return CrowdSecOutcome::Block(request_timeout_response(
                        parts.version,
                        "request body read timed out",
                    ));
                }
                AppSecReadResult::ReadError(reason) => {
                    debug!(ip = %client_ip, reason, "failed reading request body for CrowdSec AppSec");
                    if self.appsec_unreadable_body_block {
                        return CrowdSecOutcome::Block(self.ban_response());
                    }
                    return CrowdSecOutcome::Block(bad_request_response("unreadable request body"));
                }
            }
        };

        let Ok(appsec_uri) = self.appsec_url.parse::<http::Uri>() else {
            return if self.appsec_failure_block {
                CrowdSecOutcome::Block(self.ban_response())
            } else {
                CrowdSecOutcome::Allow(returned_body)
            };
        };

        let orig_uri = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or_else(|| parts.uri.path());

        let mut retried_key = false;
        let resp_res = loop {
            let api_key = self.api_key.read().clone();
            let body_len = inspect_bytes.len();
            let req_body = if body_len > 0 {
                UpstreamBody::full(inspect_bytes.clone())
            } else {
                UpstreamBody::empty()
            };

            let mut req = Request::new(req_body);
            *req.method_mut() = Method::POST;
            *req.uri_mut() = appsec_uri.clone();

            // Inject authoritative CrowdSec AppSec control headers FIRST via `try_insert` so
            // they are never displaced or panic even if the client sent thousands of headers.
            let hdrs = req.headers_mut();
            let _ = hdrs.try_insert(
                HeaderName::from_static("x-crowdsec-appsec-api-key"),
                api_key,
            );
            if let Ok(v) = HeaderValue::from_str(&client_ip.to_string()) {
                let _ = hdrs.try_insert(HeaderName::from_static("x-crowdsec-appsec-ip"), v);
            }
            if let Ok(v) = HeaderValue::from_str(orig_uri) {
                let _ = hdrs.try_insert(HeaderName::from_static("x-crowdsec-appsec-uri"), v);
            }
            if !req_host.is_empty() {
                if let Ok(v) = HeaderValue::from_str(req_host) {
                    let _ = hdrs.try_insert(HeaderName::from_static("x-crowdsec-appsec-host"), v);
                }
            }
            if let Ok(v) = HeaderValue::from_str(parts.method.as_str()) {
                let _ = hdrs.try_insert(HeaderName::from_static("x-crowdsec-appsec-verb"), v);
            }
            if let Some(ua) = parts.headers.get(USER_AGENT) {
                let _ = hdrs.try_insert(
                    HeaderName::from_static("x-crowdsec-appsec-user-agent"),
                    ua.clone(),
                );
            }
            let _ = hdrs.try_insert(
                HeaderName::from_static("x-crowdsec-appsec-http-version"),
                HeaderValue::from_static(http_version_code(parts.version)),
            );
            if body_len > 0 {
                let _ = hdrs.try_insert(CONTENT_LENGTH, HeaderValue::from(body_len));
            }

            // Forward original request headers, excluding hop-by-hop, Host, Content-Length, and
            // any client-supplied `X-Crowdsec-Appsec-*` headers (anti-spoofing).
            for (name, val) in &parts.headers {
                let s = name.as_str();
                if *name == HOST
                    || *name == CONTENT_LENGTH
                    || is_hop_by_hop_header(s)
                    || s.starts_with("x-crowdsec-appsec-")
                {
                    continue;
                }
                if hdrs.try_append(name.clone(), val.clone()).is_err() {
                    break;
                }
            }

            let Some(appsec_budget) = self.remaining_lapi_budget(body_read_deadline) else {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        ip = %client_ip,
                        unreachable_block = self.appsec_unreachable_block,
                        suppressed,
                        "CrowdSec AppSec skipped: request deadline exceeded"
                    );
                }
                return if self.appsec_unreachable_block {
                    CrowdSecOutcome::Block(self.ban_response())
                } else {
                    CrowdSecOutcome::Allow(returned_body)
                };
            };
            let res = tokio::time::timeout(appsec_budget, client.request(req)).await;
            if let Ok(Ok(ref r)) = res {
                if r.status() == StatusCode::UNAUTHORIZED
                    && !retried_key
                    && self.try_reload_key_file().await
                {
                    retried_key = true;
                    continue;
                }
            }
            break res;
        };

        match resp_res {
            Ok(Ok(resp)) => {
                let status = resp.status();
                if status == StatusCode::OK {
                    CrowdSecOutcome::Allow(returned_body)
                } else if status == StatusCode::FORBIDDEN {
                    debug!(ip = %client_ip, host = req_host, uri = orig_uri, "CrowdSec AppSec blocked request");
                    CrowdSecOutcome::Block(self.ban_response())
                } else {
                    if let Some(suppressed) = self.warn_throttle.should_log() {
                        warn!(
                            ip = %client_ip,
                            status = status.as_u16(),
                            failure_block = self.appsec_failure_block,
                            suppressed,
                            "CrowdSec AppSec returned unexpected status"
                        );
                    }
                    if self.appsec_failure_block {
                        CrowdSecOutcome::Block(self.ban_response())
                    } else {
                        CrowdSecOutcome::Allow(returned_body)
                    }
                }
            }
            Ok(Err(e)) => {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        ip = %client_ip,
                        error = %e,
                        unreachable_block = self.appsec_unreachable_block,
                        suppressed,
                        "CrowdSec AppSec unreachable"
                    );
                }
                if self.appsec_unreachable_block {
                    CrowdSecOutcome::Block(self.ban_response())
                } else {
                    CrowdSecOutcome::Allow(returned_body)
                }
            }
            Err(_) => {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        ip = %client_ip,
                        unreachable_block = self.appsec_unreachable_block,
                        suppressed,
                        "CrowdSec AppSec request timed out"
                    );
                }
                if self.appsec_unreachable_block {
                    CrowdSecOutcome::Block(self.ban_response())
                } else {
                    CrowdSecOutcome::Allow(returned_body)
                }
            }
        }
    }
}

enum CaptchaOutcome {
    Verified(IncomingReqBody),
    Respond(Response<ProxyBody>),
}

enum AppSecReadResult {
    Complete(Bytes),
    ExceedsEndpointMax,
    ExceedsAppSecLimit {
        inspect_prefix: Bytes,
        rest: IncomingReqBody,
    },
    ClientAborted,
    Timeout,
    ReadError(&'static str),
}

fn parse_lapi_decisions(bytes: &[u8]) -> Result<DecisionAction, serde_json::Error> {
    let trimmed = bytes.trim_ascii();
    if trimmed.is_empty() || trimmed == b"null" || trimmed == b"[]" {
        return Ok(DecisionAction::Allow);
    }
    let decisions: Vec<LapiDecision> = serde_json::from_slice(trimmed)?;
    let mut action = DecisionAction::Allow;
    for d in &decisions {
        if let Some(parsed) = parse_decision_action(&d.decision_type) {
            action = action.merge(parsed);
        } else if !d.decision_type.is_empty() {
            warn!(
                remediation = %d.decision_type,
                "CrowdSec LAPI returned unsupported remediation; ignoring"
            );
        }
    }
    Ok(action)
}

/// Panic-free Go `time.Duration` parser (e.g. `"3h59m59.5s"`, `"15m"`, `"-1m"`).
/// Returns `None` for negative, empty, or invalid durations.
fn parse_go_duration(raw: &str) -> Option<Duration> {
    let d = crate::config::duration::parse_go_duration(raw)?;
    let max_d = Duration::from_secs(MAX_DECISION_SECONDS);
    Some(if d > max_d { max_d } else { d })
}

#[inline]
fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

fn html_escape(s: &str) -> String {
    crate::util::html_escape(s)
}

fn sanitize_captcha_redirect(uri: &http::Uri) -> String {
    let raw = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());
    if !raw.starts_with('/')
        || raw.starts_with("//")
        || raw.starts_with("/\\")
        || raw.len() > 2048
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        "/".to_string()
    } else {
        raw.to_string()
    }
}

fn is_form_urlencoded(headers: &http::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .map(str::trim)
                .is_some_and(|mime| mime.eq_ignore_ascii_case("application/x-www-form-urlencoded"))
        })
}

fn form_urlencode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn form_urldecode(raw: &[u8]) -> String {
    crate::util::form_urldecode(raw)
}

fn remove_from_range_map<K: Eq + std::hash::Hash, V>(
    ranges: &mut BTreeMap<u8, HashMap<K, SmallVec<[V; 1]>>>,
    prefix: u8,
    net: K,
    total_entries: &mut usize,
    remove_from: impl FnOnce(&mut SmallVec<[V; 1]>, &mut usize),
) {
    let mut remove_bucket = false;
    if let Some(bucket) = ranges.get_mut(&prefix) {
        let mut empty = false;
        if let Some(list) = bucket.get_mut(&net) {
            remove_from(list, total_entries);
            empty = list.is_empty();
        }
        if empty {
            bucket.remove(&net);
        }
        remove_bucket = bucket.is_empty();
    }
    if remove_bucket {
        ranges.remove(&prefix);
    }
}

fn parse_form_urlencoded(body: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in body.split(|&b| b == b'&').take(128) {
        if pair.is_empty() {
            continue;
        }
        if let Some(eq) = pair.iter().position(|&b| b == b'=') {
            out.push((form_urldecode(&pair[..eq]), form_urldecode(&pair[eq + 1..])));
        } else {
            out.push((form_urldecode(pair), String::new()));
        }
    }
    out
}

fn append_bounded_frame(
    out: &mut Vec<u8>,
    frame: hyper::body::Frame<Bytes>,
    max_bytes: usize,
) -> Result<(), &'static str> {
    if let Ok(data) = frame.into_data() {
        if out.len().saturating_add(data.len()) > max_bytes {
            return Err("form body too large");
        }
        out.extend_from_slice(&data);
    }
    Ok(())
}

async fn read_incoming_with_prefix(
    prefix: &[u8],
    mut inc: hyper::body::Incoming,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, &'static str> {
    if prefix.len() > max_bytes {
        return Err("form body too large");
    }
    let mut out = prefix.to_vec();
    let fut = async move {
        while let Some(frame_res) = inc.frame().await {
            let frame = frame_res.map_err(|_| "stream error")?;
            append_bounded_frame(&mut out, frame, max_bytes)?;
        }
        Ok(out)
    };
    tokio::time::timeout_at(deadline, fut)
        .await
        .map_err(|_| "timeout")?
}

async fn read_channel_with_prefix(
    prefix: &[u8],
    mut rx: crate::proxy::l7::passthrough::BodyFrameRx,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, &'static str> {
    if prefix.len() > max_bytes {
        return Err("form body too large");
    }
    let mut out = prefix.to_vec();
    let fut = async move {
        while let Some(frame_res) = rx.recv().await {
            let frame = frame_res.map_err(|_| "stream error")?;
            append_bounded_frame(&mut out, frame, max_bytes)?;
        }
        Ok(out)
    };
    tokio::time::timeout_at(deadline, fut)
        .await
        .map_err(|_| "timeout")?
}

async fn read_bounded_incoming_form(
    body: IncomingReqBody,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, &'static str> {
    match body {
        IncomingReqBody::Buffered(b) => {
            if b.len() > max_bytes {
                Err("form body too large")
            } else {
                Ok(b.to_vec())
            }
        }
        IncomingReqBody::Incoming(inc) => {
            read_incoming_with_prefix(&[], inc, max_bytes, deadline).await
        }
        IncomingReqBody::PrefixedStream(boxed) => {
            let (prefix, inc) = *boxed;
            read_incoming_with_prefix(&prefix, inc, max_bytes, deadline).await
        }
        IncomingReqBody::Channel(rx) => {
            read_channel_with_prefix(&[], rx, max_bytes, deadline).await
        }
        IncomingReqBody::PrefixedChannel(boxed) => {
            let (prefix, rx) = *boxed;
            read_channel_with_prefix(&prefix, rx, max_bytes, deadline).await
        }
    }
}

async fn read_limited_resp_body(
    mut body: hyper::body::Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| "stream error")?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err("response too large");
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

async fn read_incoming_for_appsec(
    body: IncomingReqBody,
    effective_limit: usize,
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
    read_idle_timeout: Duration,
) -> AppSecReadResult {
    match body {
        IncomingReqBody::Buffered(b) => {
            if b.len() > max_body_bytes {
                AppSecReadResult::ExceedsEndpointMax
            } else if b.len() > effective_limit {
                AppSecReadResult::ExceedsAppSecLimit {
                    inspect_prefix: b.slice(..effective_limit),
                    rest: IncomingReqBody::Buffered(b),
                }
            } else {
                AppSecReadResult::Complete(b)
            }
        }
        IncomingReqBody::Incoming(inc) => {
            read_stream_for_appsec(
                Vec::new(),
                inc,
                effective_limit,
                max_body_bytes,
                deadline,
                read_idle_timeout,
            )
            .await
        }
        IncomingReqBody::PrefixedStream(boxed) => {
            let (prefix, inc) = *boxed;
            if prefix.len() > max_body_bytes {
                return AppSecReadResult::ExceedsEndpointMax;
            }
            if prefix.len() > effective_limit {
                let inspect_prefix = prefix.slice(..effective_limit);
                return AppSecReadResult::ExceedsAppSecLimit {
                    inspect_prefix,
                    rest: IncomingReqBody::PrefixedStream(Box::new((prefix, inc))),
                };
            }
            read_stream_for_appsec(
                prefix.to_vec(),
                inc,
                effective_limit,
                max_body_bytes,
                deadline,
                read_idle_timeout,
            )
            .await
        }
        IncomingReqBody::Channel(rx) => {
            read_channel_for_appsec(
                Vec::new(),
                rx,
                effective_limit,
                max_body_bytes,
                deadline,
                read_idle_timeout,
            )
            .await
        }
        IncomingReqBody::PrefixedChannel(boxed) => {
            let (prefix, rx) = *boxed;
            if prefix.len() > max_body_bytes {
                return AppSecReadResult::ExceedsEndpointMax;
            }
            if prefix.len() > effective_limit {
                let inspect_prefix = prefix.slice(..effective_limit);
                return AppSecReadResult::ExceedsAppSecLimit {
                    inspect_prefix,
                    rest: IncomingReqBody::PrefixedChannel(Box::new((prefix, rx))),
                };
            }
            read_channel_for_appsec(
                prefix.to_vec(),
                rx,
                effective_limit,
                max_body_bytes,
                deadline,
                read_idle_timeout,
            )
            .await
        }
    }
}

#[inline]
fn next_appsec_wait_deadline(
    idle_deadline: &mut Option<tokio::time::Instant>,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
    read_idle_timeout: Duration,
) -> tokio::time::Instant {
    *idle_deadline.get_or_insert_with(|| {
        if read_idle_timeout.is_zero() {
            deadline
        } else {
            crate::proxy::l7::upstream::deadline_after(now, read_idle_timeout).min(deadline)
        }
    })
}

async fn read_stream_for_appsec(
    mut out: Vec<u8>,
    mut inc: hyper::body::Incoming,
    effective_limit: usize,
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
    read_idle_timeout: Duration,
) -> AppSecReadResult {
    let mut idle_deadline: Option<tokio::time::Instant> = None;
    loop {
        let next_frame = {
            let frame_fut = inc.frame();
            tokio::pin!(frame_fut);
            let immediate = std::future::poll_fn(|cx| match frame_fut.as_mut().poll(cx) {
                std::task::Poll::Ready(v) => std::task::Poll::Ready(Some(v)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;
            match immediate {
                Some(v) => v,
                None => {
                    let now = tokio::time::Instant::now();
                    if deadline <= now {
                        return AppSecReadResult::Timeout;
                    }
                    let wait_until = next_appsec_wait_deadline(
                        &mut idle_deadline,
                        now,
                        deadline,
                        read_idle_timeout,
                    );
                    if wait_until <= now {
                        return AppSecReadResult::Timeout;
                    }
                    match tokio::time::timeout_at(wait_until, frame_fut).await {
                        Ok(v) => v,
                        Err(_) => return AppSecReadResult::Timeout,
                    }
                }
            }
        };
        let Some(frame_res) = next_frame else {
            return AppSecReadResult::Complete(Bytes::from(out));
        };
        let frame = match frame_res {
            Ok(f) => f,
            Err(e) => {
                if is_hyper_client_disconnect(&e) {
                    return AppSecReadResult::ClientAborted;
                }
                return AppSecReadResult::ReadError("stream error");
            }
        };
        if let Ok(data) = frame.into_data() {
            if data.is_empty() {
                let now = tokio::time::Instant::now();
                let _ =
                    next_appsec_wait_deadline(&mut idle_deadline, now, deadline, read_idle_timeout);
                continue;
            }
            idle_deadline = None;
            let next_len = out.len().saturating_add(data.len());
            if next_len > max_body_bytes {
                return AppSecReadResult::ExceedsEndpointMax;
            }
            out.extend_from_slice(&data);
            if out.len() > effective_limit {
                let full_prefix = Bytes::from(out);
                let inspect_prefix = full_prefix.slice(..effective_limit);
                return AppSecReadResult::ExceedsAppSecLimit {
                    inspect_prefix,
                    rest: IncomingReqBody::PrefixedStream(Box::new((full_prefix, inc))),
                };
            }
        }
    }
}

async fn read_channel_for_appsec(
    mut out: Vec<u8>,
    mut rx: tokio::sync::mpsc::Receiver<Result<hyper::body::Frame<Bytes>, String>>,
    effective_limit: usize,
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
    read_idle_timeout: Duration,
) -> AppSecReadResult {
    let mut idle_deadline: Option<tokio::time::Instant> = None;
    loop {
        let next_frame = {
            let recv_fut = rx.recv();
            tokio::pin!(recv_fut);
            let immediate = std::future::poll_fn(|cx| match recv_fut.as_mut().poll(cx) {
                std::task::Poll::Ready(v) => std::task::Poll::Ready(Some(v)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;
            match immediate {
                Some(v) => v,
                None => {
                    let now = tokio::time::Instant::now();
                    if deadline <= now {
                        return AppSecReadResult::Timeout;
                    }
                    let wait_until = next_appsec_wait_deadline(
                        &mut idle_deadline,
                        now,
                        deadline,
                        read_idle_timeout,
                    );
                    if wait_until <= now {
                        return AppSecReadResult::Timeout;
                    }
                    match tokio::time::timeout_at(wait_until, recv_fut).await {
                        Ok(v) => v,
                        Err(_) => return AppSecReadResult::Timeout,
                    }
                }
            }
        };
        let Some(frame_res) = next_frame else {
            return AppSecReadResult::Complete(Bytes::from(out));
        };
        let frame = match frame_res {
            Ok(f) => f,
            Err(msg) => return classify_channel_stream_error(&msg),
        };
        if let Ok(data) = frame.into_data() {
            if data.is_empty() {
                let now = tokio::time::Instant::now();
                let _ =
                    next_appsec_wait_deadline(&mut idle_deadline, now, deadline, read_idle_timeout);
                continue;
            }
            idle_deadline = None;
            let next_len = out.len().saturating_add(data.len());
            if next_len > max_body_bytes {
                return AppSecReadResult::ExceedsEndpointMax;
            }
            out.extend_from_slice(&data);
            if out.len() > effective_limit {
                let full_prefix = Bytes::from(out);
                let inspect_prefix = full_prefix.slice(..effective_limit);
                return AppSecReadResult::ExceedsAppSecLimit {
                    inspect_prefix,
                    rest: IncomingReqBody::PrefixedChannel(Box::new((full_prefix, rx))),
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_lapi_decisions_handles_null_empty_ban_and_captcha_precedence() {
        assert_eq!(
            parse_lapi_decisions(b"null").unwrap(),
            DecisionAction::Allow
        );
        assert_eq!(parse_lapi_decisions(b"[]").unwrap(), DecisionAction::Allow);
        assert_eq!(parse_lapi_decisions(b"").unwrap(), DecisionAction::Allow);
        assert_eq!(
            parse_lapi_decisions(br#"[{"id":1,"type":"captcha"}]"#).unwrap(),
            DecisionAction::Captcha
        );
        assert_eq!(
            parse_lapi_decisions(br#"[{"id":2,"type":"ban"}]"#).unwrap(),
            DecisionAction::Ban
        );
        // `ban` always takes precedence over `captcha`
        assert_eq!(
            parse_lapi_decisions(br#"[{"id":1,"type":"captcha"},{"id":2,"type":"BAN"}]"#).unwrap(),
            DecisionAction::Ban
        );
    }

    #[test]
    fn parse_go_duration_handles_compound_fractional_and_negative() {
        assert_eq!(
            parse_go_duration("3h59m59s"),
            Some(Duration::from_secs(3 * 3600 + 59 * 60 + 59))
        );
        assert_eq!(
            parse_go_duration("15m30.5s"),
            Some(Duration::new(930, 500_000_000))
        );
        assert_eq!(parse_go_duration("250ms"), Some(Duration::from_millis(250)));
        assert_eq!(parse_go_duration("-1h"), None);
        assert_eq!(parse_go_duration(""), None);
        assert_eq!(parse_go_duration("invalid"), None);
    }

    #[test]
    fn stream_decision_store_handles_exact_ip_and_cidr_deltas_and_precedence() {
        let mut store = StreamDecisionStore::default();
        let now = Instant::now();
        let default_ttl = Duration::from_secs(60);

        store.apply_delta(
            StreamResponse {
                deleted: None,
                new: Some(vec![
                    StreamDecision {
                        id: 1,
                        decision_type: "ban".into(),
                        scope: "Ip".into(),
                        value: "203.0.113.10".into(),
                        duration: "1h".into(),
                    },
                    StreamDecision {
                        id: 2,
                        decision_type: "captcha".into(),
                        scope: "Range".into(),
                        value: "198.51.100.0/24".into(),
                        duration: "30m".into(),
                    },
                    StreamDecision {
                        id: 3,
                        decision_type: "ban".into(),
                        scope: "Range".into(),
                        value: "2001:db8:cafe::/48".into(),
                        duration: "1h".into(),
                    },
                    // IPv4-mapped IPv6 range canonicalizes to IPv4 CIDR
                    StreamDecision {
                        id: 4,
                        decision_type: "ban".into(),
                        scope: "Range".into(),
                        value: "::ffff:192.0.2.0/120".into(),
                        duration: "1h".into(),
                    },
                ]),
            },
            true,
            now,
            default_ttl,
        );

        assert_eq!(
            store.lookup("203.0.113.10".parse().unwrap(), now),
            DecisionAction::Ban
        );
        assert_eq!(
            store.lookup("::ffff:203.0.113.10".parse().unwrap(), now),
            DecisionAction::Ban
        );
        assert_eq!(
            store.lookup("198.51.100.42".parse().unwrap(), now),
            DecisionAction::Captcha
        );
        assert_eq!(
            store.lookup("2001:db8:cafe::99".parse().unwrap(), now),
            DecisionAction::Ban
        );
        assert_eq!(
            store.lookup("192.0.2.55".parse().unwrap(), now),
            DecisionAction::Ban
        );
        assert_eq!(
            store.lookup("198.51.101.1".parse().unwrap(), now),
            DecisionAction::Allow
        );

        // Delta delete removes exact IP ban and adds a specific ban inside the captcha CIDR
        store.apply_delta(
            StreamResponse {
                deleted: Some(vec![StreamDecision {
                    id: 1,
                    decision_type: "ban".into(),
                    scope: "Ip".into(),
                    value: "203.0.113.10".into(),
                    duration: "-1s".into(),
                }]),
                new: Some(vec![StreamDecision {
                    id: 5,
                    decision_type: "ban".into(),
                    scope: "Ip".into(),
                    value: "198.51.100.42".into(),
                    duration: "10m".into(),
                }]),
            },
            false,
            now,
            default_ttl,
        );

        assert_eq!(
            store.lookup("203.0.113.10".parse().unwrap(), now),
            DecisionAction::Allow
        );
        // Ban takes precedence over the surrounding /24 captcha range!
        assert_eq!(
            store.lookup("198.51.100.42".parse().unwrap(), now),
            DecisionAction::Ban
        );
        assert_eq!(
            store.lookup("198.51.100.43".parse().unwrap(), now),
            DecisionAction::Captcha
        );
    }

    #[test]
    fn stream_decision_store_stale_id_delete_preserves_active_and_overlapping_decisions() {
        let mut store = StreamDecisionStore::default();
        let now = Instant::now();
        let default_ttl = Duration::from_secs(60);

        store.apply_delta(
            StreamResponse {
                deleted: None,
                new: Some(vec![
                    StreamDecision {
                        id: 1,
                        decision_type: "ban".into(),
                        scope: "Ip".into(),
                        value: "203.0.113.50".into(),
                        duration: "1h".into(),
                    },
                    StreamDecision {
                        id: 2,
                        decision_type: "captcha".into(),
                        scope: "Ip".into(),
                        value: "203.0.113.50".into(),
                        duration: "1h".into(),
                    },
                    StreamDecision {
                        id: 10,
                        decision_type: "ban".into(),
                        scope: "Range".into(),
                        value: "198.51.100.0/24".into(),
                        duration: "1h".into(),
                    },
                ]),
            },
            true,
            now,
            default_ttl,
        );

        // (a) Deleting stale/unknown non-zero IDs (both with matching decision_type and empty
        // decision_type) must NEVER remove unrelated active decisions on the same IP or CIDR!
        store.apply_delta(
            StreamResponse {
                deleted: Some(vec![
                    StreamDecision {
                        id: 999,
                        decision_type: "ban".into(),
                        scope: "Ip".into(),
                        value: "203.0.113.50".into(),
                        duration: "-1s".into(),
                    },
                    StreamDecision {
                        id: 998,
                        decision_type: "".into(),
                        scope: "Ip".into(),
                        value: "203.0.113.50".into(),
                        duration: "-1s".into(),
                    },
                    StreamDecision {
                        id: 997,
                        decision_type: "ban".into(),
                        scope: "Range".into(),
                        value: "198.51.100.0/24".into(),
                        duration: "-1s".into(),
                    },
                    StreamDecision {
                        id: 996,
                        decision_type: "".into(),
                        scope: "Range".into(),
                        value: "198.51.100.0/24".into(),
                        duration: "-1s".into(),
                    },
                ]),
                new: None,
            },
            false,
            now,
            default_ttl,
        );

        assert_eq!(
            store.lookup("203.0.113.50".parse().unwrap(), now),
            DecisionAction::Ban,
            "stale non-zero ID delete must not erase active IP ban"
        );
        assert_eq!(
            store.lookup("198.51.100.7".parse().unwrap(), now),
            DecisionAction::Ban,
            "stale non-zero ID delete must not erase active CIDR ban"
        );

        // (b) Deleting id: 1 (ban) on 203.0.113.50 keeps overlapping id: 2 (captcha) active!
        store.apply_delta(
            StreamResponse {
                deleted: Some(vec![StreamDecision {
                    id: 1,
                    decision_type: "ban".into(),
                    scope: "Ip".into(),
                    value: "203.0.113.50".into(),
                    duration: "-1s".into(),
                }]),
                new: None,
            },
            false,
            now,
            default_ttl,
        );
        assert_eq!(
            store.lookup("203.0.113.50".parse().unwrap(), now),
            DecisionAction::Captcha,
            "deleting id:1 must keep overlapping id:2 active"
        );
    }

    #[test]
    fn captcha_cookie_binds_ip_and_expiry_with_hmac() {
        let mut key_bytes = [0u8; 32];
        aws_lc_rs::rand::fill(&mut key_bytes).unwrap();
        let captcha = CompiledCaptcha {
            provider: CaptchaProvider::Turnstile,
            site_key: "site-key".into(),
            secret_key: "secret-key".into(),
            grace_period_secs: 600,
            verify_url: CaptchaProvider::Turnstile.default_verify_url().into(),
            custom_html: None,
            hmac_key: hmac::Key::new(hmac::HMAC_SHA256, &key_bytes),
        };

        let ip_a: IpAddr = "203.0.113.5".parse().unwrap();
        let ip_b: IpAddr = "203.0.113.6".parse().unwrap();
        let future = current_unix_secs() + 300;
        let past = current_unix_secs().saturating_sub(10);

        let valid_cookie = captcha.sign_cookie_value(ip_a, future);
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(
            COOKIE,
            HeaderValue::from_str(&format!("{CAPTCHA_COOKIE_NAME}={valid_cookie}")).unwrap(),
        );
        assert!(captcha.verify_cookie(ip_a, &hdrs));
        // Wrong IP rejected
        assert!(!captcha.verify_cookie(ip_b, &hdrs));

        // Tampered signature rejected
        let tampered = format!("{valid_cookie}x");
        hdrs.insert(
            COOKIE,
            HeaderValue::from_str(&format!("{CAPTCHA_COOKIE_NAME}={tampered}")).unwrap(),
        );
        assert!(!captcha.verify_cookie(ip_a, &hdrs));

        // Expired cookie rejected
        let expired = captcha.sign_cookie_value(ip_a, past);
        hdrs.insert(
            COOKIE,
            HeaderValue::from_str(&format!("{CAPTCHA_COOKIE_NAME}={expired}")).unwrap(),
        );
        assert!(!captcha.verify_cookie(ip_a, &hdrs));
    }

    #[test]
    fn sanitize_captcha_redirect_blocks_open_redirect_and_crlf() {
        assert_eq!(
            sanitize_captcha_redirect(&"/app/page?a=1".parse().unwrap()),
            "/app/page?a=1"
        );
        assert_eq!(
            sanitize_captcha_redirect(&"//evil.example.com/phish".parse().unwrap()),
            "/"
        );
        assert_eq!(
            sanitize_captcha_redirect(&"https://evil.example.com/".parse().unwrap()),
            "/"
        );
    }

    #[test]
    fn crowdsec_mode_semantics_match_traefik_plugin() {
        // `none` means LAPI enabled with 0 TTL (query every request, no cache)
        let none_cfg = CrowdSecConfig {
            crowdsec_mode: "none".into(),
            crowdsec_lapi_host: "127.0.0.1:8080".into(),
            crowdsec_lapi_key: "super-secret-lapi-token".into(),
            ..Default::default()
        };
        let compiled = CompiledCrowdSec::compile(&none_cfg).unwrap().unwrap();
        assert!(compiled.lapi_enabled);
        assert!(compiled.decision_ttl.is_zero());
        assert!(compiled.api_key.read().is_sensitive());

        // `alone` fails closed at compile time
        let alone_cfg = CrowdSecConfig {
            crowdsec_mode: "alone".into(),
            crowdsec_lapi_key: "super-secret-lapi-token".into(),
            ..Default::default()
        };
        assert!(CompiledCrowdSec::compile(&alone_cfg).is_err());

        // `appsec` disables LAPI and requires AppSec
        let appsec_cfg = CrowdSecConfig {
            crowdsec_mode: "appsec".into(),
            crowdsec_lapi_key: "super-secret-lapi-token".into(),
            crowdsec_appsec_enabled: true,
            crowdsec_appsec_host: "127.0.0.1:7422".into(),
            ..Default::default()
        };
        let compiled_appsec = CompiledCrowdSec::compile(&appsec_cfg).unwrap().unwrap();
        assert!(!compiled_appsec.lapi_enabled);
        assert!(compiled_appsec.appsec_enabled);

        // `Debug` redacts secrets
        let dbg = format!("{none_cfg:?}");
        assert!(!dbg.contains("super-secret-lapi-token"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn client_ip_ignores_xff_when_trusted_ips_empty() {
        let cfg = CrowdSecConfig {
            crowdsec_lapi_host: "127.0.0.1:8080".into(),
            crowdsec_lapi_key: "secret".into(),
            forwarded_headers_trusted_ips: vec![],
            ..Default::default()
        };
        let cs = CompiledCrowdSec::compile(&cfg).unwrap().unwrap();
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(cs.resolve_client_ip(peer, &hdrs), peer);
    }

    #[test]
    fn client_ip_honors_xff_when_peer_trusted() {
        let cfg = CrowdSecConfig {
            crowdsec_lapi_host: "127.0.0.1:8080".into(),
            crowdsec_lapi_key: "secret".into(),
            forwarded_headers_trusted_ips: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        let cs = CompiledCrowdSec::compile(&cfg).unwrap().unwrap();
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        let peer: IpAddr = "10.1.2.3".parse().unwrap();
        assert_eq!(
            cs.resolve_client_ip(peer, &hdrs),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn expired_local_deadline_does_not_poison_global_lapi_backoff() {
        let cfg = CrowdSecConfig {
            crowdsec_mode: "live".into(),
            crowdsec_lapi_host: "127.0.0.1:9".into(),
            crowdsec_lapi_key: "secret".into(),
            update_max_failure: 0,
            ..Default::default()
        };
        let cs = CompiledCrowdSec::compile(&cfg).unwrap().unwrap();
        let client = crate::proxy::l7::client::build_upstream_client(
            &crate::config::ServerConfig::default(),
        );
        let expired_deadline = tokio::time::Instant::now() - Duration::from_secs(1);
        let action = cs
            .check_lapi("203.0.113.50".parse().unwrap(), &client, expired_deadline)
            .await;
        // Fail-closed local action (Ban) without poisoning shared global outage backoff.
        assert!(matches!(action, DecisionAction::Ban));
        assert_eq!(cs.consecutive_lapi_failures.load(Ordering::Acquire), 0);
        assert!(
            cs.lapi_backoff_until.lock().is_none(),
            "local request deadline expiry must not set global lapi_backoff_until"
        );
    }

    #[test]
    fn classify_channel_stream_error_distinguishes_timeout_abort_and_framing() {
        assert!(matches!(
            classify_channel_stream_error("HTTP/3 request body read timed out"),
            AppSecReadResult::Timeout
        ));
        assert!(matches!(
            classify_channel_stream_error("HTTP/3 request trailers read timed out"),
            AppSecReadResult::Timeout
        ));
        assert!(matches!(
            classify_channel_stream_error("stream reset by peer"),
            AppSecReadResult::ClientAborted
        ));
        assert!(matches!(
            classify_channel_stream_error("QUIC connection lost"),
            AppSecReadResult::ClientAborted
        ));
        assert!(matches!(
            classify_channel_stream_error("HTTP/3 request body shorter than Content-Length"),
            AppSecReadResult::ReadError(_)
        ));
        assert!(matches!(
            classify_channel_stream_error("H3_MESSAGE_ERROR"),
            AppSecReadResult::ReadError(_)
        ));
    }

    #[tokio::test]
    async fn appsec_channel_client_abort_and_read_idle_timeout_do_not_ban() {
        let cfg = CrowdSecConfig {
            crowdsec_mode: "appsec".into(),
            crowdsec_lapi_key: "secret".into(),
            crowdsec_appsec_enabled: true,
            crowdsec_appsec_host: "127.0.0.1:9".into(),
            crowdsec_appsec_body_limit: 1024 * 1024,
            crowdsec_appsec_unreadable_body_block: true,
            ..Default::default()
        };
        let cs = CompiledCrowdSec::compile(&cfg).unwrap().unwrap();
        let client = crate::proxy::l7::client::build_upstream_client(
            &crate::config::ServerConfig::default(),
        );
        let peer: IpAddr = "203.0.113.20".parse().unwrap();
        let (parts, ()) = Request::builder()
            .method(Method::POST)
            .uri("/v1/messages")
            .header(HOST, "api.example.com")
            .body(())
            .unwrap()
            .into_parts();
        let long_deadline = tokio::time::Instant::now() + Duration::from_secs(30);

        // 1. Client stream abort -> 499 (never 403 ban, even with unreadableBodyBlock: true)
        let (tx_abort, rx_abort) = tokio::sync::mpsc::channel(4);
        tx_abort
            .send(Err("stream reset by peer".to_string()))
            .await
            .unwrap();
        let out_abort = cs
            .execute(
                &parts,
                IncomingReqBody::Channel(rx_abort),
                peer,
                "api.example.com",
                true,
                &client,
                1024 * 1024,
                long_deadline,
                Duration::from_secs(5),
            )
            .await;
        match out_abort {
            CrowdSecOutcome::Block(resp) => assert_eq!(resp.status().as_u16(), 499),
            CrowdSecOutcome::Allow(_) => panic!("expected 499 block on client abort"),
        }

        // 2. Stalled upload -> 408 Request Timeout after read_idle_timeout (~150ms), not 30s or 403
        let (tx_stall, rx_stall) = tokio::sync::mpsc::channel(4);
        tx_stall
            .send(Ok(hyper::body::Frame::data(Bytes::from_static(b"partial"))))
            .await
            .unwrap();
        let started = Instant::now();
        let out_stall = cs
            .execute(
                &parts,
                IncomingReqBody::Channel(rx_stall),
                peer,
                "api.example.com",
                true,
                &client,
                1024 * 1024,
                long_deadline,
                Duration::from_millis(150),
            )
            .await;
        drop(tx_stall);
        match out_stall {
            CrowdSecOutcome::Block(resp) => assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT),
            CrowdSecOutcome::Allow(_) => panic!("expected 408 timeout on stalled body"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "expected read_idle_timeout (~150ms), elapsed={:?}",
            started.elapsed()
        );

        // 3. Empty DATA frame spam must NOT reset read_idle_timeout
        let (tx_empty, rx_empty) = tokio::sync::mpsc::channel(4);
        let spammer = tokio::spawn(async move {
            for _ in 0..30 {
                if tx_empty
                    .send(Ok(hyper::body::Frame::data(Bytes::new())))
                    .await
                    .is_err()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        });
        let started_empty = Instant::now();
        let out_empty = cs
            .execute(
                &parts,
                IncomingReqBody::Channel(rx_empty),
                peer,
                "api.example.com",
                true,
                &client,
                1024 * 1024,
                long_deadline,
                Duration::from_millis(180),
            )
            .await;
        spammer.abort();
        match out_empty {
            CrowdSecOutcome::Block(resp) => assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT),
            CrowdSecOutcome::Allow(_) => panic!("expected 408 timeout on empty-frame spam"),
        }
        assert!(
            started_empty.elapsed() < Duration::from_secs(2),
            "empty frames must not extend read_idle_timeout, elapsed={:?}",
            started_empty.elapsed()
        );

        // 4. Malformed framing error still honors crowdsecAppsecUnreadableBodyBlock: true -> 403 ban
        let (tx_bad, rx_bad) = tokio::sync::mpsc::channel(4);
        tx_bad
            .send(Err(
                "HTTP/3 request body shorter than Content-Length".to_string()
            ))
            .await
            .unwrap();
        let out_bad = cs
            .execute(
                &parts,
                IncomingReqBody::Channel(rx_bad),
                peer,
                "api.example.com",
                true,
                &client,
                1024 * 1024,
                long_deadline,
                Duration::from_secs(5),
            )
            .await;
        match out_bad {
            CrowdSecOutcome::Block(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
            CrowdSecOutcome::Allow(_) => panic!("expected 403 ban on malformed framing"),
        }
    }
}
