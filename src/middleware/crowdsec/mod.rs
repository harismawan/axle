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

mod appsec;
mod captcha;
mod stream;

use appsec::*;
use captcha::*;
use stream::*;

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

/// Borrowed per-request metadata passed to `CompiledCrowdSec::execute` and AppSec inspection.
#[derive(Clone, Copy)]
pub struct CrowdSecRequestCtx<'a> {
    pub parts: &'a http::request::Parts,
    pub req_host: &'a str,
    pub is_tls: bool,
    pub max_body_bytes: usize,
    pub body_read_deadline: tokio::time::Instant,
    pub read_idle_timeout: Duration,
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
        let safe_lapi = crate::config::redact_configured_url(&self.crowdsec_lapi_host);
        let safe_appsec = crate::config::redact_configured_url(&self.crowdsec_appsec_host);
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

pub enum CrowdSecOutcome {
    /// Request allowed by LAPI and AppSec; returns the (possibly buffered/prefixed) body intact.
    Allow(IncomingReqBody),
    /// Request blocked by LAPI ban, captcha challenge/redirect, LAPI fail-closed, AppSec WAF rule,
    /// or body limit/read error.
    Block(Response<ProxyBody>),
}

/// Contents of a key file, cleared when dropped.
pub(crate) struct KeyFileContents(crate::util::ZeroizingBytes);

impl KeyFileContents {
    /// The key without surrounding whitespace.
    fn key(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default().trim()
    }
}

/// Safely read a CrowdSec API key file from disk (capped at `MAX_KEY_FILE_BYTES`).
pub(crate) fn read_bounded_key_file(path: &Path) -> Result<KeyFileContents, String> {
    let buf = crate::util::read_bounded_regular_file(
        path,
        "crowdsecLapiKeyFile",
        MAX_KEY_FILE_BYTES,
        true,
    )
    .map(crate::util::ZeroizingBytes::new)
    .map_err(|e| e.to_string())?;
    if std::str::from_utf8(&buf).is_err() {
        return Err(format!(
            "crowdsecLapiKeyFile '{}' is not valid UTF-8",
            path.display()
        ));
    }
    Ok(KeyFileContents(buf))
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

fn parse_decision_action(raw: &str) -> Option<DecisionAction> {
    if raw.eq_ignore_ascii_case("ban") {
        Some(DecisionAction::Ban)
    } else if raw.eq_ignore_ascii_case("captcha") {
        Some(DecisionAction::Captcha)
    } else {
        None
    }
}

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
    let trimmed = raw.key();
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
        let inline_key = cfg.crowdsec_lapi_key.trim();
        let key_file = (inline_key.is_empty() && !key_file_path.is_empty())
            .then(|| PathBuf::from(key_file_path));
        let file_contents = key_file.as_deref().map(read_bounded_key_file).transpose()?;
        let raw_key = file_contents
            .as_ref()
            .map_or(inline_key, KeyFileContents::key);

        if raw_key.is_empty() {
            return Err(
                "crowdsec middleware requires crowdsecLapiKey or crowdsecLapiKeyFile".into(),
            );
        }
        let api_key = Arc::new(RwLock::new(make_sensitive_api_key(raw_key)?));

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
            let safe_url = crate::config::redact_configured_url(&url);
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
            let safe_url = crate::config::redact_configured_url(&url);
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
            let raw = crate::util::read_bounded_regular_file(
                &p,
                "banHTMLFilePath",
                MAX_TEMPLATE_FILE_BYTES,
                true,
            )
            .map_err(|e| e.to_string())?;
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
                let safe_u = crate::config::redact_configured_url(&u);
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
                let raw = crate::util::read_bounded_regular_file(
                    &p,
                    "captchaHTMLFilePath",
                    MAX_TEMPLATE_FILE_BYTES,
                    true,
                )
                .map_err(|e| e.to_string())?;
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
            crate::util::zeroize_bytes(&mut key_bytes);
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
                let raw = crate::util::read_bounded_regular_file(
                    &p,
                    "crowdsecLapiTLSCertificateAuthorityFile",
                    MAX_CA_FILE_BYTES,
                    true,
                )
                .map_err(|e| e.to_string())?;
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
            if current.as_bytes() != disk_raw.key().as_bytes() {
                return false;
            }
        }
        for (path, max_bytes, expected_hash) in &self.watched_file_hashes {
            let Ok(disk_bytes) =
                crate::util::read_bounded_regular_file(path, "crowdsec file", *max_bytes, true)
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
        self.trusted_proxies.resolve_client_ip(peer_ip, headers)
    }

    /// Execute client IP whitelist, LAPI/stream decision (ban + captcha), and AppSec WAF inspection.
    pub async fn execute(
        &self,
        ctx: &CrowdSecRequestCtx<'_>,
        incoming_body: IncomingReqBody,
        peer_ip: IpAddr,
        client: &UpstreamClient,
    ) -> CrowdSecOutcome {
        let CrowdSecRequestCtx {
            parts,
            req_host: _,
            is_tls,
            max_body_bytes: _,
            body_read_deadline,
            read_idle_timeout: _,
        } = *ctx;
        let client_ip = self.resolve_client_ip(peer_ip, &parts.headers);

        if self.client_trusted_ips.is_trusted(client_ip) {
            return CrowdSecOutcome::Allow(incoming_body);
        }

        let lapi_client = self.custom_client.as_ref().unwrap_or(client);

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
                            if !self.appsec_enabled {
                                return CrowdSecOutcome::Allow(body);
                            }
                            return self.check_appsec(ctx, body, client_ip, lapi_client).await;
                        }
                        CaptchaOutcome::Respond(resp) => {
                            return CrowdSecOutcome::Block(resp);
                        }
                    }
                }
            }
        }

        if !self.appsec_enabled {
            return CrowdSecOutcome::Allow(incoming_body);
        }

        self.check_appsec(ctx, incoming_body, client_ip, lapi_client)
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

        let now = tokio::time::Instant::now();
        if deadline <= now {
            // Local endpoint deadline already elapsed before contacting LAPI: do not poison
            // the shared global LAPI outage backoff for all other uncached clients.
            return self.unverified_failure_action();
        }
        let lapi_deadline = crate::proxy::l7::upstream::deadline_after(now, self.http_timeout);
        let bounded_by_caller = deadline < lapi_deadline;
        let req_deadline = lapi_deadline.min(deadline);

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

            if req_deadline <= tokio::time::Instant::now() {
                return if bounded_by_caller {
                    self.unverified_failure_action()
                } else {
                    self.handle_lapi_failure("CrowdSec LAPI timeout")
                };
            }
            let resp = match tokio::time::timeout_at(req_deadline, client.request(req)).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    debug!(ip = %client_ip, error = %e, "CrowdSec LAPI request error");
                    return self.handle_lapi_failure("CrowdSec LAPI transport error");
                }
                Err(_) => {
                    debug!(ip = %client_ip, "CrowdSec LAPI request timed out");
                    if bounded_by_caller {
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

        let body_bytes = match tokio::time::timeout_at(
            req_deadline,
            crate::proxy::l7::aggregate::read_limited_body(resp.into_body(), MAX_LAPI_RESP_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Err(_) if bounded_by_caller => {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_file_changes_are_noticed() {
        let path = std::env::temp_dir().join(format!("axle_lapi_key_{}", std::process::id()));
        std::fs::write(&path, " first-key\n").unwrap();
        let cfg = CrowdSecConfig {
            enabled: true,
            crowdsec_lapi_host: "lapi:8080".into(),
            crowdsec_lapi_key_file: path.to_str().unwrap().into(),
            ..Default::default()
        };
        let compiled = CompiledCrowdSec::compile(&cfg).unwrap().unwrap();
        assert_eq!(compiled.api_key.read().as_bytes(), b"first-key");
        std::fs::write(&path, "first-key").unwrap();
        assert!(compiled.matches_config(&cfg), "only whitespace differs");
        for other in [&b"other-key"[..], b"first-key\xff", b""] {
            std::fs::write(&path, other).unwrap();
            assert!(!compiled.matches_config(&cfg));
        }
        assert!(CompiledCrowdSec::compile(&cfg).is_err(), "empty key");
        std::fs::remove_file(&path).unwrap();
        assert!(CompiledCrowdSec::compile(&cfg).is_err());
    }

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
        let base_ctx = CrowdSecRequestCtx {
            parts: &parts,
            req_host: "api.example.com",
            is_tls: true,
            max_body_bytes: 1024 * 1024,
            body_read_deadline: long_deadline,
            read_idle_timeout: Duration::from_secs(5),
        };
        let out_abort = cs
            .execute(&base_ctx, IncomingReqBody::Channel(rx_abort), peer, &client)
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
                &CrowdSecRequestCtx {
                    read_idle_timeout: Duration::from_millis(150),
                    ..base_ctx
                },
                IncomingReqBody::Channel(rx_stall),
                peer,
                &client,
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
                &CrowdSecRequestCtx {
                    read_idle_timeout: Duration::from_millis(180),
                    ..base_ctx
                },
                IncomingReqBody::Channel(rx_empty),
                peer,
                &client,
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
            .execute(&base_ctx, IncomingReqBody::Channel(rx_bad), peer, &client)
            .await;
        match out_bad {
            CrowdSecOutcome::Block(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
            CrowdSecOutcome::Allow(_) => panic!("expected 403 ban on malformed framing"),
        }
    }

    #[tokio::test]
    async fn lapi_enforces_single_combined_http_timeout_across_headers_and_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Server waits 150ms before sending headers, then stalls body for 5s.
        // With http_timeout = 350ms, combined header + body must abort in ~350ms (NOT 2x = 700ms).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                tokio::time::sleep(Duration::from_millis(150)).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n[")
                    .await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let cfg = CrowdSecConfig {
            enabled: true,
            crowdsec_mode: "live".to_string(),
            crowdsec_lapi_scheme: "http".to_string(),
            crowdsec_lapi_host: addr.to_string(),
            crowdsec_lapi_key: "test-key".to_string(),
            http_timeout_seconds: 1,
            update_max_failure: 0, // fail-closed on timeout
            ..Default::default()
        };
        let mut cs = CompiledCrowdSec::compile(&cfg)
            .expect("compile")
            .expect("enabled");
        cs.http_timeout = Duration::from_millis(350);

        let client = build_upstream_client(&ServerConfig::default());
        let started = Instant::now();
        let action = cs
            .check_lapi(
                "203.0.113.77".parse().unwrap(),
                &client,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await;
        let elapsed = started.elapsed();
        srv.abort();

        assert_eq!(action, DecisionAction::Ban, "fail-closed on LAPI timeout");
        assert!(
            elapsed < Duration::from_millis(600),
            "headers + body must share single 350ms http_timeout budget (not 2x 700ms), elapsed={elapsed:?}"
        );
    }
}
