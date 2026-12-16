//! Zero-dependency pure-Rust CrowdSec LAPI + AppSec WAF bouncer middleware for Pangolin DMZ.
//!
//! Parses the exact `http.middlewares.<name>.plugin.crowdsec` YAML/JSON schema used by
//! `crowdsec-bouncer-traefik-plugin` so existing `dynamic_config.yml` files work unmodified:
//!
//! - **LAPI decision check** (`GET /v1/decisions?ip=<ip>` with `X-Api-Key`):
//!   - Supports `live` (TTL cache), `stream` (TTL-cached live LAPI), `none` (query LAPI every
//!     request, no cache), and `appsec` (AppSec-only, no LAPI). `alone` (CAPI) fails closed.
//!   - Single-flight deduplication per IP, exponential failure backoff, and partial oldest-entry
//!     eviction (never thundering-herd `clear()`).
//!   - Supports fail-closed (`updateMaxFailure: 0`), bounded failure tolerance (`> 0`), and
//!     fail-open (`< 0`).
//!   - Automatically reloads `crowdsecLapiKeyFile` on `401`/`403` auth errors and supports
//!     cache/counter preservation across unrelated Pangolin config reloads.
//! - **AppSec WAF inspection** (`POST http://<crowdsecAppsecHost>/`):
//!   - Sends full CrowdSec AppSec protocol headers (`X-Crowdsec-Appsec-Ip`, `-Uri`, `-Host`,
//!     `-Verb`, `-Api-Key`, `-User-Agent`, `-Http-Version`) while stripping any client-supplied
//!     `X-Crowdsec-Appsec-*` headers to prevent spoofing.
//!   - Inspects streaming bodies (chunked HTTP/1.1, HTTP/2, HTTP/3) even when `Content-Length`
//!     is absent, buffering up to `min(crowdsecAppsecBodyLimit, endpoint.max_body_bytes)` and
//!     forwarding `prefix ++ rest` intact via prefixed streams when the body exceeds the AppSec
//!     limit (or blocking when `crowdsecAppsecUnreadableBodyBlock` is `true`).

use crate::middleware::trusted_proxy::TrustedProxies;
use crate::proxy::l7::client::{is_hop_by_hop_header, UpstreamBody, UpstreamClient};
use crate::proxy::l7::{full_body, IncomingReqBody, ProxyBody};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, CONTENT_LENGTH, CONTENT_TYPE, HOST, USER_AGENT};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{debug, warn};

const MAX_LAPI_CACHE_ENTRIES: usize = 65_536;
const MAX_LAPI_RESP_BYTES: usize = 256 * 1024;
const DEFAULT_APPSEC_BODY_LIMIT: usize = 10 * 1024 * 1024; // 10 MiB
const MAX_LAPI_BACKOFF_SECS: u64 = 10;

fn default_true() -> bool {
    true
}
fn default_mode() -> String {
    "live".to_string()
}
fn default_decision_seconds() -> u64 {
    15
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrowdSecConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_mode")]
    pub crowdsec_mode: String,
    #[serde(default = "default_decision_seconds")]
    pub default_decision_seconds: u64,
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
    #[serde(default)]
    pub crowdsec_appsec_enabled: bool,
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
    #[serde(default)]
    pub forwarded_headers_trusted_ips: Vec<String>,
    /// Capture unsupported Traefik plugin keys so compile() can emit clear operator warnings.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl Default for CrowdSecConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            crowdsec_mode: default_mode(),
            default_decision_seconds: default_decision_seconds(),
            http_timeout_seconds: default_http_timeout_seconds(),
            update_max_failure: default_update_max_failure(),
            crowdsec_lapi_scheme: default_lapi_scheme(),
            crowdsec_lapi_host: String::new(),
            crowdsec_lapi_key: String::new(),
            crowdsec_lapi_key_file: String::new(),
            crowdsec_appsec_enabled: false,
            crowdsec_appsec_host: String::new(),
            crowdsec_appsec_failure_block: false,
            crowdsec_appsec_unreachable_block: false,
            crowdsec_appsec_body_limit: default_appsec_body_limit(),
            crowdsec_appsec_unreadable_body_block: false,
            forwarded_headers_trusted_ips: Vec::new(),
            extra: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CachedDecision {
    banned: bool,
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
    /// Request blocked by LAPI ban, LAPI fail-closed, AppSec WAF rule, or body limit/read error.
    Block(Response<ProxyBody>),
}

/// Maximum size of a `crowdsecLapiKeyFile` read from disk (4 KiB).
pub(crate) const MAX_KEY_FILE_BYTES: u64 = 4096;
/// Maximum concurrent in-flight LAPI lookups per CrowdSec middleware instance.
const MAX_LAPI_INFLIGHT: usize = 1024;

/// Safely read a CrowdSec API key file from disk: opens with `O_NONBLOCK` on Unix so named pipes
/// (FIFOs) never hang `open(2)`, verifies it is a regular file (rejecting device nodes like
/// `/dev/zero` or FIFOs), and caps reads at `MAX_KEY_FILE_BYTES`.
pub(crate) fn read_bounded_key_file(path: &Path) -> Result<String, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| {
        format!(
            "failed to open crowdsecLapiKeyFile '{}': {e}",
            path.display()
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        format!(
            "failed to stat crowdsecLapiKeyFile '{}': {e}",
            path.display()
        )
    })?;
    if !meta.is_file() {
        return Err(format!(
            "crowdsecLapiKeyFile '{}' is not a regular file",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity((meta.len().min(MAX_KEY_FILE_BYTES)) as usize);
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            format!(
                "failed to read crowdsecLapiKeyFile '{}': {e}",
                path.display()
            )
        })?;
    if buf.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(format!(
            "crowdsecLapiKeyFile '{}' exceeds {MAX_KEY_FILE_BYTES} bytes limit",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        format!(
            "crowdsecLapiKeyFile '{}' is not valid UTF-8",
            path.display()
        )
    })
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

    fn get(&self, ip: &IpAddr, now: Instant) -> Option<bool> {
        self.entries
            .get(ip)
            .filter(|(e, _)| now < e.expires_at)
            .map(|(e, _)| !e.banned)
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

pub struct CompiledCrowdSec {
    source_config: CrowdSecConfig,
    lapi_enabled: bool,
    lapi_base_url: String,
    api_key: RwLock<HeaderValue>,
    key_file: Option<PathBuf>,
    decision_ttl: Duration,
    http_timeout: Duration,
    update_max_failure: i64,
    consecutive_lapi_failures: AtomicU64,
    lapi_backoff_until: Mutex<Option<Instant>>,
    lapi_probe_in_flight: AtomicBool,
    lapi_cache: Mutex<LapiDecisionCache>,
    inflight_lapi: Mutex<HashMap<IpAddr, watch::Receiver<bool>>>,
    /// Caps total concurrent outbound LAPI requests across ALL modes (including `crowdsecMode: "none"`).
    lapi_inflight_sem: tokio::sync::Semaphore,

    appsec_enabled: bool,
    appsec_url: String,
    appsec_failure_block: bool,
    appsec_unreachable_block: bool,
    appsec_body_limit: usize,
    appsec_unreadable_body_block: bool,

    trusted_proxies: TrustedProxies,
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

fn forbidden_response(reason: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"))
        .body(full_body(Bytes::from_static(reason.as_bytes())))
        .unwrap()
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
        let api_key = make_sensitive_api_key(&raw_key)?;

        const MAX_DECISION_SECONDS: u64 = 365 * 86_400;
        let mode_lower = cfg.crowdsec_mode.trim().to_ascii_lowercase();
        let (lapi_enabled, decision_ttl) = match mode_lower.as_str() {
            "live" => (
                true,
                Duration::from_secs(cfg.default_decision_seconds.clamp(1, MAX_DECISION_SECONDS)),
            ),
            "stream" => {
                warn!("CrowdSec stream mode requested; using TTL-cached live LAPI queries");
                (
                    true,
                    Duration::from_secs(
                        cfg.default_decision_seconds.clamp(1, MAX_DECISION_SECONDS),
                    ),
                )
            }
            // In `crowdsec-bouncer-traefik-plugin`, `none` means "no local cache: query LAPI
            // directly on every request". Never disable LAPI checks for `none`!
            "none" => (true, Duration::ZERO),
            "appsec" => {
                if !cfg.crowdsec_appsec_enabled {
                    return Err("crowdsecMode 'appsec' requires crowdsecAppsecEnabled: true".into());
                }
                (false, Duration::ZERO)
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
            let test_uri = format!("{url}/v1/decisions");
            let parsed = test_uri
                .parse::<http::Uri>()
                .map_err(|e| format!("invalid crowdsecLapiHost URI '{url}': {e}"))?;
            if parsed.authority().is_none() {
                return Err(format!(
                    "invalid crowdsecLapiHost URI '{url}': missing host"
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
            let url = format!("{}/", normalize_host_url("http", &cfg.crowdsec_appsec_host));
            let parsed = url
                .parse::<http::Uri>()
                .map_err(|e| format!("invalid crowdsecAppsecHost URI '{url}': {e}"))?;
            if parsed.authority().is_none() {
                return Err(format!(
                    "invalid crowdsecAppsecHost URI '{url}': missing host"
                ));
            }
            url
        } else {
            String::new()
        };

        let trusted_proxies = TrustedProxies::compile(&cfg.forwarded_headers_trusted_ips)
            .map_err(|e| format!("invalid crowdsec forwardedHeadersTrustedIPs: {e}"))?;

        Ok(Some(Self {
            source_config: cfg.clone(),
            lapi_enabled,
            lapi_base_url,
            api_key: RwLock::new(api_key),
            key_file,
            decision_ttl,
            http_timeout: Duration::from_secs(cfg.http_timeout_seconds.max(1)),
            update_max_failure: cfg.update_max_failure,
            consecutive_lapi_failures: AtomicU64::new(0),
            lapi_backoff_until: Mutex::new(None),
            lapi_probe_in_flight: AtomicBool::new(false),
            lapi_cache: Mutex::new(LapiDecisionCache::new()),
            inflight_lapi: Mutex::new(HashMap::new()),
            lapi_inflight_sem: tokio::sync::Semaphore::new(MAX_LAPI_INFLIGHT),
            appsec_enabled,
            appsec_url,
            appsec_failure_block: cfg.crowdsec_appsec_failure_block,
            appsec_unreachable_block: cfg.crowdsec_appsec_unreachable_block,
            appsec_body_limit: cfg.crowdsec_appsec_body_limit,
            appsec_unreadable_body_block: cfg.crowdsec_appsec_unreadable_body_block,
            trusted_proxies,
        }))
    }

    /// Returns `true` when `cfg` matches this compiled instance (and any backing `key_file` still
    /// holds the same key), allowing reloads to preserve LAPI caches and failure counters.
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
        true
    }

    /// Re-read `crowdsecLapiKeyFile` from disk (off the async worker) when a key rotation is
    /// suspected (e.g. LAPI/AppSec returned 401/403). Returns `true` if the key changed.
    async fn try_reload_key_file(&self) -> bool {
        let Some(path) = self.key_file.clone() else {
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
        let mut guard = self.api_key.write();
        if guard.as_bytes() == new_hv.as_bytes() {
            return false;
        }
        *guard = new_hv;
        warn!("reloaded rotated CrowdSec API key from crowdsecLapiKeyFile");
        true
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

    /// Execute LAPI ban check followed by optional AppSec WAF inspection.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute(
        &self,
        parts: &http::request::Parts,
        incoming_body: IncomingReqBody,
        peer_ip: IpAddr,
        req_host: &str,
        client: &UpstreamClient,
        max_body_bytes: usize,
        body_read_deadline: tokio::time::Instant,
    ) -> CrowdSecOutcome {
        let client_ip = self.resolve_client_ip(peer_ip, &parts.headers);

        // 1. LAPI IP decision check (cached for `defaultDecisionSeconds`, or uncached in `none` mode)
        if self.lapi_enabled && !self.check_lapi(client_ip, client, body_read_deadline).await {
            return CrowdSecOutcome::Block(forbidden_response("Forbidden"));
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
            client,
            max_body_bytes,
            body_read_deadline,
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

    /// Returns `true` if request is allowed, `false` if banned or fail-closed.
    async fn check_lapi(
        &self,
        client_ip: IpAddr,
        client: &UpstreamClient,
        deadline: tokio::time::Instant,
    ) -> bool {
        let use_cache = !self.decision_ttl.is_zero();

        if use_cache {
            let now = Instant::now();
            let cache = self.lapi_cache.lock();
            if let Some(allowed) = cache.get(&client_ip, now) {
                return allowed;
            }
        }

        // Fast short-circuit during active LAPI outage backoff (before touching inflight or probe state).
        if let Some(until) = *self.lapi_backoff_until.lock() {
            if Instant::now() < until {
                return self.current_failure_policy_allows();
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
                        return self.unverified_failure_allows();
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
                        return self.unverified_failure_allows();
                    };
                    let _ = tokio::time::timeout(wait_budget, rx.wait_for(|&done| done)).await;
                    let cached = {
                        let now = Instant::now();
                        let cache = self.lapi_cache.lock();
                        cache.get(&client_ip, now)
                    };
                    if let Some(allowed) = cached {
                        return allowed;
                    }
                    // If the leader failed and activated backoff, honor policy immediately.
                    if let Some(until) = *self.lapi_backoff_until.lock() {
                        if Instant::now() < until {
                            return self.current_failure_policy_allows();
                        }
                    }
                    if self.remaining_lapi_budget(deadline).is_none() {
                        return self.unverified_failure_allows();
                    }
                }
            }
        } else {
            None
        };

        // Enforce global outbound LAPI concurrency cap across ALL modes (including `none`).
        let Ok(_lapi_sem_permit) = self.lapi_inflight_sem.try_acquire() else {
            return self.unverified_failure_allows();
        };

        // Once the backoff window elapses, allow only a single half-open leader probe at a time.
        let _probe_guard = {
            let backoff_opt = *self.lapi_backoff_until.lock();
            if let Some(until) = backoff_opt {
                if Instant::now() < until {
                    return self.current_failure_policy_allows();
                }
                if self
                    .lapi_probe_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return self.current_failure_policy_allows();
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
                return self.handle_lapi_failure("CrowdSec LAPI request deadline exceeded");
            };
            let resp = match tokio::time::timeout(req_budget, client.request(req)).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    debug!(ip = %client_ip, error = %e, "CrowdSec LAPI request error");
                    return self.handle_lapi_failure("CrowdSec LAPI transport error");
                }
                Err(_) => {
                    debug!(ip = %client_ip, "CrowdSec LAPI request timed out");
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
            return self.handle_lapi_failure("CrowdSec LAPI body deadline exceeded");
        };
        let body_bytes = match tokio::time::timeout(
            body_budget,
            read_limited_resp_body(resp.into_body(), MAX_LAPI_RESP_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            _ => return self.handle_lapi_failure("failed to read CrowdSec LAPI body"),
        };

        let banned = match parse_lapi_decisions(&body_bytes) {
            Ok(b) => b,
            Err(e) => {
                debug!(ip = %client_ip, error = %e, "failed to parse CrowdSec LAPI response");
                return self.handle_lapi_failure("invalid CrowdSec LAPI JSON");
            }
        };

        self.consecutive_lapi_failures.store(0, Ordering::Relaxed);
        *self.lapi_backoff_until.lock() = None;

        if use_cache {
            if let Some(expires_at) = Instant::now().checked_add(self.decision_ttl) {
                let mut cache = self.lapi_cache.lock();
                cache.insert(
                    client_ip,
                    CachedDecision { banned, expires_at },
                    MAX_LAPI_CACHE_ENTRIES,
                );
            }
        }
        !banned
    }

    fn current_failure_policy_allows(&self) -> bool {
        if self.update_max_failure < 0 {
            return true;
        }
        let fails = self.consecutive_lapi_failures.load(Ordering::Relaxed);
        (fails as i64) <= self.update_max_failure
    }

    /// Evaluate failure policy for an unverified request (e.g. follower deadline exhaustion or
    /// saturated inflight table) BEFORE the leader has incremented `consecutive_lapi_failures`.
    /// Ensures `updateMaxFailure: 0` strictly fails closed.
    fn unverified_failure_allows(&self) -> bool {
        if self.update_max_failure < 0 {
            return true;
        }
        let fails = self.consecutive_lapi_failures.load(Ordering::Relaxed);
        (fails.saturating_add(1) as i64) <= self.update_max_failure
    }

    fn handle_lapi_failure(&self, reason: &str) -> bool {
        let fails = self
            .consecutive_lapi_failures
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        // Exponential backoff: 1s, 2s, 4s, 8s, capped at MAX_LAPI_BACKOFF_SECS (10s).
        let shift = (fails.saturating_sub(1)).min(4) as u32;
        let backoff_secs = (1u64 << shift).min(MAX_LAPI_BACKOFF_SECS);
        *self.lapi_backoff_until.lock() = Some(Instant::now() + Duration::from_secs(backoff_secs));

        if self.update_max_failure < 0 {
            warn!(
                reason,
                consecutive_failures = fails,
                backoff_secs,
                "CrowdSec LAPI failure (fail-open)"
            );
            true
        } else if (fails as i64) > self.update_max_failure {
            warn!(
                reason,
                consecutive_failures = fails,
                update_max_failure = self.update_max_failure,
                backoff_secs,
                "CrowdSec LAPI failure exceeded threshold (failing closed)"
            );
            false
        } else {
            warn!(
                reason,
                consecutive_failures = fails,
                update_max_failure = self.update_max_failure,
                backoff_secs,
                "CrowdSec LAPI failure within tolerance (allowing)"
            );
            true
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
                        return CrowdSecOutcome::Block(forbidden_response("Forbidden"));
                    }
                    (inspect_prefix, rest)
                }
                AppSecReadResult::ReadError(reason) => {
                    debug!(ip = %client_ip, reason, "failed reading request body for CrowdSec AppSec");
                    if self.appsec_unreadable_body_block {
                        return CrowdSecOutcome::Block(forbidden_response("Forbidden"));
                    }
                    return CrowdSecOutcome::Block(bad_request_response("unreadable request body"));
                }
            }
        };

        let Ok(appsec_uri) = self.appsec_url.parse::<http::Uri>() else {
            return if self.appsec_failure_block {
                CrowdSecOutcome::Block(forbidden_response("Forbidden"))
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
                warn!(
                    ip = %client_ip,
                    unreachable_block = self.appsec_unreachable_block,
                    "CrowdSec AppSec skipped: request deadline exceeded"
                );
                return if self.appsec_unreachable_block {
                    CrowdSecOutcome::Block(forbidden_response("Forbidden"))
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
                    CrowdSecOutcome::Block(forbidden_response("Forbidden"))
                } else {
                    warn!(
                        ip = %client_ip,
                        status = status.as_u16(),
                        failure_block = self.appsec_failure_block,
                        "CrowdSec AppSec returned unexpected status"
                    );
                    if self.appsec_failure_block {
                        CrowdSecOutcome::Block(forbidden_response("Forbidden"))
                    } else {
                        CrowdSecOutcome::Allow(returned_body)
                    }
                }
            }
            Ok(Err(e)) => {
                warn!(
                    ip = %client_ip,
                    error = %e,
                    unreachable_block = self.appsec_unreachable_block,
                    "CrowdSec AppSec unreachable"
                );
                if self.appsec_unreachable_block {
                    CrowdSecOutcome::Block(forbidden_response("Forbidden"))
                } else {
                    CrowdSecOutcome::Allow(returned_body)
                }
            }
            Err(_) => {
                warn!(
                    ip = %client_ip,
                    unreachable_block = self.appsec_unreachable_block,
                    "CrowdSec AppSec request timed out"
                );
                if self.appsec_unreachable_block {
                    CrowdSecOutcome::Block(forbidden_response("Forbidden"))
                } else {
                    CrowdSecOutcome::Allow(returned_body)
                }
            }
        }
    }
}

enum AppSecReadResult {
    Complete(Bytes),
    ExceedsEndpointMax,
    ExceedsAppSecLimit {
        inspect_prefix: Bytes,
        rest: IncomingReqBody,
    },
    ReadError(&'static str),
}

fn parse_lapi_decisions(bytes: &[u8]) -> Result<bool, serde_json::Error> {
    let trimmed = bytes.trim_ascii();
    if trimmed.is_empty() || trimmed == b"null" || trimmed == b"[]" {
        return Ok(false);
    }
    let decisions: Vec<LapiDecision> = serde_json::from_slice(trimmed)?;
    let mut banned = false;
    for d in &decisions {
        if d.decision_type.eq_ignore_ascii_case("ban") {
            banned = true;
        } else if !d.decision_type.is_empty() {
            warn!(
                remediation = %d.decision_type,
                "CrowdSec LAPI returned non-ban remediation; Axle only enforces 'ban' decisions"
            );
        }
    }
    Ok(banned)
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
            read_stream_for_appsec(Vec::new(), inc, effective_limit, max_body_bytes, deadline).await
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
            )
            .await
        }
        IncomingReqBody::Channel(rx) => {
            read_channel_for_appsec(Vec::new(), rx, effective_limit, max_body_bytes, deadline).await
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
            )
            .await
        }
    }
}

async fn read_stream_for_appsec(
    mut out: Vec<u8>,
    mut inc: hyper::body::Incoming,
    effective_limit: usize,
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
) -> AppSecReadResult {
    let fut = async move {
        while let Some(frame_res) = inc.frame().await {
            let Ok(frame) = frame_res else {
                return AppSecReadResult::ReadError("stream error");
            };
            if let Ok(data) = frame.into_data() {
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
        AppSecReadResult::Complete(Bytes::from(out))
    };
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(res) => res,
        Err(_) => AppSecReadResult::ReadError("timeout"),
    }
}

async fn read_channel_for_appsec(
    mut out: Vec<u8>,
    mut rx: tokio::sync::mpsc::Receiver<Result<hyper::body::Frame<Bytes>, String>>,
    effective_limit: usize,
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
) -> AppSecReadResult {
    let fut = async move {
        while let Some(frame_res) = rx.recv().await {
            let Ok(frame) = frame_res else {
                return AppSecReadResult::ReadError("stream error");
            };
            if let Ok(data) = frame.into_data() {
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
        AppSecReadResult::Complete(Bytes::from(out))
    };
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(res) => res,
        Err(_) => AppSecReadResult::ReadError("timeout"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_lapi_decisions_handles_null_empty_ban_and_non_ban() {
        assert!(!parse_lapi_decisions(b"null").unwrap());
        assert!(!parse_lapi_decisions(b"[]").unwrap());
        assert!(!parse_lapi_decisions(b"").unwrap());
        assert!(!parse_lapi_decisions(br#"[{"id":1,"type":"captcha"}]"#).unwrap());
        assert!(parse_lapi_decisions(br#"[{"id":2,"type":"ban"}]"#).unwrap());
        assert!(parse_lapi_decisions(br#"[{"id":3,"type":"BAN"}]"#).unwrap());
    }

    #[test]
    fn crowdsec_mode_semantics_match_traefik_plugin() {
        // `none` means LAPI enabled with 0 TTL (query every request, no cache)
        let none_cfg = CrowdSecConfig {
            crowdsec_mode: "none".into(),
            crowdsec_lapi_host: "127.0.0.1:8080".into(),
            crowdsec_lapi_key: "secret".into(),
            ..Default::default()
        };
        let compiled = CompiledCrowdSec::compile(&none_cfg).unwrap().unwrap();
        assert!(compiled.lapi_enabled);
        assert!(compiled.decision_ttl.is_zero());
        assert!(compiled.api_key.read().is_sensitive());

        // `alone` fails closed at compile time
        let alone_cfg = CrowdSecConfig {
            crowdsec_mode: "alone".into(),
            crowdsec_lapi_key: "secret".into(),
            ..Default::default()
        };
        assert!(CompiledCrowdSec::compile(&alone_cfg).is_err());

        // `appsec` disables LAPI and requires AppSec
        let appsec_cfg = CrowdSecConfig {
            crowdsec_mode: "appsec".into(),
            crowdsec_lapi_key: "secret".into(),
            crowdsec_appsec_enabled: true,
            crowdsec_appsec_host: "127.0.0.1:7422".into(),
            ..Default::default()
        };
        let compiled_appsec = CompiledCrowdSec::compile(&appsec_cfg).unwrap().unwrap();
        assert!(!compiled_appsec.lapi_enabled);
        assert!(compiled_appsec.appsec_enabled);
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
}
