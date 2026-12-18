//! Zero-dependency pure-Rust GeoBlock middleware with a native MaxMind DB (`.mmdb`) v2 reader.
//!
//! Supports the Traefik GeoBlock plugin schemas (`geoblock`, `geoBlock`, `traefik-geoblock`)
//! commonly deployed with Pangolin DMZ (`PascalMinder/geoblock`, `nscuro/traefik-plugin-geoblock`):
//! - Pure-Rust, panic-free, bounds-checked MaxMind DB v2 reader supporting 24-, 28-, and 32-bit
//!   record sizes, IPv4 and IPv6 databases (including IPv4-in-IPv6 `::/96` and `::ffff:0:0/96`),
//!   data-section pointers (with recursion depth cap `<= 16`), and `country.iso_code` with
//!   `registered_country.iso_code` fallback.
//! - Allowlist mode (`blackListMode: false`) and blocklist mode (`blackListMode: true`),
//!   `allowLocalRequests` / `allowPrivate`, `defaultAllow`, `disallowedStatusCode`,
//!   `addCountryHeader` (`X-IPCountry` + `X-Geoblock-Decision: allow|block` with client-header
//!   anti-spoofing), and trusted-proxy-gated `ipHeaders` / `forwardedHeadersTrustedIPs`.
//! - Strict `@file` isolation: `databaseFilePath` is only permitted from trusted local `@file`
//!   config (rejected fail-closed in remote `@http`), read via bounded `O_NONBLOCK` regular-file
//!   I/O capped at 128 MiB, and cached across unrelated Pangolin reloads by file stamp.

use crate::middleware::crowdsec::read_bounded_regular_file;
use crate::middleware::trusted_proxy::TrustedProxies;
use crate::proxy::l7::{full_body, ProxyBody};
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use http::{Response, StatusCode};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tracing::{debug, info, warn};

/// Maximum `.mmdb` file size loaded from disk (128 MiB).
pub(crate) const MAX_MMDB_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MMDB_METADATA_MARKER: &[u8; 14] = b"\xab\xcd\xefMaxMind.com";
const MAX_MMDB_METADATA_SEARCH: usize = 128 * 1024;
const MAX_MMDB_DEPTH: u8 = 16;
const MAX_MMDB_STRING_LEN: usize = 65_536;

pub const HEADER_IP_COUNTRY: HeaderName = HeaderName::from_static("x-ipcountry");
pub const HEADER_GEOBLOCK_DECISION: HeaderName = HeaderName::from_static("x-geoblock-decision");

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoBlockConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub silent_start_up: bool,
    #[serde(default)]
    pub allow_local_requests: bool,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub log_local_requests: bool,
    #[serde(default)]
    pub log_allowed_requests: bool,
    #[serde(default)]
    pub log_api_requests: bool,
    #[serde(default)]
    pub countries: Vec<String>,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub black_list_mode: bool,
    #[serde(default)]
    pub default_allow: bool,
    #[serde(default)]
    pub database_file_path: String,
    #[serde(default)]
    pub disallowed_status_code: Option<u16>,
    #[serde(default)]
    pub add_country_header: bool,
    #[serde(default)]
    pub ip_headers: Vec<String>,
    #[serde(default, alias = "forwardedHeadersTrustedIPs")]
    pub forwarded_headers_trusted_ips: Vec<String>,
    #[serde(default)]
    pub force_monthly_update: bool,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl Default for GeoBlockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            silent_start_up: false,
            allow_local_requests: false,
            allow_private: false,
            log_local_requests: false,
            log_allowed_requests: false,
            log_api_requests: false,
            countries: Vec::new(),
            allowed_countries: Vec::new(),
            black_list_mode: false,
            default_allow: false,
            database_file_path: String::new(),
            disallowed_status_code: None,
            add_country_header: false,
            ip_headers: Vec::new(),
            forwarded_headers_trusted_ips: Vec::new(),
            force_monthly_update: false,
            extra: HashMap::new(),
        }
    }
}

/// Lightweight file metadata fingerprint used to detect `.mmdb` replacements without re-hashing
/// multi-megabyte database files on every Pangolin poll tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub len: u64,
    pub modified: Option<SystemTime>,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub ctime: i64,
    #[cfg(unix)]
    pub ctime_nsec: i64,
}

pub(crate) fn current_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            ino: meta.ino(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

pub enum GeoBlockOutcome {
    Allow {
        /// Optional `(X-IPCountry, X-Geoblock-Decision)` headers to inject when `addCountryHeader` is enabled.
        country_header: Option<HeaderValue>,
        decision_header: Option<HeaderValue>,
    },
    Block(Response<ProxyBody>),
}

pub struct CompiledGeoBlock {
    source_config: GeoBlockConfig,
    db_path: PathBuf,
    file_stamp: Option<FileStamp>,
    reader: MmdbReader,
    countries: HashSet<String>,
    black_list_mode: bool,
    allow_local: bool,
    default_allow: bool,
    disallowed_status: StatusCode,
    add_country_header: bool,
    log_local_requests: bool,
    log_allowed_requests: bool,
    ip_headers: Vec<HeaderName>,
    trusted_proxies: TrustedProxies,
}

impl CompiledGeoBlock {
    /// Compile a `GeoBlockConfig`. Returns `Ok(None)` when `enabled: false`.
    pub fn compile(cfg: &GeoBlockConfig) -> Result<Option<Self>, String> {
        if !cfg.enabled {
            return Ok(None);
        }

        if !cfg.extra.is_empty() && !cfg.silent_start_up {
            let mut unsupported: Vec<&str> = cfg.extra.keys().map(String::as_str).collect();
            unsupported.sort_unstable();
            warn!(
                keys = ?unsupported,
                "GeoBlock middleware contains unsupported Traefik plugin options that will be ignored"
            );
        }

        let db_path_str = cfg.database_file_path.trim();
        if db_path_str.is_empty() {
            return Err(
                "geoblock middleware requires databaseFilePath pointing to a MaxMind .mmdb file"
                    .to_string(),
            );
        }
        let db_path = PathBuf::from(db_path_str);
        let stamp = current_file_stamp(&db_path);
        let raw = read_bounded_regular_file(&db_path, "databaseFilePath", MAX_MMDB_FILE_BYTES)?;
        let reader = MmdbReader::from_bytes(raw)
            .map_err(|e| format!("invalid MaxMind DB '{}': {e}", db_path.display()))?;

        let status_code = cfg.disallowed_status_code.unwrap_or(403);
        if !(400..=599).contains(&status_code) {
            return Err(format!(
                "invalid geoblock disallowedStatusCode {status_code}; expected 400..=599"
            ));
        }
        let disallowed_status = StatusCode::from_u16(status_code)
            .map_err(|e| format!("invalid geoblock disallowedStatusCode {status_code}: {e}"))?;

        let trusted_proxies = TrustedProxies::compile(&cfg.forwarded_headers_trusted_ips)
            .map_err(|e| format!("invalid geoblock forwardedHeadersTrustedIPs: {e}"))?;

        let mut ip_headers = Vec::with_capacity(cfg.ip_headers.len());
        for raw_hdr in &cfg.ip_headers {
            let trimmed = raw_hdr.trim();
            if trimmed.is_empty() {
                continue;
            }
            let hn = HeaderName::from_bytes(trimmed.as_bytes())
                .map_err(|e| format!("invalid geoblock ipHeaders entry '{raw_hdr}': {e}"))?;
            ip_headers.push(hn);
        }

        let mut countries = HashSet::new();
        for cc in cfg.countries.iter().chain(cfg.allowed_countries.iter()) {
            let norm = cc.trim().to_ascii_uppercase();
            if !norm.is_empty() {
                countries.insert(norm);
            }
        }

        if !cfg.silent_start_up {
            info!(
                db = %db_path.display(),
                ip_version = reader.ip_version,
                node_count = reader.node_count,
                record_size = reader.record_size,
                countries = countries.len(),
                blacklist_mode = cfg.black_list_mode,
                "compiled native GeoBlock middleware"
            );
        }

        Ok(Some(Self {
            source_config: cfg.clone(),
            db_path,
            file_stamp: stamp,
            reader,
            countries,
            black_list_mode: cfg.black_list_mode,
            allow_local: cfg.allow_local_requests || cfg.allow_private,
            default_allow: cfg.default_allow,
            disallowed_status,
            add_country_header: cfg.add_country_header,
            log_local_requests: cfg.log_local_requests,
            log_allowed_requests: cfg.log_allowed_requests,
            ip_headers,
            trusted_proxies,
        }))
    }

    /// Returns `true` when `cfg` and the backing `.mmdb` file stamp match this compiled instance,
    /// avoiding expensive re-reads of multi-megabyte `.mmdb` databases on unrelated Pangolin reloads.
    pub fn matches_config(&self, cfg: &GeoBlockConfig) -> bool {
        if &self.source_config != cfg {
            return false;
        }
        let now_stamp = current_file_stamp(&self.db_path);
        now_stamp.is_some() && now_stamp == self.file_stamp
    }

    /// Resolve the real client IP for GeoBlock evaluation.
    ///
    /// `ipHeaders` and forwarding headers (`X-Forwarded-For`, `X-Real-IP`) are ONLY honored when
    /// `peer_ip` belongs to the active trusted proxies (`forwardedHeadersTrustedIPs`, falling back
    /// to Axle's global `server.trusted_proxies` when `forwardedHeadersTrustedIPs` is empty).
    pub fn resolve_client_ip(
        &self,
        peer_ip: IpAddr,
        headers: &HeaderMap,
        gateway_trusted_proxies: &TrustedProxies,
    ) -> IpAddr {
        let canonical_peer = peer_ip.to_canonical();
        let active_proxies = if !self.trusted_proxies.is_empty() {
            &self.trusted_proxies
        } else {
            gateway_trusted_proxies
        };

        if !active_proxies.is_trusted(canonical_peer) {
            return canonical_peer;
        }

        if !self.ip_headers.is_empty() {
            for hdr_name in &self.ip_headers {
                if hdr_name.as_str() == "x-forwarded-for" {
                    if headers.contains_key(hdr_name) {
                        return active_proxies
                            .resolve_client_ip(canonical_peer, headers)
                            .to_canonical();
                    }
                } else if let Some(ip) = extract_ip_from_header(headers, hdr_name, active_proxies) {
                    return ip.to_canonical();
                }
            }
            return canonical_peer;
        }

        active_proxies
            .resolve_client_ip(canonical_peer, headers)
            .to_canonical()
    }

    /// Evaluate GeoBlock policy for the incoming request.
    pub fn evaluate(
        &self,
        peer_ip: IpAddr,
        headers: &HeaderMap,
        gateway_trusted_proxies: &TrustedProxies,
    ) -> GeoBlockOutcome {
        let client_ip = self.resolve_client_ip(peer_ip, headers, gateway_trusted_proxies);

        if is_local_or_private_ip(client_ip) && self.allow_local {
            if self.log_local_requests {
                debug!(ip = %client_ip, "GeoBlock allowed local/private IP");
            }
            return if self.add_country_header {
                GeoBlockOutcome::Allow {
                    country_header: Some(HeaderValue::from_static("LOCAL")),
                    decision_header: Some(HeaderValue::from_static("allow")),
                }
            } else {
                GeoBlockOutcome::Allow {
                    country_header: None,
                    decision_header: None,
                }
            };
        }

        let country_opt = self.reader.lookup_country(client_ip);
        let allowed = match country_opt.as_deref() {
            Some(cc) => {
                let in_list = self.countries.contains(cc);
                if self.black_list_mode {
                    !in_list
                } else {
                    in_list
                }
            }
            None => self.default_allow,
        };

        if allowed {
            if self.log_allowed_requests {
                debug!(
                    ip = %client_ip,
                    country = country_opt.as_deref().unwrap_or("UNKNOWN"),
                    "GeoBlock allowed request"
                );
            }
            if self.add_country_header {
                let country_hv = country_opt
                    .as_deref()
                    .and_then(|c| HeaderValue::from_str(c).ok());
                GeoBlockOutcome::Allow {
                    country_header: country_hv,
                    decision_header: Some(HeaderValue::from_static("allow")),
                }
            } else {
                GeoBlockOutcome::Allow {
                    country_header: None,
                    decision_header: None,
                }
            }
        } else {
            debug!(
                ip = %client_ip,
                country = country_opt.as_deref().unwrap_or("UNKNOWN"),
                blacklist_mode = self.black_list_mode,
                status = self.disallowed_status.as_u16(),
                "GeoBlock blocked request"
            );
            let mut resp = Response::builder()
                .status(self.disallowed_status)
                .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"))
                .body(full_body(Bytes::from_static(b"Forbidden")))
                .unwrap();
            if self.add_country_header {
                if let Some(ref cc) = country_opt {
                    if let Ok(hv) = HeaderValue::from_str(cc) {
                        let _ = resp.headers_mut().try_insert(HEADER_IP_COUNTRY, hv);
                    }
                }
                let _ = resp
                    .headers_mut()
                    .try_insert(HEADER_GEOBLOCK_DECISION, HeaderValue::from_static("block"));
            }
            GeoBlockOutcome::Block(resp)
        }
    }
}

fn extract_ip_from_header(
    headers: &HeaderMap,
    hdr_name: &HeaderName,
    trusted_proxies: &TrustedProxies,
) -> Option<IpAddr> {
    let mut last_valid = None;
    for val in headers.get_all(hdr_name).iter().rev() {
        let Ok(s) = val.to_str() else {
            return last_valid;
        };
        for part in s.rsplit(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return last_valid;
            }
            let Ok(ip) = trimmed.parse::<IpAddr>() else {
                return last_valid;
            };
            last_valid = Some(ip);
            if !trusted_proxies.is_trusted(ip) {
                return Some(ip);
            }
        }
    }
    last_valid
}

#[inline]
pub fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || is_ipv4_cgnat(v4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || is_ipv6_unique_local(v6)
                || is_ipv6_unicast_link_local(v6)
        }
    }
}

#[inline]
fn is_ipv4_cgnat(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    oct[0] == 100 && (oct[1] & 0b1100_0000) == 64
}

#[inline]
fn is_ipv6_unique_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

#[inline]
fn is_ipv6_unicast_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

// ---------------------------------------------------------------------------
// Pure-Rust MaxMind DB (`.mmdb`) v2 Binary Reader
// ---------------------------------------------------------------------------

/// Panic-free, bounds-checked pure-Rust MaxMind DB v2 reader.
#[derive(Debug)]
pub struct MmdbReader {
    data: Vec<u8>,
    node_count: u32,
    record_size: u16,
    node_byte_size: usize,
    ip_version: u16,
    tree_size: usize,
    data_section_start: usize,
    data_section_end: usize,
    ipv4_start_node: u32,
}

impl MmdbReader {
    /// Parse a MaxMind DB v2 file from raw bytes, validating header metadata and section bounds.
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, String> {
        let marker_pos = find_metadata_marker(&data)
            .ok_or_else(|| "missing MaxMind DB metadata marker".to_string())?;
        let meta_start = marker_pos + MMDB_METADATA_MARKER.len();
        let meta_slice = data
            .get(meta_start..)
            .ok_or_else(|| "truncated MaxMind DB metadata".to_string())?;
        let meta = decode_metadata_map(meta_slice)
            .map_err(|e| format!("invalid MaxMind DB metadata: {e}"))?;

        if meta.binary_format_major_version != 2 {
            return Err(format!(
                "unsupported MaxMind DB major version {} (expected 2)",
                meta.binary_format_major_version
            ));
        }
        if meta.node_count == 0 {
            return Err("MaxMind DB node_count must be > 0".to_string());
        }
        if !matches!(meta.record_size, 24 | 28 | 32) {
            return Err(format!(
                "unsupported MaxMind DB record_size {} (expected 24, 28, or 32)",
                meta.record_size
            ));
        }
        if !matches!(meta.ip_version, 4 | 6) {
            return Err(format!(
                "unsupported MaxMind DB ip_version {} (expected 4 or 6)",
                meta.ip_version
            ));
        }

        let node_byte_size = (meta.record_size as usize * 2) / 8;
        let tree_size = (meta.node_count as usize)
            .checked_mul(node_byte_size)
            .ok_or_else(|| "MaxMind DB tree size overflow".to_string())?;
        let data_section_start = tree_size
            .checked_add(16)
            .ok_or_else(|| "MaxMind DB data section offset overflow".to_string())?;
        if data_section_start > marker_pos {
            return Err("MaxMind DB search tree extends past metadata marker".to_string());
        }

        let mut reader = Self {
            data,
            node_count: meta.node_count,
            record_size: meta.record_size,
            node_byte_size,
            ip_version: meta.ip_version,
            tree_size,
            data_section_start,
            data_section_end: marker_pos,
            ipv4_start_node: 0,
        };

        if reader.ip_version == 6 {
            let mut node = 0u32;
            for _ in 0..96 {
                if node >= reader.node_count {
                    break;
                }
                match reader.read_node(node, 0) {
                    Some(next) => node = next,
                    None => {
                        node = reader.node_count;
                        break;
                    }
                }
            }
            reader.ipv4_start_node = node;
        }

        Ok(reader)
    }

    pub fn node_count(&self) -> u32 {
        self.node_count
    }

    pub fn record_size(&self) -> u16 {
        self.record_size
    }

    pub fn ip_version(&self) -> u16 {
        self.ip_version
    }

    /// Look up the ISO 3166-1 alpha-2 country code (uppercase) for `ip`.
    /// Checks `country.iso_code` first, falling back to `registered_country.iso_code`.
    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let canonical = ip.to_canonical();
        match canonical {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                if self.ip_version == 4 {
                    self.lookup_bits(0, &octets)
                } else {
                    // Standard MaxMind IPv6 databases store IPv4 addresses under `::/96`.
                    // Fall back to IPv4-mapped `::ffff:0:0/96` if not found under `::/96`.
                    self.lookup_bits(self.ipv4_start_node, &octets)
                        .or_else(|| self.lookup_bits(0, &v4.to_ipv6_mapped().octets()))
                }
            }
            IpAddr::V6(v6) => {
                if self.ip_version == 4 {
                    return None;
                }
                self.lookup_bits(0, &v6.octets())
            }
        }
    }

    fn lookup_bits(&self, start_node: u32, addr_bytes: &[u8]) -> Option<String> {
        let mut node = start_node;
        'outer: for &byte in addr_bytes {
            for shift in (0..8).rev() {
                if node >= self.node_count {
                    break 'outer;
                }
                let bit = (byte >> shift) & 1;
                node = self.read_node(node, bit)?;
            }
        }

        if node <= self.node_count {
            return None;
        }
        let rel_offset = node.checked_sub(self.node_count)?.checked_sub(16)? as usize;
        let data_section = self
            .data
            .get(self.data_section_start..self.data_section_end)?;
        if rel_offset >= data_section.len() {
            return None;
        }
        extract_country_from_record(data_section, rel_offset, 0).ok()?
    }

    #[inline]
    fn read_node(&self, node: u32, bit: u8) -> Option<u32> {
        let base = (node as usize).checked_mul(self.node_byte_size)?;
        let end = base.checked_add(self.node_byte_size)?;
        if end > self.tree_size {
            return None;
        }
        let s = self.data.get(base..end)?;
        match self.record_size {
            24 => {
                if bit == 0 {
                    Some(((s[0] as u32) << 16) | ((s[1] as u32) << 8) | (s[2] as u32))
                } else {
                    Some(((s[3] as u32) << 16) | ((s[4] as u32) << 8) | (s[5] as u32))
                }
            }
            28 => {
                if bit == 0 {
                    Some(
                        (((s[3] as u32) & 0xF0) << 20)
                            | ((s[0] as u32) << 16)
                            | ((s[1] as u32) << 8)
                            | (s[2] as u32),
                    )
                } else {
                    Some(
                        (((s[3] as u32) & 0x0F) << 24)
                            | ((s[4] as u32) << 16)
                            | ((s[5] as u32) << 8)
                            | (s[6] as u32),
                    )
                }
            }
            32 => {
                if bit == 0 {
                    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
                } else {
                    Some(u32::from_be_bytes([s[4], s[5], s[6], s[7]]))
                }
            }
            _ => None,
        }
    }
}

fn find_metadata_marker(data: &[u8]) -> Option<usize> {
    if data.len() < MMDB_METADATA_MARKER.len() {
        return None;
    }
    let search_start = data.len().saturating_sub(MAX_MMDB_METADATA_SEARCH);
    let haystack = &data[search_start..];
    // Find the LAST occurrence of the metadata marker in the trailing 128 KiB window.
    let mut pos = haystack.len().checked_sub(MMDB_METADATA_MARKER.len())?;
    loop {
        if &haystack[pos..pos + MMDB_METADATA_MARKER.len()] == MMDB_METADATA_MARKER {
            return Some(search_start + pos);
        }
        if pos == 0 {
            return None;
        }
        pos -= 1;
    }
}

struct MmdbMetadata {
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    binary_format_major_version: u16,
}

fn decode_metadata_map(section: &[u8]) -> Result<MmdbMetadata, &'static str> {
    let (type_id, map_len, mut pos) = read_control_header(section, 0)?;
    if type_id != 7 {
        return Err("metadata root is not a map");
    }
    if map_len > section.len().saturating_sub(pos) / 2 {
        return Err("metadata map length exceeds bounds");
    }

    let mut node_count: Option<u32> = None;
    let mut record_size: Option<u16> = None;
    let mut ip_version: Option<u16> = None;
    let mut major_version: Option<u16> = None;

    for _ in 0..map_len {
        let (key, next_pos) = read_utf8_string(section, pos, 0)?;
        pos = next_pos;
        match key.as_str() {
            "node_count" => {
                let (v, np) = read_uint(section, pos, 0)?;
                node_count = u32::try_from(v).ok();
                pos = np;
            }
            "record_size" => {
                let (v, np) = read_uint(section, pos, 0)?;
                record_size = u16::try_from(v).ok();
                pos = np;
            }
            "ip_version" => {
                let (v, np) = read_uint(section, pos, 0)?;
                ip_version = u16::try_from(v).ok();
                pos = np;
            }
            "binary_format_major_version" => {
                let (v, np) = read_uint(section, pos, 0)?;
                major_version = u16::try_from(v).ok();
                pos = np;
            }
            _ => {
                pos = skip_value(section, pos, 0)?;
            }
        }
    }

    Ok(MmdbMetadata {
        node_count: node_count.ok_or("missing node_count")?,
        record_size: record_size.ok_or("missing record_size")?,
        ip_version: ip_version.ok_or("missing ip_version")?,
        binary_format_major_version: major_version.ok_or("missing binary_format_major_version")?,
    })
}

/// Read an MMDB control byte and optional extended type / size / pointer offset.
/// Returns `(type_id, size_or_ptr_offset, next_pos)`.
fn read_control_header(section: &[u8], pos: usize) -> Result<(u8, usize, usize), &'static str> {
    let ctrl = *section.get(pos).ok_or("unexpected EOF in control byte")?;
    let mut p = pos + 1;
    let mut type_id = ctrl >> 5;

    if type_id == 1 {
        // Pointer
        let ss = (ctrl >> 3) & 0x03;
        let vvv = (ctrl & 0x07) as usize;
        let ptr_offset = match ss {
            0 => {
                let b1 = *section.get(p).ok_or("truncated 11-bit pointer")? as usize;
                p += 1;
                (vvv << 8) | b1
            }
            1 => {
                let b = section.get(p..p + 2).ok_or("truncated 19-bit pointer")?;
                p += 2;
                ((vvv << 16) | ((b[0] as usize) << 8) | (b[1] as usize))
                    .checked_add(2048)
                    .ok_or("pointer overflow")?
            }
            2 => {
                let b = section.get(p..p + 3).ok_or("truncated 27-bit pointer")?;
                p += 3;
                ((vvv << 24) | ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
                    .checked_add(526_336)
                    .ok_or("pointer overflow")?
            }
            3 => {
                let b = section.get(p..p + 4).ok_or("truncated 32-bit pointer")?;
                p += 4;
                u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize
            }
            _ => unreachable!(),
        };
        return Ok((1, ptr_offset, p));
    }

    if type_id == 0 {
        let ext = *section.get(p).ok_or("truncated extended type byte")?;
        p += 1;
        type_id = ext.checked_add(7).ok_or("invalid extended type")?;
    }

    let size_bits = (ctrl & 0x1f) as usize;
    if type_id == 14 {
        // Boolean: size_bits itself is the boolean value (0 or 1), no extra bytes.
        return Ok((type_id, size_bits, p));
    }

    let size = match size_bits {
        0..=28 => size_bits,
        29 => {
            let b = *section.get(p).ok_or("truncated size byte")? as usize;
            p += 1;
            29 + b
        }
        30 => {
            let b = section.get(p..p + 2).ok_or("truncated u16 size")?;
            p += 2;
            285 + u16::from_be_bytes([b[0], b[1]]) as usize
        }
        31 => {
            let b = section.get(p..p + 3).ok_or("truncated u24 size")?;
            p += 3;
            65_821 + (((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
        }
        _ => unreachable!(),
    };

    Ok((type_id, size, p))
}

fn read_utf8_str(section: &[u8], pos: usize, depth: u8) -> Result<(&str, usize), &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size_or_ptr, next_pos) = read_control_header(section, pos)?;
    if type_id == 1 {
        let (s, _) = read_utf8_str(section, size_or_ptr, depth + 1)?;
        return Ok((s, next_pos));
    }
    if type_id != 2 {
        return Err("expected UTF-8 string");
    }
    if size_or_ptr > MAX_MMDB_STRING_LEN {
        return Err("UTF-8 string exceeds maximum length");
    }
    let end = next_pos
        .checked_add(size_or_ptr)
        .ok_or("string length overflow")?;
    let bytes = section.get(next_pos..end).ok_or("truncated UTF-8 string")?;
    let s = std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8 string")?;
    Ok((s, end))
}

fn read_utf8_string(
    section: &[u8],
    pos: usize,
    depth: u8,
) -> Result<(String, usize), &'static str> {
    let (s, end) = read_utf8_str(section, pos, depth)?;
    Ok((s.to_string(), end))
}

fn read_uint(section: &[u8], pos: usize, depth: u8) -> Result<(u64, usize), &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size_or_ptr, next_pos) = read_control_header(section, pos)?;
    if type_id == 1 {
        let (v, _) = read_uint(section, size_or_ptr, depth + 1)?;
        return Ok((v, next_pos));
    }
    let max_bytes = match type_id {
        5 => 2, // uint16
        6 => 4, // uint32
        8 => 4, // int32
        9 => 8, // uint64
        _ => return Err("expected unsigned integer"),
    };
    if size_or_ptr > max_bytes {
        return Err("integer payload exceeds type width");
    }
    let end = next_pos
        .checked_add(size_or_ptr)
        .ok_or("integer offset overflow")?;
    let bytes = section.get(next_pos..end).ok_or("truncated integer")?;
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | (b as u64);
    }
    Ok((val, end))
}

fn skip_value(section: &[u8], pos: usize, depth: u8) -> Result<usize, &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size, mut p) = read_control_header(section, pos)?;
    match type_id {
        // Pointer: header already consumed the pointer bytes.
        1 => Ok(p),
        // Primitive byte-length payloads
        2 | 3 | 4 | 5 | 6 | 8 | 9 | 10 | 15 => {
            let end = p.checked_add(size).ok_or("payload length overflow")?;
            if end > section.len() {
                return Err("truncated primitive payload");
            }
            Ok(end)
        }
        // Boolean / End marker (0 payload bytes)
        13 | 14 => Ok(p),
        // Map
        7 => {
            if size > section.len().saturating_sub(p) / 2 {
                return Err("map length exceeds remaining bytes");
            }
            for _ in 0..size {
                p = skip_value(section, p, depth + 1)?;
                p = skip_value(section, p, depth + 1)?;
            }
            Ok(p)
        }
        // Array or Data Cache Container
        11 | 12 => {
            if size > section.len().saturating_sub(p) {
                return Err("array length exceeds remaining bytes");
            }
            for _ in 0..size {
                p = skip_value(section, p, depth + 1)?;
            }
            Ok(p)
        }
        _ => Err("unknown MMDB data type"),
    }
}

fn extract_country_from_record(
    section: &[u8],
    pos: usize,
    depth: u8,
) -> Result<Option<String>, &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size_or_ptr, mut p) = read_control_header(section, pos)?;
    if type_id == 1 {
        return extract_country_from_record(section, size_or_ptr, depth + 1);
    }
    if type_id != 7 {
        return Ok(None);
    }
    if size_or_ptr > section.len().saturating_sub(p) / 2 {
        return Err("record map length exceeds remaining bytes");
    }

    let mut registered_fallback: Option<String> = None;
    for _ in 0..size_or_ptr {
        let (key, after_key) = read_utf8_str(section, p, depth + 1)?;
        p = after_key;
        if key == "country" {
            let (cc, after_val) = extract_iso_code_map(section, p, depth + 1)?;
            p = after_val;
            if let Some(code) = cc {
                return Ok(Some(code));
            }
        } else if key == "registered_country" {
            let (cc, after_val) = extract_iso_code_map(section, p, depth + 1)?;
            p = after_val;
            if registered_fallback.is_none() {
                registered_fallback = cc;
            }
        } else {
            p = skip_value(section, p, depth + 1)?;
        }
    }
    Ok(registered_fallback)
}

fn extract_iso_code_map(
    section: &[u8],
    pos: usize,
    depth: u8,
) -> Result<(Option<String>, usize), &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size_or_ptr, mut p) = read_control_header(section, pos)?;
    if type_id == 1 {
        let (cc, _) = extract_iso_code_map(section, size_or_ptr, depth + 1)?;
        return Ok((cc, p));
    }
    if type_id != 7 {
        // Skip unexpected non-map value safely
        let end = skip_value(section, pos, depth)?;
        return Ok((None, end));
    }
    if size_or_ptr > section.len().saturating_sub(p) / 2 {
        return Err("country map length exceeds remaining bytes");
    }

    let mut found: Option<String> = None;
    for _ in 0..size_or_ptr {
        let (key, after_key) = read_utf8_str(section, p, depth + 1)?;
        p = after_key;
        if key == "iso_code" {
            let (val, after_val) = read_utf8_str(section, p, depth + 1)?;
            p = after_val;
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                found = Some(trimmed.to_ascii_uppercase());
            }
        } else {
            p = skip_value(section, p, depth + 1)?;
        }
    }
    Ok((found, p))
}

// ---------------------------------------------------------------------------
// Synthetic MaxMind DB v2 Builder (used by unit & integration tests)
// ---------------------------------------------------------------------------

/// Build a valid MaxMind DB v2 binary containing the given `(CIDR, iso_code)` entries.
/// Supports `ip_version` 4 or 6 and `record_size` 24, 28, or 32, and exercises real MMDB
/// data-section pointers so tests validate the full parser end-to-end without binary fixtures.
pub fn build_synthetic_mmdb(
    ip_version: u16,
    record_size: u16,
    entries: &[(IpNet, &str)],
) -> Vec<u8> {
    build_synthetic_mmdb_with_field(ip_version, record_size, entries, "country")
}

/// Same as `build_synthetic_mmdb`, allowing a custom top-level field (`"country"` or
/// `"registered_country"`) to test fallback behavior.
pub fn build_synthetic_mmdb_with_field(
    ip_version: u16,
    record_size: u16,
    entries: &[(IpNet, &str)],
    top_field: &str,
) -> Vec<u8> {
    assert!(matches!(ip_version, 4 | 6));
    assert!(matches!(record_size, 24 | 28 | 32));

    // 1. Build data section (intern keys via MMDB pointers to exercise pointer decoding!).
    let mut data_sec: Vec<u8> = Vec::new();
    let field_key_off = data_sec.len();
    write_mmdb_string(&mut data_sec, top_field);
    let iso_key_off = data_sec.len();
    write_mmdb_string(&mut data_sec, "iso_code");

    let mut country_offsets: HashMap<String, usize> = HashMap::new();
    for (_, cc) in entries {
        let upper = cc.to_ascii_uppercase();
        country_offsets.entry(upper.clone()).or_insert_with(|| {
            let record_off = data_sec.len();
            // Outer map { <top_field>: { "iso_code": "<CC>" } }
            write_mmdb_control(&mut data_sec, 7, 1);
            write_mmdb_pointer(&mut data_sec, field_key_off);
            write_mmdb_control(&mut data_sec, 7, 1);
            write_mmdb_pointer(&mut data_sec, iso_key_off);
            write_mmdb_string(&mut data_sec, &upper);
            record_off
        });
    }

    // 2. Build binary trie nodes.
    // Child slot: None = empty (node_count), Some(Node(idx)), Some(Data(offset))
    #[derive(Clone, Copy)]
    enum Slot {
        Empty,
        Node(usize),
        Data(usize),
    }

    let mut nodes: Vec<[Slot; 2]> = vec![[Slot::Empty, Slot::Empty]];

    for &(net, cc) in entries {
        let data_off = country_offsets[&cc.to_ascii_uppercase()];
        let (bits, prefix_len): (Vec<u8>, usize) = match (ip_version, net) {
            (4, IpNet::V4(v4)) => (v4.network().octets().to_vec(), v4.prefix_len() as usize),
            (6, IpNet::V4(v4)) => {
                // Store IPv4 under `::/96` as standard MaxMind IPv6 databases do.
                let mut bytes = vec![0u8; 16];
                bytes[12..16].copy_from_slice(&v4.network().octets());
                (bytes, 96 + v4.prefix_len() as usize)
            }
            (6, IpNet::V6(v6)) => (v6.network().octets().to_vec(), v6.prefix_len() as usize),
            (4, IpNet::V6(_)) => continue,
            _ => unreachable!(),
        };

        if prefix_len == 0 {
            nodes[0][0] = Slot::Data(data_off);
            nodes[0][1] = Slot::Data(data_off);
            continue;
        }

        let mut cur = 0usize;
        for bit_idx in 0..prefix_len {
            let b = (bits[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
            let side = b as usize;
            if bit_idx + 1 == prefix_len {
                nodes[cur][side] = Slot::Data(data_off);
            } else {
                match nodes[cur][side] {
                    Slot::Node(next) => cur = next,
                    Slot::Empty | Slot::Data(_) => {
                        let existing = nodes[cur][side];
                        let next = nodes.len();
                        nodes.push([existing, existing]);
                        nodes[cur][side] = Slot::Node(next);
                        cur = next;
                    }
                }
            }
        }
    }

    let node_count = nodes.len() as u32;
    let mut out = Vec::new();

    // 3. Serialize binary search tree
    let resolve = |slot: Slot| -> u32 {
        match slot {
            Slot::Empty => node_count,
            Slot::Node(idx) => idx as u32,
            Slot::Data(off) => node_count + 16 + off as u32,
        }
    };

    for &[left_slot, right_slot] in &nodes {
        let left = resolve(left_slot);
        let right = resolve(right_slot);
        match record_size {
            24 => {
                out.extend_from_slice(&left.to_be_bytes()[1..4]);
                out.extend_from_slice(&right.to_be_bytes()[1..4]);
            }
            28 => {
                let l_bytes = left.to_be_bytes();
                let r_bytes = right.to_be_bytes();
                let mid = ((l_bytes[0] & 0x0F) << 4) | (r_bytes[0] & 0x0F);
                out.extend_from_slice(&l_bytes[1..4]);
                out.push(mid);
                out.extend_from_slice(&r_bytes[1..4]);
            }
            32 => {
                out.extend_from_slice(&left.to_be_bytes());
                out.extend_from_slice(&right.to_be_bytes());
            }
            _ => unreachable!(),
        }
    }

    // 4. 16-byte zero separator + Data Section
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data_sec);

    // 5. Metadata Marker + Metadata Map
    out.extend_from_slice(MMDB_METADATA_MARKER);
    write_mmdb_control(&mut out, 7, 5);
    write_mmdb_string(&mut out, "binary_format_major_version");
    write_mmdb_u16(&mut out, 2);
    write_mmdb_string(&mut out, "binary_format_minor_version");
    write_mmdb_u16(&mut out, 0);
    write_mmdb_string(&mut out, "ip_version");
    write_mmdb_u16(&mut out, ip_version);
    write_mmdb_string(&mut out, "node_count");
    write_mmdb_u32(&mut out, node_count);
    write_mmdb_string(&mut out, "record_size");
    write_mmdb_u16(&mut out, record_size);

    out
}

fn write_mmdb_control(buf: &mut Vec<u8>, type_id: u8, size: usize) {
    assert!((1..=7).contains(&type_id));
    if size < 29 {
        buf.push((type_id << 5) | (size as u8));
    } else if size < 285 {
        buf.push((type_id << 5) | 29);
        buf.push((size - 29) as u8);
    } else {
        buf.push((type_id << 5) | 30);
        let rem = (size - 285) as u16;
        buf.extend_from_slice(&rem.to_be_bytes());
    }
}

fn write_mmdb_pointer(buf: &mut Vec<u8>, offset: usize) {
    assert!(offset < 2048);
    let hi = ((offset >> 8) & 0x07) as u8;
    let lo = (offset & 0xFF) as u8;
    buf.push((1 << 5) | hi);
    buf.push(lo);
}

fn write_mmdb_string(buf: &mut Vec<u8>, s: &str) {
    write_mmdb_control(buf, 2, s.len());
    buf.extend_from_slice(s.as_bytes());
}

fn write_mmdb_u16(buf: &mut Vec<u8>, v: u16) {
    let bytes = v.to_be_bytes();
    let trimmed = if v == 0 {
        &[][..]
    } else if bytes[0] == 0 {
        &bytes[1..2]
    } else {
        &bytes[..]
    };
    write_mmdb_control(buf, 5, trimmed.len());
    buf.extend_from_slice(trimmed);
}

fn write_mmdb_u32(buf: &mut Vec<u8>, v: u32) {
    let bytes = v.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(4);
    let trimmed = &bytes[first_nz..];
    write_mmdb_control(buf, 6, trimmed.len());
    buf.extend_from_slice(trimmed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmdb_reader_supports_24_28_and_32_bit_ipv4_and_ipv6_databases() {
        for record_size in [24u16, 28, 32] {
            // IPv4 DB
            let entries_v4 = vec![
                ("203.0.113.0/24".parse::<IpNet>().unwrap(), "US"),
                ("198.51.100.0/24".parse::<IpNet>().unwrap(), "DE"),
                ("192.0.2.128/25".parse::<IpNet>().unwrap(), "JP"),
            ];
            let bytes_v4 = build_synthetic_mmdb(4, record_size, &entries_v4);
            let reader_v4 = MmdbReader::from_bytes(bytes_v4).unwrap();
            assert_eq!(reader_v4.record_size(), record_size);
            assert_eq!(reader_v4.ip_version(), 4);
            assert_eq!(
                reader_v4.lookup_country("203.0.113.42".parse().unwrap()),
                Some("US".to_string())
            );
            assert_eq!(
                reader_v4.lookup_country("::ffff:203.0.113.42".parse().unwrap()),
                Some("US".to_string())
            );
            assert_eq!(
                reader_v4.lookup_country("198.51.100.7".parse().unwrap()),
                Some("DE".to_string())
            );
            assert_eq!(
                reader_v4.lookup_country("192.0.2.200".parse().unwrap()),
                Some("JP".to_string())
            );
            assert_eq!(
                reader_v4.lookup_country("192.0.2.10".parse().unwrap()),
                None
            );
            assert_eq!(
                reader_v4.lookup_country("2001:db8::1".parse().unwrap()),
                None
            );

            // IPv6 DB (containing both IPv4-in-IPv6 `::/96` and native IPv6 ranges)
            let entries_v6 = vec![
                ("203.0.113.0/24".parse::<IpNet>().unwrap(), "GB"),
                ("2001:db8:abcd::/48".parse::<IpNet>().unwrap(), "FR"),
                ("2606:4700::/32".parse::<IpNet>().unwrap(), "US"),
            ];
            let bytes_v6 = build_synthetic_mmdb(6, record_size, &entries_v6);
            let reader_v6 = MmdbReader::from_bytes(bytes_v6).unwrap();
            assert_eq!(reader_v6.ip_version(), 6);
            assert_eq!(
                reader_v6.lookup_country("203.0.113.99".parse().unwrap()),
                Some("GB".to_string())
            );
            assert_eq!(
                reader_v6.lookup_country("::ffff:203.0.113.99".parse().unwrap()),
                Some("GB".to_string())
            );
            assert_eq!(
                reader_v6.lookup_country("2001:db8:abcd::1234".parse().unwrap()),
                Some("FR".to_string())
            );
            assert_eq!(
                reader_v6.lookup_country("2606:4700:4700::1111".parse().unwrap()),
                Some("US".to_string())
            );
            assert_eq!(
                reader_v6.lookup_country("2001:db8:ffff::1".parse().unwrap()),
                None
            );
        }
    }

    #[test]
    fn mmdb_reader_falls_back_to_registered_country() {
        let entries = vec![("198.51.100.0/24".parse::<IpNet>().unwrap(), "CA")];
        let bytes = build_synthetic_mmdb_with_field(6, 28, &entries, "registered_country");
        let reader = MmdbReader::from_bytes(bytes).unwrap();
        assert_eq!(
            reader.lookup_country("198.51.100.5".parse().unwrap()),
            Some("CA".to_string())
        );
    }

    #[test]
    fn mmdb_reader_is_panic_free_on_malformed_truncated_and_cyclic_pointers() {
        // Empty / garbage
        assert!(MmdbReader::from_bytes(Vec::new()).is_err());
        assert!(MmdbReader::from_bytes(b"not an mmdb".to_vec()).is_err());

        // Truncated valid DB at every byte boundary
        let valid =
            build_synthetic_mmdb(4, 24, &[("203.0.113.0/24".parse::<IpNet>().unwrap(), "US")]);
        for len in 0..valid.len() {
            if let Ok(r) = MmdbReader::from_bytes(valid[..len].to_vec()) {
                let _ = r.lookup_country("203.0.113.1".parse().unwrap());
            }
        }

        // Cyclic pointer in data section: pointer at offset 0 pointing back to offset 0!
        // Build a minimal 1-node tree where both left & right point to data offset 0.
        let mut cyclic = Vec::new();
        let node_count = 1u32;
        let data_ptr = node_count + 16; // offset 0 in data section
        cyclic.extend_from_slice(&data_ptr.to_be_bytes()[1..4]);
        cyclic.extend_from_slice(&data_ptr.to_be_bytes()[1..4]);
        cyclic.extend_from_slice(&[0u8; 16]); // separator
                                              // Data section offset 0: 11-bit pointer to offset 0 -> infinite loop if unguarded!
        write_mmdb_pointer(&mut cyclic, 0);
        // Metadata
        cyclic.extend_from_slice(MMDB_METADATA_MARKER);
        write_mmdb_control(&mut cyclic, 7, 4);
        write_mmdb_string(&mut cyclic, "binary_format_major_version");
        write_mmdb_u16(&mut cyclic, 2);
        write_mmdb_string(&mut cyclic, "ip_version");
        write_mmdb_u16(&mut cyclic, 4);
        write_mmdb_string(&mut cyclic, "node_count");
        write_mmdb_u32(&mut cyclic, node_count);
        write_mmdb_string(&mut cyclic, "record_size");
        write_mmdb_u16(&mut cyclic, 24);

        let reader = MmdbReader::from_bytes(cyclic).unwrap();
        // Must cleanly hit recursion depth cap and return None instead of stack overflowing!
        assert_eq!(reader.lookup_country("203.0.113.1".parse().unwrap()), None);
    }

    #[test]
    fn geoblock_allowlist_blacklist_local_and_trusted_proxy_ip_headers() {
        let dir = std::env::temp_dir().join(format!(
            "axle_geoblock_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.mmdb");
        let bytes = build_synthetic_mmdb(
            6,
            28,
            &[
                ("203.0.113.0/24".parse::<IpNet>().unwrap(), "US"),
                ("198.51.100.0/24".parse::<IpNet>().unwrap(), "CN"),
            ],
        );
        std::fs::write(&db_path, bytes).unwrap();

        let cfg = GeoBlockConfig {
            database_file_path: db_path.to_string_lossy().into_owned(),
            countries: vec!["US".into()],
            allow_local_requests: true,
            add_country_header: true,
            ip_headers: vec!["CF-Connecting-IP".into()],
            forwarded_headers_trusted_ips: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        let gb = CompiledGeoBlock::compile(&cfg).unwrap().unwrap();
        let no_gw_proxies = TrustedProxies::default();

        // Untrusted peer spoofing CF-Connecting-IP with a US IP is ignored -> CN blocked!
        let mut spoofed_hdrs = HeaderMap::new();
        spoofed_hdrs.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        let cn_peer: IpAddr = "198.51.100.9".parse().unwrap();
        match gb.evaluate(cn_peer, &spoofed_hdrs, &no_gw_proxies) {
            GeoBlockOutcome::Block(resp) => {
                assert_eq!(resp.status(), StatusCode::FORBIDDEN);
                assert_eq!(resp.headers().get(HEADER_IP_COUNTRY).unwrap(), "CN");
                assert_eq!(
                    resp.headers().get(HEADER_GEOBLOCK_DECISION).unwrap(),
                    "block"
                );
            }
            GeoBlockOutcome::Allow { .. } => panic!("spoofed CF-Connecting-IP must be blocked"),
        }

        // Trusted peer passing CF-Connecting-IP with US IP -> allowed with X-IPCountry: US
        let trusted_peer: IpAddr = "10.0.0.5".parse().unwrap();
        match gb.evaluate(trusted_peer, &spoofed_hdrs, &no_gw_proxies) {
            GeoBlockOutcome::Allow {
                country_header,
                decision_header,
            } => {
                assert_eq!(country_header.unwrap(), "US");
                assert_eq!(decision_header.unwrap(), "allow");
            }
            GeoBlockOutcome::Block(_) => panic!("trusted US client should be allowed"),
        }

        // Local private IP allowed via allowLocalRequests
        let local_peer: IpAddr = "192.168.1.50".parse().unwrap();
        match gb.evaluate(local_peer, &HeaderMap::new(), &no_gw_proxies) {
            GeoBlockOutcome::Allow {
                country_header,
                decision_header,
            } => {
                assert_eq!(country_header.unwrap(), "LOCAL");
                assert_eq!(decision_header.unwrap(), "allow");
            }
            GeoBlockOutcome::Block(_) => panic!("local IP should be allowed"),
        }

        // Absent X-Forwarded-For with ipHeaders: ["X-Forwarded-For", "CF-Connecting-IP"] must
        // NEVER fall back to unlisted X-Real-IP, and must evaluate CF-Connecting-IP instead!
        let cfg_multi = GeoBlockConfig {
            database_file_path: db_path.to_string_lossy().into_owned(),
            countries: vec!["US".into()],
            allow_local_requests: false,
            add_country_header: true,
            ip_headers: vec!["X-Forwarded-For".into(), "CF-Connecting-IP".into()],
            forwarded_headers_trusted_ips: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        let gb_multi = CompiledGeoBlock::compile(&cfg_multi).unwrap().unwrap();
        let mut xri_spoof_hdrs = HeaderMap::new();
        xri_spoof_hdrs.insert("x-real-ip", HeaderValue::from_static("203.0.113.5")); // allowed US
        xri_spoof_hdrs.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.9")); // blocked CN
        match gb_multi.evaluate(trusted_peer, &xri_spoof_hdrs, &no_gw_proxies) {
            GeoBlockOutcome::Block(resp) => {
                assert_eq!(resp.status(), StatusCode::FORBIDDEN);
                assert_eq!(resp.headers().get(HEADER_IP_COUNTRY).unwrap(), "CN");
            }
            GeoBlockOutcome::Allow { .. } => {
                panic!("absent X-Forwarded-For must not fall back to spoofed X-Real-IP")
            }
        }

        // Malformed leftward hop in a higher-priority ipHeader must stop fail-closed at last_valid
        // instead of discarding last_valid and falling through to a lower-priority header.
        let cfg_malformed = GeoBlockConfig {
            database_file_path: db_path.to_string_lossy().into_owned(),
            countries: vec!["US".into()],
            allow_local_requests: false,
            ip_headers: vec!["X-Custom-Client-IP".into(), "CF-Connecting-IP".into()],
            forwarded_headers_trusted_ips: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        let gb_malformed = CompiledGeoBlock::compile(&cfg_malformed).unwrap().unwrap();
        let mut malformed_hdrs = HeaderMap::new();
        // Right hop is a trusted proxy (10.0.0.9), left hop is malformed -> must stop at 10.0.0.9
        // and NOT fall through to CF-Connecting-IP (203.0.113.5 = US).
        malformed_hdrs.insert(
            "x-custom-client-ip",
            HeaderValue::from_static("malformed-hop, 10.0.0.9"),
        );
        malformed_hdrs.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        assert_eq!(
            gb_malformed.resolve_client_ip(trusted_peer, &malformed_hdrs, &no_gw_proxies),
            "10.0.0.9".parse::<IpAddr>().unwrap()
        );
        assert!(matches!(
            gb_malformed.evaluate(trusted_peer, &malformed_hdrs, &no_gw_proxies),
            GeoBlockOutcome::Block(_)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
