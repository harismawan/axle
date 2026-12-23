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

mod mmdb;
pub use mmdb::MmdbReader;
#[cfg(test)]
use mmdb::{build_synthetic_mmdb, build_synthetic_mmdb_with_field};

use crate::middleware::trusted_proxy::{walk_ip_header_rtl, HeaderIpWalk, TrustedProxies};
use crate::proxy::l7::{full_body, ProxyBody};
use crate::util::read_bounded_regular_file;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use http::{Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tracing::{debug, info, warn};

/// Maximum `.mmdb` file size loaded from disk (128 MiB).
pub(crate) const MAX_MMDB_FILE_BYTES: u64 = 128 * 1024 * 1024;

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
    let owned_path = path.to_path_buf();
    let metadata = move || std::fs::metadata(owned_path);
    let meta = crate::core::storage::with_timeout(path, metadata)
        .ok()?
        .ok()?;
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
        let raw =
            read_bounded_regular_file(&db_path, "databaseFilePath", MAX_MMDB_FILE_BYTES, true)
                .map_err(|e| e.to_string())?;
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
                ip_version = reader.ip_version(),
                node_count = reader.node_count(),
                record_size = reader.record_size(),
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
    match walk_ip_header_rtl(headers, hdr_name, |ip| trusted_proxies.is_trusted(ip)) {
        HeaderIpWalk::Resolved(ip) => Some(ip),
        _ => None,
    }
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

#[cfg(test)]
mod tests {
    use super::mmdb::{
        write_mmdb_control, write_mmdb_pointer, write_mmdb_string, write_mmdb_u16, write_mmdb_u32,
        MMDB_METADATA_MARKER,
    };
    use super::*;
    use ipnet::IpNet;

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
