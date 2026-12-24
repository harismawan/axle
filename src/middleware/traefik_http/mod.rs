//! Native zero-dependency Traefik v3 HTTP middlewares for Pangolin/Axle.
//!
//! Includes:
//! - `ipAllowList` / `ipWhiteList`
//! - `basicAuth` (`{SHA}`, `{SHA256}`, `$apr1$`, `$2a$`/`$2b$`/`$2y$` bcrypt)
//! - `digestAuth` (RFC 2617/7616 MD5 & SHA-256 with HMAC-signed stateless nonces)
//! - `forwardAuth`
//! - `grpcWeb` (gRPC-Web to gRPC translation)
//! - `inFlightReq` (RAII Drop guard concurrency limiter)
//! - `errors` (custom error pages from backend services)
//! - `headers` request-time checks (`allowedHosts`, `sslProxyHeaders`-gated HSTS/HPKP)
//! - Shared IP strategy, bounded regular-file reader, `passTLSClientCert` options, and RFC 1321 MD5.

pub mod basic_auth;
pub mod bcrypt;
pub mod digest_auth;
pub mod errors;
pub mod forward_auth;
pub mod grpc_web;
pub mod in_flight;
pub mod ip_allow_list;
pub mod secure_headers;

use crate::pangolin::traefik_types::{
    TraefikDistinguishedName, TraefikIpStrategy, TraefikPassTlsClientCert,
    TraefikPassTlsClientCertInfo,
};
pub(crate) use crate::util::is_hop_by_hop_or_framing;
use crate::util::{IpSet, ZeroizingBytes};
use http::header::{HeaderMap, HeaderName};
use ipnet::IpNet;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

/// Maximum size of a local `usersFile` read from disk (1 MiB).
pub(crate) const MAX_USERS_FILE_BYTES: u64 = 1024 * 1024;

/// Safely read a bounded regular file from disk: opens with `O_NONBLOCK` on Unix so named pipes
/// (FIFOs) never hang `open(2)`, verifies `meta.is_file()` (rejecting `/dev/zero`, FIFOs, sockets,
/// and directories), and caps reads at `max_bytes`. The contents are cleared when dropped.
pub(crate) fn read_bounded_regular_file(
    path: &Path,
    label: &str,
    max_bytes: u64,
) -> Result<ZeroizingBytes, String> {
    crate::util::read_bounded_regular_file(path, label, max_bytes, true)
        .map(ZeroizingBytes::new)
        .map_err(|e| e.to_string())
}

/// Load trimmed htpasswd-style user entries from inline `users` plus an optional `@file`-only
/// `usersFile` (rejecting remote `@http` paths, non-regular files, oversized files, and invalid UTF-8).
pub(crate) fn load_users_entries(
    users: &[String],
    users_file: Option<&str>,
    allow_users_file: bool,
    middleware_label: &str,
) -> Result<Vec<String>, String> {
    let mut raw_entries: Vec<String> = Vec::new();
    for u in users {
        let trimmed = u.trim();
        if !trimmed.is_empty() {
            raw_entries.push(trimmed.to_string());
        }
    }
    if let Some(uf) = users_file.map(str::trim).filter(|s| !s.is_empty()) {
        let file_label = format!("{middleware_label}.usersFile");
        if !allow_users_file {
            return Err(format!(
                "{file_label} is disallowed in remote @http config (only allowed in local @file)"
            ));
        }
        let bytes = read_bounded_regular_file(Path::new(uf), &file_label, MAX_USERS_FILE_BYTES)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| format!("{file_label} '{uf}' is not valid UTF-8"))?;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            raw_entries.push(trimmed.to_string());
        }
    }
    if raw_entries.is_empty() {
        return Err(format!(
            "{middleware_label} requires at least one user entry"
        ));
    }
    Ok(raw_entries)
}

/// Constant-time byte-slice equality using `aws-lc-rs`.
#[inline]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// Parse a Traefik Go-style duration (e.g. `"100ms"`, `"1s"`, `"5m"`, `"1h30m"`) or plain
/// integer/float seconds (e.g. `"60"`). Rejects negative, NaN, zero (when `!allow_zero`), or
/// durations exceeding `MAX_SAFE_DURATION`.
pub(crate) fn parse_traefik_duration(raw: &str, allow_zero: bool) -> Result<Duration, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty duration".to_string());
    }
    if trimmed.len() > 64 {
        return Err("duration is too long".to_string());
    }
    let dur = match crate::config::duration::parse_duration(trimmed) {
        Ok(d) => d,
        Err(orig_err) => {
            if let Some(d) = crate::config::duration::parse_go_duration(trimmed) {
                d
            } else if let Ok(secs) = trimmed.parse::<u64>() {
                Duration::from_secs(secs)
            } else {
                return Err(orig_err);
            }
        }
    };
    if !allow_zero && dur.is_zero() {
        return Err("duration must be > 0".to_string());
    }
    if dur > crate::config::duration::MAX_SAFE_DURATION {
        return Err("duration exceeds maximum safe limit".to_string());
    }
    Ok(dur)
}

/// Parse a single IP or CIDR string into a canonical `IpNet` (converting IPv4-mapped IPv6 to IPv4).
pub(crate) fn parse_canonical_ip_net(raw: &str) -> Result<IpNet, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty IP/CIDR entry".to_string());
    }
    crate::util::parse_canonical_ip_net(trimmed)
        .ok_or_else(|| format!("invalid IP/CIDR '{trimmed}'"))
}

/// Compiled Traefik `ipStrategy` (`depth` or `excludedIPs`, or default peer/client IP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledIpStrategy {
    Default,
    Depth(usize),
    ExcludedIps(std::sync::Arc<IpSet>),
}

impl CompiledIpStrategy {
    pub fn compile(cfg: Option<&TraefikIpStrategy>) -> Result<Self, String> {
        let Some(cfg) = cfg else {
            return Ok(Self::Default);
        };
        if let Some(depth) = cfg.depth {
            if depth > 0 {
                return Ok(Self::Depth(depth));
            }
        }
        if !cfg.excluded_ips.is_empty() {
            let excluded = cfg.excluded_ips.iter();
            let excluded = excluded.map(|raw| parse_canonical_ip_net(raw));
            let excluded = excluded.collect::<Result<IpSet, _>>()?;
            return Ok(Self::ExcludedIps(excluded.into()));
        }
        Ok(Self::Default)
    }

    /// Resolve the effective canonical client IP according to the compiled strategy.
    ///
    /// Security invariant:
    /// - `Depth(d)` only trusts `X-Forwarded-For` when `is_l7_trusted == true`; direct untrusted
    ///   peers are treated as a single-hop chain `[peer_ip]` (only `depth == 1` yields `peer_ip`).
    /// - `ExcludedIps(excluded)` only walks `X-Forwarded-For` when `is_l7_trusted == true` OR
    ///   `peer_ip` itself matches `excluded`; untrusted direct peers always resolve to `peer_ip`.
    pub fn extract_ip(
        &self,
        peer_ip: IpAddr,
        client_ip: IpAddr,
        is_l7_trusted: bool,
        headers: &HeaderMap,
    ) -> Option<IpAddr> {
        let canon_peer = peer_ip.to_canonical();
        match self {
            Self::Default => Some(client_ip.to_canonical()),
            Self::Depth(depth) => {
                if !is_l7_trusted {
                    return if *depth == 1 { Some(canon_peer) } else { None };
                }
                let mut seen = 0usize;
                for hv in headers.get_all("x-forwarded-for").iter().rev() {
                    let Ok(raw) = hv.to_str() else {
                        return None;
                    };
                    for part in raw.rsplit(',') {
                        let trimmed = part.trim();
                        if trimmed.is_empty() {
                            return None;
                        }
                        let ip = trimmed.parse::<IpAddr>().ok()?.to_canonical();
                        seen += 1;
                        if seen == *depth {
                            return Some(ip);
                        }
                    }
                }
                None
            }
            Self::ExcludedIps(excluded) => {
                if !(is_l7_trusted || excluded.contains(canon_peer)) {
                    return Some(canon_peer);
                }
                for hv in headers.get_all("x-forwarded-for").iter().rev() {
                    let Ok(raw) = hv.to_str() else {
                        return None;
                    };
                    for part in raw.rsplit(',') {
                        let trimmed = part.trim();
                        if trimmed.is_empty() {
                            return None;
                        }
                        let ip = trimmed.parse::<IpAddr>().ok()?.to_canonical();
                        if !excluded.contains(ip) {
                            return Some(ip);
                        }
                    }
                }
                Some(canon_peer)
            }
        }
    }
}

/// Validate a header name is a valid HTTP header and not hop-by-hop/framing.
pub(crate) fn parse_safe_header_name(raw: &str, label: &str) -> Result<HeaderName, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("empty {label}"));
    }
    let hn = HeaderName::from_bytes(trimmed.as_bytes())
        .map_err(|e| format!("invalid {label} '{trimmed}': {e}"))?;
    if is_hop_by_hop_or_framing(hn.as_str()) {
        return Err(format!("forbidden hop-by-hop/framing {label} '{trimmed}'"));
    }
    Ok(hn)
}

/// Validate & escape a header parameter string for quoted-string contexts (`WWW-Authenticate`).
pub(crate) fn escape_quoted_header_param(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f || !b.is_ascii()) {
        return Err("header parameter contains invalid control or non-ASCII bytes".to_string());
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    Ok(out)
}

/// Compiled `passTLSClientCert` middleware configuration.
#[derive(Debug, Clone, Default)]
pub struct CompiledPassTlsClientCert {
    pub pem: bool,
    pub info: Option<CompiledPassTlsClientCertInfo>,
}

#[derive(Debug, Clone, Default)]
pub struct CompiledPassTlsClientCertInfo {
    pub not_after: bool,
    pub not_before: bool,
    pub sans: bool,
    pub serial_number: bool,
    pub subject: Option<CompiledDistinguishedName>,
    pub issuer: Option<CompiledDistinguishedName>,
}

#[derive(Debug, Clone, Default)]
pub struct CompiledDistinguishedName {
    pub country: bool,
    pub province: bool,
    pub locality: bool,
    pub organization: bool,
    pub organizational_unit: bool,
    pub common_name: bool,
    pub serial_number: bool,
    pub domain_component: bool,
}

impl CompiledDistinguishedName {
    pub fn from_traefik(dn: &TraefikDistinguishedName) -> Self {
        Self {
            country: dn.country.unwrap_or(false),
            province: dn.province.unwrap_or(false),
            locality: dn.locality.unwrap_or(false),
            organization: dn.organization.unwrap_or(false),
            organizational_unit: dn.organizational_unit.unwrap_or(false),
            common_name: dn.common_name.unwrap_or(false),
            serial_number: dn.serial_number.unwrap_or(false),
            domain_component: dn.domain_component.unwrap_or(false),
        }
    }

    pub fn allows_attr(&self, key_upper: &str) -> bool {
        match key_upper {
            "C" => self.country,
            "ST" => self.province,
            "L" => self.locality,
            "O" => self.organization,
            "OU" => self.organizational_unit,
            "CN" => self.common_name,
            "SERIALNUMBER" => self.serial_number,
            "DC" => self.domain_component,
            _ => false,
        }
    }
}

impl CompiledPassTlsClientCert {
    pub fn from_traefik(cfg: &TraefikPassTlsClientCert) -> Self {
        let info = cfg.info.as_ref().map(|i: &TraefikPassTlsClientCertInfo| {
            CompiledPassTlsClientCertInfo {
                not_after: i.not_after.unwrap_or(false),
                not_before: i.not_before.unwrap_or(false),
                sans: i.sans.unwrap_or(false),
                serial_number: i.serial_number.unwrap_or(false),
                subject: i
                    .subject
                    .as_ref()
                    .map(CompiledDistinguishedName::from_traefik),
                issuer: i
                    .issuer
                    .as_ref()
                    .map(CompiledDistinguishedName::from_traefik),
            }
        });
        Self {
            pem: cfg.pem.unwrap_or(false),
            info,
        }
    }
}

/// Pure-Rust RFC 1321 MD5 digest (used for Apache `$apr1$` basicAuth and RFC 2617 digestAuth).
pub(crate) fn md5_digest(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9).next_multiple_of(64));
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut m = [0u32; 16];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*word);
        }
        let mut a = a0;
        let mut b = b0;
        let mut c = c0;
        let mut d = d0;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub(crate) fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    crate::util::hex_encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(
            bytes_to_lower_hex(&md5_digest(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            bytes_to_lower_hex(&md5_digest(b"a")),
            "0cc175b9c0f1b6a831c399e269772661"
        );
        assert_eq!(
            bytes_to_lower_hex(&md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            bytes_to_lower_hex(&md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            bytes_to_lower_hex(&md5_digest(b"abcdefghijklmnopqrstuvwxyz")),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            bytes_to_lower_hex(&md5_digest(
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            )),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
    }

    #[test]
    fn contents_of_users_files_are_cleared() {
        use crate::util::CLEARED_BYTES;
        let path = std::env::temp_dir().join(format!("axle_users_{}", std::process::id()));
        for (contents, is_ok) in [(&b"# x\nu:$apr1$x$y\n"[..], true), (b"u:\xff", false)] {
            std::fs::write(&path, contents).unwrap();
            let before = CLEARED_BYTES.get();
            let entries = load_users_entries(&[], path.to_str(), true, "basicAuth");
            assert_eq!(entries.is_ok(), is_ok);
            assert_eq!(CLEARED_BYTES.get() - before, contents.len());
        }
        let _ = std::fs::remove_file(&path);
    }
}
