use crate::config::ConfigError;
use http::header::{AsHeaderName, HeaderMap};
use ipnet::IpNet;
use std::net::IpAddr;

/// Result of walking a multi-value/comma-separated IP forwarding header right-to-left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderIpWalk {
    /// Header was not present on the request.
    Absent,
    /// Resolved a valid canonical IP (either first untrusted hop or last valid trusted hop).
    Resolved(IpAddr),
    /// Header was present, but failed closed before encountering any valid IP.
    MalformedNoValid,
}

/// Walk all occurrences of `hdr` right-to-left across comma-separated tokens (RFC 9110 §5.3),
/// canonicalizing each IP and stopping fail-closed on any non-UTF-8, empty, or malformed token.
#[inline]
pub(crate) fn walk_ip_header_rtl<K: AsHeaderName>(
    headers: &HeaderMap,
    hdr: K,
    mut is_trusted: impl FnMut(IpAddr) -> bool,
) -> HeaderIpWalk {
    let mut saw_any = false;
    let mut last_valid: Option<IpAddr> = None;
    for val in headers.get_all(hdr).iter().rev() {
        saw_any = true;
        let Ok(raw) = val.to_str() else {
            return last_valid.map_or(HeaderIpWalk::MalformedNoValid, HeaderIpWalk::Resolved);
        };
        for part in raw.rsplit(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return last_valid.map_or(HeaderIpWalk::MalformedNoValid, HeaderIpWalk::Resolved);
            }
            let Ok(ip) = trimmed.parse::<IpAddr>() else {
                // Fail closed: stop walking left past malformed/unknown tokens so a
                // spoofed leftward IP cannot be trusted.
                return last_valid.map_or(HeaderIpWalk::MalformedNoValid, HeaderIpWalk::Resolved);
            };
            let canon = ip.to_canonical();
            last_valid = Some(canon);
            if !is_trusted(canon) {
                return HeaderIpWalk::Resolved(canon);
            }
        }
    }
    if !saw_any {
        HeaderIpWalk::Absent
    } else {
        last_valid.map_or(HeaderIpWalk::MalformedNoValid, HeaderIpWalk::Resolved)
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
    nets: Vec<IpNet>,
}

impl TrustedProxies {
    pub fn compile(entries: &[String]) -> Result<Self, ConfigError> {
        let mut nets = Vec::with_capacity(entries.len());
        for raw in entries {
            let net = crate::util::parse_canonical_ip_net(raw).ok_or_else(|| {
                ConfigError::Compile(format!("invalid trusted_proxies entry '{raw}'"))
            })?;
            nets.push(net);
        }
        Ok(Self { nets })
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    #[inline]
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.nets.iter().any(|net| net.contains(&canonical))
    }

    /// Resolve the real client IP safely:
    /// Only trusts `X-Forwarded-For` / `X-Real-IP` when `peer_ip` belongs to `trusted_proxies`.
    /// Walks all `X-Forwarded-For` headers right-to-left (RFC 9110 §5.3), stopping fail-closed
    /// on any malformed or non-UTF-8 hop, and never falls back to `X-Real-IP` when XFF is present.
    #[inline]
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, headers: &HeaderMap) -> IpAddr {
        let peer_ip = peer_ip.to_canonical();
        if self.nets.is_empty() || !self.is_trusted(peer_ip) {
            return peer_ip;
        }

        match walk_ip_header_rtl(headers, "x-forwarded-for", |ip| self.is_trusted(ip)) {
            HeaderIpWalk::Resolved(ip) => return ip,
            HeaderIpWalk::MalformedNoValid => return peer_ip,
            HeaderIpWalk::Absent => {}
        }

        if let Some(real_ip) = headers
            .get_all("x-real-ip")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return real_ip.to_canonical();
        }

        peer_ip
    }
}
