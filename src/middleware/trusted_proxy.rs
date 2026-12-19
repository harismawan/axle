use crate::config::ConfigError;
use http::header::HeaderMap;
use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
    nets: Vec<IpNet>,
}

impl TrustedProxies {
    pub fn compile(entries: &[String]) -> Result<Self, ConfigError> {
        let mut nets = Vec::with_capacity(entries.len());
        for raw in entries {
            if let Ok(net) = raw.parse::<IpNet>() {
                nets.push(crate::util::canonicalize_ip_net(net));
            } else if let Ok(ip) = raw.parse::<IpAddr>() {
                nets.push(IpNet::from(ip.to_canonical()));
            } else {
                return Err(ConfigError::Compile(format!(
                    "invalid trusted_proxies entry '{raw}'"
                )));
            }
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

        let mut saw_xff = false;
        let mut last_valid = None;
        for hdr in headers.get_all("x-forwarded-for").iter().rev() {
            saw_xff = true;
            let Ok(xff) = hdr.to_str() else {
                return last_valid.unwrap_or(peer_ip);
            };
            for part in xff.rsplit(',') {
                let Ok(ip) = part.trim().parse::<IpAddr>() else {
                    // Fail closed: stop walking left past malformed/unknown tokens so a
                    // spoofed leftward IP cannot be trusted.
                    return last_valid.unwrap_or(peer_ip);
                };
                let ip = ip.to_canonical();
                last_valid = Some(ip);
                if !self.is_trusted(ip) {
                    return ip;
                }
            }
        }
        if saw_xff {
            return last_valid.unwrap_or(peer_ip);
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
