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
                nets.push(net);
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
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.nets.iter().any(|net| net.contains(&canonical))
    }

    /// Resolve the real client IP safely:
    /// Only trusts `X-Forwarded-For` / `X-Real-IP` when `peer_ip` belongs to `trusted_proxies`.
    /// Walks `X-Forwarded-For` right-to-left and returns the first untrusted hop.
    #[inline]
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, headers: &HeaderMap) -> IpAddr {
        if self.nets.is_empty() || !self.is_trusted(peer_ip) {
            return peer_ip;
        }

        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let mut last_valid = None;
            for part in xff.rsplit(',') {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    last_valid = Some(ip);
                    if !self.is_trusted(ip) {
                        return ip;
                    }
                }
            }
            if let Some(ip) = last_valid {
                return ip;
            }
        }

        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return real_ip;
        }

        peer_ip
    }
}
