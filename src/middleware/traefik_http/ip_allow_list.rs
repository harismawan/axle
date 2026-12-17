//! Native Traefik `ipAllowList` / `ipWhiteList` HTTP middleware.

use super::{parse_canonical_ip_net, CompiledIpStrategy};
use crate::pangolin::traefik_types::TraefikIpAllowList;
use http::header::HeaderMap;
use http::StatusCode;
use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct CompiledIpAllowList {
    source_range: Vec<IpNet>,
    ip_strategy: CompiledIpStrategy,
    reject_status_code: StatusCode,
}

impl CompiledIpAllowList {
    pub fn compile(cfg: &TraefikIpAllowList) -> Result<Self, String> {
        if cfg.source_range.is_empty() {
            return Err("ipAllowList sourceRange must not be empty".to_string());
        }
        let mut source_range = Vec::with_capacity(cfg.source_range.len());
        for raw in &cfg.source_range {
            source_range.push(parse_canonical_ip_net(raw)?);
        }
        let ip_strategy = CompiledIpStrategy::compile(cfg.ip_strategy.as_ref())?;
        let reject_status_code = match cfg.reject_status_code {
            Some(code) => StatusCode::from_u16(code)
                .map_err(|_| format!("invalid ipAllowList rejectStatusCode '{code}'"))?,
            None => StatusCode::FORBIDDEN,
        };
        Ok(Self {
            source_range,
            ip_strategy,
            reject_status_code,
        })
    }

    /// Returns `Ok(())` if the resolved canonical client IP is allowed, or `Err(reject_status_code)`.
    #[inline]
    pub fn check(
        &self,
        peer_ip: IpAddr,
        client_ip: IpAddr,
        headers: &HeaderMap,
    ) -> Result<(), StatusCode> {
        let Some(ip) = self.ip_strategy.extract_ip(peer_ip, client_ip, headers) else {
            return Err(self.reject_status_code);
        };
        if self.source_range.iter().any(|net| net.contains(&ip)) {
            Ok(())
        } else {
            Err(self.reject_status_code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pangolin::traefik_types::TraefikIpStrategy;
    use http::header::HeaderValue;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6_and_fails_closed_on_invalid_or_empty() {
        assert!(CompiledIpAllowList::compile(&TraefikIpAllowList::default()).is_err());
        assert!(CompiledIpAllowList::compile(&TraefikIpAllowList {
            source_range: vec!["not-a-cidr".into()],
            ..Default::default()
        })
        .is_err());

        let mw = CompiledIpAllowList::compile(&TraefikIpAllowList {
            source_range: vec!["::ffff:10.0.0.0/104".into(), "192.168.1.5".into()],
            ip_strategy: None,
            reject_status_code: Some(403),
        })
        .unwrap();

        let headers = HeaderMap::new();
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        let v4_mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 5).to_ipv6_mapped());
        let denied = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let v6_denied = IpAddr::V6(Ipv6Addr::LOCALHOST);

        assert!(mw.check(v4, v4, &headers).is_ok());
        assert!(mw.check(v4_mapped, v4_mapped, &headers).is_ok());
        assert_eq!(mw.check(denied, denied, &headers), Err(StatusCode::FORBIDDEN));
        assert_eq!(
            mw.check(v6_denied, v6_denied, &headers),
            Err(StatusCode::FORBIDDEN)
        );
    }

    #[test]
    fn depth_and_excluded_ips_strategies_and_custom_status() {
        let depth_mw = CompiledIpAllowList::compile(&TraefikIpAllowList {
            source_range: vec!["10.20.0.0/16".into()],
            ip_strategy: Some(TraefikIpStrategy {
                depth: Some(2),
                excluded_ips: Vec::new(),
            }),
            reject_status_code: Some(404),
        })
        .unwrap();

        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("10.20.1.2, 172.16.0.1"));
        assert!(depth_mw.check(peer, peer, &h).is_ok());

        let mut h_short = HeaderMap::new();
        h_short.insert("x-forwarded-for", HeaderValue::from_static("10.20.1.2"));
        assert_eq!(depth_mw.check(peer, peer, &h_short), Err(StatusCode::NOT_FOUND));

        let excl_mw = CompiledIpAllowList::compile(&TraefikIpAllowList {
            source_range: vec!["10.20.0.0/16".into()],
            ip_strategy: Some(TraefikIpStrategy {
                depth: None,
                excluded_ips: vec!["172.16.0.0/12".into()],
            }),
            reject_status_code: None,
        })
        .unwrap();
        assert!(excl_mw.check(peer, peer, &h).is_ok());
    }
}
