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
        is_l7_trusted: bool,
        headers: &HeaderMap,
    ) -> Result<(), StatusCode> {
        let Some(ip) = self
            .ip_strategy
            .extract_ip(peer_ip, client_ip, is_l7_trusted, headers)
        else {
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

        assert!(mw.check(v4, v4, false, &headers).is_ok());
        assert!(mw.check(v4_mapped, v4_mapped, false, &headers).is_ok());
        assert_eq!(
            mw.check(denied, denied, false, &headers),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            mw.check(v6_denied, v6_denied, false, &headers),
            Err(StatusCode::FORBIDDEN)
        );
    }

    #[test]
    fn depth_and_excluded_ips_strategies_block_untrusted_xff_spoofing() {
        let depth_mw = CompiledIpAllowList::compile(&TraefikIpAllowList {
            source_range: vec!["10.20.0.0/16".into()],
            ip_strategy: Some(TraefikIpStrategy {
                depth: Some(2),
                excluded_ips: Vec::new(),
            }),
            reject_status_code: Some(404),
        })
        .unwrap();

        let trusted_peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let untrusted_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.20.1.2, 172.16.0.1"),
        );

        // Trusted proxy honors XFF depth
        assert!(depth_mw.check(trusted_peer, trusted_peer, true, &h).is_ok());
        // Direct untrusted peer CANNOT spoof XFF to bypass depth=2
        assert_eq!(
            depth_mw.check(untrusted_peer, untrusted_peer, false, &h),
            Err(StatusCode::NOT_FOUND)
        );

        // depth=1 on untrusted peer only evaluates peer_ip itself (ignoring forged XFF)
        let depth1_mw = CompiledIpAllowList::compile(&TraefikIpAllowList {
            source_range: vec!["10.20.0.0/16".into()],
            ip_strategy: Some(TraefikIpStrategy {
                depth: Some(1),
                excluded_ips: Vec::new(),
            }),
            reject_status_code: Some(403),
        })
        .unwrap();
        let mut h_spoof = HeaderMap::new();
        h_spoof.insert("x-forwarded-for", HeaderValue::from_static("10.20.1.2"));
        assert_eq!(
            depth1_mw.check(untrusted_peer, untrusted_peer, false, &h_spoof),
            Err(StatusCode::FORBIDDEN)
        );
        let allowed_peer = IpAddr::V4(Ipv4Addr::new(10, 20, 5, 6));
        assert!(depth1_mw
            .check(allowed_peer, allowed_peer, false, &HeaderMap::new())
            .is_ok());

        let mut h_short = HeaderMap::new();
        h_short.insert("x-forwarded-for", HeaderValue::from_static("10.20.1.2"));
        assert_eq!(
            depth_mw.check(trusted_peer, trusted_peer, true, &h_short),
            Err(StatusCode::NOT_FOUND)
        );

        let excl_mw = CompiledIpAllowList::compile(&TraefikIpAllowList {
            source_range: vec!["10.20.0.0/16".into()],
            ip_strategy: Some(TraefikIpStrategy {
                depth: None,
                excluded_ips: vec!["172.16.0.0/12".into()],
            }),
            reject_status_code: None,
        })
        .unwrap();
        // Peer inside excludedIPs (or L7-trusted proxy) can walk XFF
        let excluded_peer = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1));
        assert!(excl_mw
            .check(excluded_peer, excluded_peer, false, &h)
            .is_ok());
        assert!(excl_mw.check(trusted_peer, trusted_peer, true, &h).is_ok());
        // Direct untrusted peer NOT in excludedIPs CANNOT spoof XFF!
        assert_eq!(
            excl_mw.check(untrusted_peer, untrusted_peer, false, &h),
            Err(StatusCode::FORBIDDEN)
        );
    }
}
