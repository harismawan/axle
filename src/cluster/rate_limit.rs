use crate::cluster::{id_hash, ClusterHandle, RedisStore};
use crate::config::{ClusterRateLimitMode, RateLimitConfig, RateLimitStrategy};
use crate::metrics::Metrics;
use crate::middleware::rate_limit::{IpBucketKey, RateLimiter};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

/// Effective burst capacity matching `RateLimiter::from_config`.
pub(crate) fn effective_burst(cfg: &RateLimitConfig) -> u64 {
    cfg.burst
        .map(|b| b as u64)
        .unwrap_or_else(|| cfg.per_second.ceil().max(1.0) as u64)
        .max(1)
}

/// Stable cross-pod scope identifier for a rate-limit rule.
pub fn scope_id(method: &str, path: Option<&str>, cfg: &RateLimitConfig) -> String {
    let path_part = path.unwrap_or("__global__");
    let rate_bits = cfg.per_second.to_bits().to_be_bytes();
    let burst_bytes = effective_burst(cfg).to_be_bytes();
    let strategy_bytes: &[u8] = match cfg.strategy {
        RateLimitStrategy::Global => b"global",
        RateLimitStrategy::Ip => b"ip",
    };
    id_hash(&[
        method.as_bytes(),
        path_part.as_bytes(),
        &rate_bits,
        &burst_bytes,
        strategy_bytes,
    ])
}

/// Redis-backed distributed rate limiter wrapping a local `RateLimiter` for fallback.
pub struct ClusterRateLimiter {
    local: Arc<RateLimiter>,
    store: Arc<RedisStore>,
    metrics: Arc<Metrics>,
    scope_id: String,
    global_key: String,
    strategy: RateLimitStrategy,
    interval: Duration,
    tolerance: Duration,
    mode: ClusterRateLimitMode,
}

impl ClusterRateLimiter {
    pub fn new(
        local: Arc<RateLimiter>,
        handle: &Arc<ClusterHandle>,
        scope_id: String,
        cfg: &RateLimitConfig,
        mode: ClusterRateLimitMode,
    ) -> Arc<Self> {
        let interval_us = (1_000_000.0 / cfg.per_second)
            .round()
            .clamp(1.0, u64::MAX as f64) as u64;
        let interval = Duration::from_micros(interval_us);
        let burst = effective_burst(cfg);
        let tolerance = Duration::from_micros(interval_us.saturating_mul(burst));
        let global_key = handle.store.key("rl", &scope_id, "");

        Arc::new(Self {
            local,
            store: Arc::clone(&handle.store),
            metrics: Arc::clone(&handle.metrics),
            scope_id,
            global_key,
            strategy: cfg.strategy,
            interval,
            tolerance,
            mode,
        })
    }

    #[inline]
    pub fn local(&self) -> &Arc<RateLimiter> {
        &self.local
    }

    fn key_for_ip(&self, client_ip: IpAddr) -> String {
        let suffix = match IpBucketKey::from_ip(client_ip) {
            IpBucketKey::V4(v4) => format!(":{v4}"),
            IpBucketKey::V6Prefix(prefix) => {
                format!(":{}/64", Ipv6Addr::from(u128::from(prefix) << 64))
            }
        };
        self.store.key("rl", &self.scope_id, &suffix)
    }

    pub async fn check(&self, client_ip: IpAddr) -> bool {
        match self.mode {
            // Task 4: dispatch Batched to local admit + async settle.
            ClusterRateLimitMode::Exact | ClusterRateLimitMode::Batched => {
                self.check_exact(client_ip).await
            }
        }
    }

    async fn check_exact(&self, client_ip: IpAddr) -> bool {
        if !self.store.is_available() {
            self.metrics.inc_cluster_fallback("rate_limit");
            return self.local.check(client_ip);
        }

        let ip_key;
        let key: &str = match self.strategy {
            RateLimitStrategy::Global => &self.global_key,
            RateLimitStrategy::Ip => {
                ip_key = self.key_for_ip(client_ip);
                &ip_key
            }
        };

        match self
            .store
            .gcra(key, self.interval, self.tolerance, 1, false)
            .await
        {
            Ok(reply) => reply.allowed,
            Err(_) => {
                self.metrics.inc_cluster_fallback("rate_limit");
                self.local.check(client_ip)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClusterConfig, ClusterRedisConfig};
    use std::net::Ipv4Addr;

    fn rl_cfg(per_second: f64, burst: Option<u32>, strategy: RateLimitStrategy) -> RateLimitConfig {
        RateLimitConfig {
            disabled: false,
            per_second,
            burst,
            strategy,
            overflow_multiplier: 10,
            cluster_mode: None,
        }
    }

    #[test]
    fn scope_id_distinguishes_route_and_config_fields() {
        let base = rl_cfg(10.0, Some(5), RateLimitStrategy::Global);
        let global_id = scope_id("", None, &base);
        let ep_id = scope_id("GET", Some("/v1/a"), &base);
        let post_id = scope_id("POST", Some("/v1/a"), &base);
        let other_path = scope_id("GET", Some("/v1/b"), &base);
        let other_rate = scope_id(
            "GET",
            Some("/v1/a"),
            &rl_cfg(20.0, Some(5), RateLimitStrategy::Global),
        );
        let other_burst = scope_id(
            "GET",
            Some("/v1/a"),
            &rl_cfg(10.0, Some(6), RateLimitStrategy::Global),
        );
        let other_strategy = scope_id(
            "GET",
            Some("/v1/a"),
            &rl_cfg(10.0, Some(5), RateLimitStrategy::Ip),
        );

        assert_eq!(ep_id, scope_id("GET", Some("/v1/a"), &base));
        assert_ne!(global_id, ep_id);
        assert_ne!(ep_id, post_id);
        assert_ne!(ep_id, other_path);
        assert_ne!(ep_id, other_rate);
        assert_ne!(ep_id, other_burst);
        assert_ne!(ep_id, other_strategy);
    }

    #[test]
    fn redis_key_formats_global_ipv4_mapped_and_ipv6_slash_64() {
        let cluster_cfg = ClusterConfig {
            enabled: true,
            redis: ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".to_string(),
                key_prefix: "p:".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let handle = ClusterHandle::start(&cluster_cfg, Arc::new(Metrics::new())).unwrap();
        let cfg = rl_cfg(5.0, Some(10), RateLimitStrategy::Ip);
        let local = Arc::new(RateLimiter::from_config(&cfg));
        let sid = "deadbeef".to_string();
        let limiter =
            ClusterRateLimiter::new(local, &handle, sid, &cfg, ClusterRateLimitMode::Exact);

        assert_eq!(limiter.global_key, "p:rl:{deadbeef}");

        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6407));
        assert_eq!(limiter.key_for_ip(v4), "p:rl:{deadbeef}:198.51.100.7");
        assert_eq!(limiter.key_for_ip(mapped), "p:rl:{deadbeef}:198.51.100.7");

        let v6_a: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:1:ffff:ffff:ffff:ffff".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:abcd:2::1".parse().unwrap();
        assert_eq!(limiter.key_for_ip(v6_a), limiter.key_for_ip(v6_b));
        assert_eq!(
            limiter.key_for_ip(v6_a),
            "p:rl:{deadbeef}:2001:db8:abcd:1::/64"
        );
        assert_ne!(limiter.key_for_ip(v6_a), limiter.key_for_ip(v6_other));
    }
}
