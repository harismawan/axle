use crate::config::{RateLimitConfig, RateLimitStrategy};
use dashmap::DashMap;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MAX_IP_BUCKETS: usize = 100_000;
const SWEEP_INTERVAL_MS: u64 = 1_000;
const STALE_BUCKET_SECS: u64 = 60;

/// Bucket key for per-IP rate limiting.
/// IPv6 clients are grouped by their /64 network prefix (IPv4-mapped IPv6 normalizes to IPv4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpBucketKey {
    V4(Ipv4Addr),
    V6Prefix(u64),
}

impl IpBucketKey {
    #[inline]
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Self::V4(v4)
                } else {
                    Self::V6Prefix((u128::from(v6) >> 64) as u64)
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

impl BucketState {
    fn new(capacity: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last_refill: now,
        }
    }

    #[inline]
    fn try_acquire(&mut self, rate: f64, capacity: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * rate).min(capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct RateLimiter(RateLimiterInner);

enum RateLimiterInner {
    Global {
        rate: f64,
        capacity: f64,
        bucket: Mutex<BucketState>,
    },
    PerIp {
        rate: f64,
        capacity: f64,
        max_buckets: usize,
        sweep_interval_ms: u64,
        stale_after: Duration,
        epoch: Instant,
        last_sweep_ms: AtomicU64,
        buckets: DashMap<IpBucketKey, BucketState>,
        /// Shared overflow bucket used when `buckets` is saturated at `max_buckets`,
        /// preventing new legitimate clients from being locked out while keeping memory strictly bounded.
        overflow: Mutex<BucketState>,
    },
}

impl RateLimiter {
    pub fn from_config(cfg: &RateLimitConfig) -> Self {
        Self::from_config_with_limits(
            cfg,
            MAX_IP_BUCKETS,
            SWEEP_INTERVAL_MS,
            Duration::from_secs(STALE_BUCKET_SECS),
        )
    }

    fn from_config_with_limits(
        cfg: &RateLimitConfig,
        max_buckets: usize,
        sweep_interval_ms: u64,
        stale_after: Duration,
    ) -> Self {
        let rate = cfg.per_second;
        let capacity = cfg
            .burst
            .map(|b| b as f64)
            .unwrap_or_else(|| rate.ceil().max(1.0));
        let now = Instant::now();

        let inner = match cfg.strategy {
            RateLimitStrategy::Global => RateLimiterInner::Global {
                rate,
                capacity,
                bucket: Mutex::new(BucketState::new(capacity, now)),
            },
            RateLimitStrategy::Ip => RateLimiterInner::PerIp {
                rate,
                capacity,
                max_buckets: max_buckets.max(1),
                sweep_interval_ms,
                stale_after,
                epoch: now,
                last_sweep_ms: AtomicU64::new(0),
                buckets: DashMap::with_capacity(max_buckets.min(1024)),
                overflow: Mutex::new(BucketState::new(capacity, now)),
            },
        };
        Self(inner)
    }

    /// Check whether a request from `client_ip` is permitted.
    /// When the per-IP table reaches its hard `max_buckets` cap, stale buckets are swept
    /// at most once per `sweep_interval_ms`; if still full, unknown IPs are routed through a
    /// shared overflow token bucket (using the configured `per_second` and `burst`) in O(1)
    /// without allocating unbounded entries or locking out new legitimate clients.
    #[inline]
    pub fn check(&self, client_ip: IpAddr) -> bool {
        let now = Instant::now();
        match &self.0 {
            RateLimiterInner::Global {
                rate,
                capacity,
                bucket,
            } => bucket.lock().try_acquire(*rate, *capacity, now),
            RateLimiterInner::PerIp {
                rate,
                capacity,
                max_buckets,
                sweep_interval_ms,
                stale_after,
                epoch,
                last_sweep_ms,
                buckets,
                overflow,
            } => {
                let key = IpBucketKey::from_ip(client_ip);

                // Fast path: existing bucket
                if let Some(mut entry) = buckets.get_mut(&key) {
                    return entry.try_acquire(*rate, *capacity, now);
                }

                // Hard memory cap: sweep at most once per sweep_interval_ms; route overflow IPs to shared bucket
                if buckets.len() >= *max_buckets {
                    let now_ms = epoch.elapsed().as_millis() as u64;
                    let last = last_sweep_ms.load(Ordering::Acquire);
                    if now_ms.saturating_sub(last) >= *sweep_interval_ms
                        && last_sweep_ms
                            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    {
                        let stale_limit = *stale_after;
                        buckets.retain(|_, v| now.saturating_duration_since(v.last_refill) < stale_limit);
                    }

                    if buckets.len() >= *max_buckets {
                        return overflow.lock().try_acquire(*rate, *capacity, now);
                    }
                }

                let mut entry = buckets
                    .entry(key)
                    .or_insert_with(|| BucketState::new(*capacity, now));
                entry.try_acquire(*rate, *capacity, now)
            }
        }
    }

    #[cfg(test)]
    fn bucket_count(&self) -> usize {
        match &self.0 {
            RateLimiterInner::Global { .. } => 1,
            RateLimiterInner::PerIp { buckets, .. } => buckets.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn ip_cfg(per_second: f64, burst: u32) -> RateLimitConfig {
        RateLimitConfig {
            disabled: false,
            per_second,
            burst: Some(burst),
            strategy: RateLimitStrategy::Ip,
        }
    }

    #[test]
    fn ipv6_clients_share_bucket_by_slash_64_prefix() {
        let rl = RateLimiter::from_config(&ip_cfg(1.0, 2));
        let ip1: IpAddr = "2001:db8:abcd:0001::1".parse().unwrap();
        let ip2: IpAddr = "2001:db8:abcd:0001:ffff:ffff:ffff:ffff".parse().unwrap();
        let other_net: IpAddr = "2001:db8:abcd:0002::1".parse().unwrap();

        assert!(rl.check(ip1));
        assert!(rl.check(ip2));
        // Third call from same /64 is rate limited
        assert!(!rl.check(ip1));
        assert_eq!(rl.bucket_count(), 1);

        // Different /64 gets its own bucket
        assert!(rl.check(other_net));
        assert_eq!(rl.bucket_count(), 2);
    }

    #[test]
    fn ipv4_mapped_ipv6_normalizes_to_ipv4_key() {
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6407));
        assert_eq!(IpBucketKey::from_ip(v4), IpBucketKey::from_ip(mapped));
    }

    #[test]
    fn hard_cap_routes_overflow_ips_to_shared_bucket_and_sweeps_when_stale() {
        let rl = RateLimiter::from_config_with_limits(
            &ip_cfg(10.0, 2),
            3,
            20,
            Duration::from_millis(30),
        );

        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let c: IpAddr = "10.0.0.3".parse().unwrap();
        let d: IpAddr = "10.0.0.4".parse().unwrap();
        let e: IpAddr = "10.0.0.5".parse().unwrap();

        assert!(rl.check(a));
        assert!(rl.check(b));
        assert!(rl.check(c));
        assert_eq!(rl.bucket_count(), 3);

        // Table is full with active entries: unknown IPs share the overflow bucket (burst=2)
        // instead of failing closed, while map size stays strictly capped at 3.
        assert!(rl.check(d), "first overflow IP must not be locked out");
        assert!(rl.check(e), "second overflow IP consumes shared overflow burst");
        assert!(!rl.check(d), "shared overflow bucket enforces configured burst limit");
        assert_eq!(rl.bucket_count(), 3);

        // Existing tracked IP still has its own independent bucket unaffected by overflow
        assert!(rl.check(a));

        // Wait past stale_after and sweep_interval_ms so b and c expire and d gets a tracked slot
        std::thread::sleep(Duration::from_millis(45));
        assert!(rl.check(d));
        assert!(rl.bucket_count() <= 3);
    }
}
