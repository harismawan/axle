use crate::config::{RateLimitConfig, RateLimitStrategy};
use dashmap::DashMap;
use parking_lot::Mutex;
use std::net::IpAddr;
use std::time::Instant;

const MAX_IP_BUCKETS: usize = 100_000;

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
        buckets: DashMap<IpAddr, BucketState>,
    },
}

impl RateLimiter {
    pub fn from_config(cfg: &RateLimitConfig) -> Self {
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
                buckets: DashMap::with_capacity(1024),
            },
        };
        Self(inner)
    }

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
                buckets,
            } => {
                // Fast path: existing IP bucket
                if let Some(mut entry) = buckets.get_mut(&client_ip) {
                    return entry.try_acquire(*rate, *capacity, now);
                }

                // Prevent unbounded memory growth under spoofed IP floods
                if buckets.len() >= MAX_IP_BUCKETS {
                    buckets.retain(|_, v| {
                        now.saturating_duration_since(v.last_refill).as_secs() < 60
                    });
                }

                let mut entry = buckets
                    .entry(client_ip)
                    .or_insert_with(|| BucketState::new(*capacity, now));
                entry.try_acquire(*rate, *capacity, now)
            }
        }
    }
}
