use crate::cluster::{ClusterHandle, GcraReply, GcraRequest, RedisStore};
use crate::config::{ClusterRateLimitMode, RateLimitConfig, RateLimitStrategy};
use crate::metrics::Metrics;
use crate::middleware::rate_limit::{
    effective_burst, IdentityBucketKey, RateLimitDecision, RateLimiter,
};
use http::header::HeaderMap;
use parking_lot::Mutex;
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// Maximum number of dirty rate-limit keys sent in a single pipelined `gcra_batch` call.
/// Bounds per-pipeline work under high-cardinality IP spikes so a single tick cannot exceed
/// `cluster.redis.timeout` and trip the gateway-wide availability tracker.
const SETTLE_CHUNK_SIZE: usize = 256;

/// Stable cross-pod scope identifier for a rate-limit rule.
pub fn scope_id(method: &str, path: Option<&str>, cfg: &RateLimitConfig) -> String {
    scope_id_with_hosts(&[], method, path, cfg)
}

/// Stable cross-pod scope identifier for a rate-limit rule, distinguishing host-scoped routes.
/// Callers must pass canonical sorted lowercase `hosts` (as produced by `CompiledEndpoint`).
/// When `hosts` is empty, produces the exact same identifier as [`scope_id`].
pub fn scope_id_with_hosts(
    hosts: &[String],
    method: &str,
    path: Option<&str>,
    cfg: &RateLimitConfig,
) -> String {
    let path_part = path.unwrap_or("__global__");
    let rate_bits = cfg.per_second.to_bits().to_be_bytes();
    let burst_bytes = effective_burst(cfg).to_be_bytes();
    let strategy_bytes: &[u8] = match cfg.strategy {
        RateLimitStrategy::Global => b"global",
        RateLimitStrategy::Ip => b"ip",
        RateLimitStrategy::Header => b"header",
        RateLimitStrategy::ApiKey => b"api_key",
        RateLimitStrategy::JwtClaim => b"jwt_claim",
    };
    let header_norm = cfg
        .header
        .as_deref()
        .map(|h| h.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let claim_norm = cfg.claim.as_deref().map(str::trim).unwrap_or("");
    crate::cluster::id_hash_with_hosts(
        hosts,
        &[
            method.as_bytes(),
            path_part.as_bytes(),
            &rate_bits,
            &burst_bytes,
            strategy_bytes,
            header_norm.as_bytes(),
            claim_norm.as_bytes(),
        ],
    )
}

/// Redis-backed distributed rate limiter wrapping a local `RateLimiter` for fallback.
pub struct ClusterRateLimiter {
    local: Arc<RateLimiter>,
    store: Arc<RedisStore>,
    metrics: Arc<Metrics>,
    scope_id: String,
    global_key: String,
    overflow_key: String,
    strategy: RateLimitStrategy,
    limit_u32: u32,
    interval: Duration,
    tolerance: Duration,
    overflow_interval: Duration,
    overflow_tolerance: Duration,
    mode: ClusterRateLimitMode,
    max_batch: u32,
    settle_notify: Arc<Notify>,
}

impl ClusterRateLimiter {
    /// Construct a `ClusterRateLimiter` without registering it on `handle` for batched settling.
    /// Used during side-effect-free config compilation; `CompiledGateway::activate_cluster` registers
    /// batched limiters once reload succeeds.
    pub(crate) fn new_unregistered(
        local: Arc<RateLimiter>,
        handle: &Arc<ClusterHandle>,
        scope_id: String,
        cfg: &RateLimitConfig,
        mode: ClusterRateLimitMode,
    ) -> Arc<Self> {
        // As the local limiter does.
        let interval_ns = |per_second: f64| {
            let interval = (1_000_000_000.0 / per_second).round();
            interval.clamp(1.0, u64::MAX as f64) as u64
        };
        let interval = interval_ns(cfg.per_second);
        let burst = effective_burst(cfg);
        let tolerance = Duration::from_nanos(interval.saturating_mul(burst));
        let interval = Duration::from_nanos(interval);

        let overflow_multiplier = cfg.overflow_multiplier.max(1) as u64;
        let overflow_interval = interval_ns(cfg.per_second * overflow_multiplier as f64);
        let overflow_burst = burst.saturating_mul(overflow_multiplier);
        let overflow_tolerance =
            Duration::from_nanos(overflow_interval.saturating_mul(overflow_burst));
        let overflow_interval = Duration::from_nanos(overflow_interval);

        let global_key = handle.store.key("rl", &scope_id, "");
        let overflow_key = handle.store.key("rl", &scope_id, ":overflow");

        Arc::new(Self {
            local,
            store: Arc::clone(&handle.store),
            metrics: Arc::clone(&handle.metrics),
            scope_id,
            global_key,
            overflow_key,
            strategy: cfg.strategy,
            limit_u32: burst.min(u32::MAX as u64) as u32,
            interval,
            tolerance,
            overflow_interval,
            overflow_tolerance,
            mode,
            max_batch: handle.cfg.rate_limit.max_batch.max(1),
            settle_notify: handle.settle_notify(),
        })
    }

    pub fn new(
        local: Arc<RateLimiter>,
        handle: &Arc<ClusterHandle>,
        scope_id: String,
        cfg: &RateLimitConfig,
        mode: ClusterRateLimitMode,
    ) -> Arc<Self> {
        let limiter = Self::new_unregistered(local, handle, scope_id, cfg, mode);
        if mode == ClusterRateLimitMode::Batched {
            handle.register_batched(&limiter);
        } else {
            limiter.local.set_batched_active(false);
        }
        limiter
    }

    #[inline]
    pub fn local(&self) -> &Arc<RateLimiter> {
        &self.local
    }

    #[inline]
    pub fn mode(&self) -> ClusterRateLimitMode {
        self.mode
    }

    fn key_for_ip(&self, client_ip: IpAddr) -> String {
        self.key_for_identity(IdentityBucketKey::from_ip(client_ip))
    }

    fn key_for_identity(&self, key: IdentityBucketKey) -> String {
        let suffix = key.redis_suffix();
        self.store.key("rl", &self.scope_id, &suffix)
    }

    #[inline]
    fn decision_from_reply(
        &self,
        reply: GcraReply,
        interval: Duration,
        tolerance: Duration,
    ) -> RateLimitDecision {
        if reply.allowed {
            RateLimitDecision {
                allowed: true,
                limit: self.limit_u32,
                retry_after_ms: 0,
            }
        } else {
            let wait = reply
                .debt
                .saturating_add(interval)
                .saturating_sub(tolerance);
            let retry_after_ms = wait.as_nanos().div_ceil(1_000_000).max(1) as u64;
            RateLimitDecision {
                allowed: false,
                limit: self.limit_u32,
                retry_after_ms,
            }
        }
    }

    #[cfg(test)]
    fn settle_params(&self, ip: Option<IpAddr>) -> (String, Duration, Duration) {
        self.settle_params_identity(ip.map(IdentityBucketKey::from_ip))
    }

    fn settle_params_identity(
        &self,
        key: Option<IdentityBucketKey>,
    ) -> (String, Duration, Duration) {
        match (self.strategy, key) {
            (RateLimitStrategy::Global, _) => {
                (self.global_key.clone(), self.interval, self.tolerance)
            }
            (_, Some(id_key)) => (self.key_for_identity(id_key), self.interval, self.tolerance),
            (_, None) => (
                self.overflow_key.clone(),
                self.overflow_interval,
                self.overflow_tolerance,
            ),
        }
    }

    /// Synchronous fast path for `Batched` mode; returns `None` for `Exact` mode
    /// (which requires an async Redis round-trip via `check_exact`).
    #[inline]
    pub fn try_check_sync(&self, client_ip: IpAddr) -> Option<bool> {
        match self.mode {
            ClusterRateLimitMode::Batched => Some(self.check_batched(client_ip)),
            ClusterRateLimitMode::Exact | ClusterRateLimitMode::Local => None,
        }
    }

    /// Synchronous pre-auth fast path for `Batched` mode (`global`, `ip`, `header`).
    #[inline]
    pub fn try_check_pre_auth_sync(
        &self,
        client_ip: IpAddr,
        headers: &HeaderMap,
    ) -> Option<RateLimitDecision> {
        match self.mode {
            ClusterRateLimitMode::Batched => {
                let (decision, flush_now) =
                    self.local
                        .check_pre_auth_and_count(client_ip, headers, self.max_batch);
                if flush_now {
                    self.settle_notify.notify_one();
                }
                Some(decision)
            }
            ClusterRateLimitMode::Exact | ClusterRateLimitMode::Local => None,
        }
    }

    /// Synchronous post-auth identity fast path for `Batched` mode (`api_key`, `jwt_claim`).
    #[inline]
    pub fn try_check_identity_sync(&self, key: IdentityBucketKey) -> Option<RateLimitDecision> {
        match self.mode {
            ClusterRateLimitMode::Batched => {
                let (decision, flush_now) = self
                    .local
                    .check_with_identity_and_count(key, self.max_batch);
                if flush_now {
                    self.settle_notify.notify_one();
                }
                Some(decision)
            }
            ClusterRateLimitMode::Exact | ClusterRateLimitMode::Local => None,
        }
    }

    pub async fn check(&self, client_ip: IpAddr) -> bool {
        match self.try_check_sync(client_ip) {
            Some(allowed) => allowed,
            None => self.check_exact(client_ip).await,
        }
    }

    #[inline]
    fn check_batched(&self, client_ip: IpAddr) -> bool {
        let (allowed, flush_now) = self.local.check_and_count(client_ip, self.max_batch);
        if flush_now {
            self.settle_notify.notify_one();
        }
        allowed
    }

    /// Execute the exact-mode Redis GCRA check (falling back to the local limiter on Redis error).
    pub async fn check_exact(&self, client_ip: IpAddr) -> bool {
        self.check_exact_identity(IdentityBucketKey::from_ip(client_ip), None)
            .await
            .allowed
    }

    async fn check_exact_key(
        &self,
        key: &str,
        interval: Duration,
        tolerance: Duration,
        deadline: Option<tokio::time::Instant>,
        fallback: impl FnOnce() -> RateLimitDecision,
    ) -> RateLimitDecision {
        let call = self.store.gcra(key, interval, tolerance, 1, false);
        let reply = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, call).await.ok(),
            None => Some(call.await),
        };
        match reply {
            Some(Ok(reply)) => self.decision_from_reply(reply, interval, tolerance),
            _ => {
                self.metrics.inc_cluster_fallback("rate_limit");
                fallback()
            }
        }
    }

    /// Execute exact-mode Redis GCRA check for pre-auth strategies (`global`, `ip`, `header`). Waits for
    /// Redis until `deadline` at most, if that is before its timeout.
    pub async fn check_exact_pre_auth(
        &self,
        client_ip: IpAddr,
        headers: &HeaderMap,
        deadline: Option<tokio::time::Instant>,
    ) -> RateLimitDecision {
        if !self.store.is_available() {
            self.metrics.inc_cluster_fallback("rate_limit");
            return self.local.check_pre_auth(client_ip, headers);
        }
        let dyn_key;
        let (key, interval, tolerance): (&str, Duration, Duration) = match self.strategy {
            RateLimitStrategy::Global => (&self.global_key, self.interval, self.tolerance),
            RateLimitStrategy::Ip => {
                if self.local.admit_exact_ip(client_ip) {
                    dyn_key = self.key_for_ip(client_ip);
                    (&dyn_key, self.interval, self.tolerance)
                } else {
                    (
                        &self.overflow_key,
                        self.overflow_interval,
                        self.overflow_tolerance,
                    )
                }
            }
            RateLimitStrategy::Header | RateLimitStrategy::ApiKey | RateLimitStrategy::JwtClaim => {
                let id_key = self.local.pre_auth_identity_key(client_ip, headers);
                if self.local.admit_exact_identity(id_key) {
                    dyn_key = self.key_for_identity(id_key);
                    (&dyn_key, self.interval, self.tolerance)
                } else {
                    (
                        &self.overflow_key,
                        self.overflow_interval,
                        self.overflow_tolerance,
                    )
                }
            }
        };
        self.check_exact_key(key, interval, tolerance, deadline, || {
            self.local.check_pre_auth(client_ip, headers)
        })
        .await
    }

    /// Execute exact-mode Redis GCRA check for a resolved `IdentityBucketKey` (`api_key`, `jwt_claim`, or IP).
    /// Waits for Redis until `deadline` at most, if that is before its timeout.
    pub async fn check_exact_identity(
        &self,
        id_key: IdentityBucketKey,
        deadline: Option<tokio::time::Instant>,
    ) -> RateLimitDecision {
        if !self.store.is_available() {
            self.metrics.inc_cluster_fallback("rate_limit");
            return self.local.check_with_identity(id_key);
        }
        let dyn_key;
        let (key, interval, tolerance): (&str, Duration, Duration) = match self.strategy {
            RateLimitStrategy::Global => (&self.global_key, self.interval, self.tolerance),
            _ => {
                if self.local.admit_exact_identity(id_key) {
                    dyn_key = self.key_for_identity(id_key);
                    (&dyn_key, self.interval, self.tolerance)
                } else {
                    (
                        &self.overflow_key,
                        self.overflow_interval,
                        self.overflow_tolerance,
                    )
                }
            }
        };
        self.check_exact_key(key, interval, tolerance, deadline, || {
            self.local.check_with_identity(id_key)
        })
        .await
    }
}

pub(crate) fn spawn_settle_task(
    store: Arc<RedisStore>,
    metrics: Arc<Metrics>,
    limiters: Arc<Mutex<Vec<Weak<ClusterRateLimiter>>>>,
    notify: Arc<Notify>,
    settle_interval: Duration,
) -> JoinHandle<()> {
    let period = settle_interval.max(Duration::from_millis(1));
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = notify.notified() => {}
            }
            settle_once(&store, &metrics, &limiters).await;
        }
    })
}

async fn settle_once(
    store: &RedisStore,
    metrics: &Metrics,
    limiters: &Mutex<Vec<Weak<ClusterRateLimiter>>>,
) {
    let live: Vec<Arc<ClusterRateLimiter>> = {
        let mut guard = limiters.lock();
        let mut live = Vec::with_capacity(guard.len());
        guard.retain(|w| {
            if let Some(arc) = w.upgrade() {
                live.push(arc);
                true
            } else {
                false
            }
        });
        live
    };

    if live.is_empty() {
        return;
    }

    struct PendingItem {
        limiter_idx: usize,
        key: Option<IdentityBucketKey>,
        count: u32,
        earliest_at: Instant,
    }

    // When Redis is unavailable, drain and discard local unreported counts so buckets do not
    // stay pinned from eviction, trigger per-request notify spin loops, or dump a stale outage
    // backlog into Redis upon recovery. Only count a fallback when traffic was actually dropped.
    if !store.is_available() {
        let mut dropped_any = false;
        for limiter in &live {
            if limiter.local.clear_unreported_if_any() {
                dropped_any = true;
            }
        }
        if dropped_any {
            metrics.inc_cluster_fallback("rate_limit");
        }
        return;
    }

    let mut pending = Vec::new();

    for (idx, limiter) in live.iter().enumerate() {
        limiter
            .local
            .drain_unreported_identities_with_earliest(&mut |key, count, earliest_at| {
                if count == 0 {
                    return;
                }
                pending.push(PendingItem {
                    limiter_idx: idx,
                    key,
                    count,
                    earliest_at,
                });
            });
    }

    if pending.is_empty() {
        return;
    }

    let mut requests = Vec::with_capacity(pending.len().min(SETTLE_CHUNK_SIZE));
    for chunk in pending.chunks(SETTLE_CHUNK_SIZE) {
        if !store.is_available() {
            metrics.inc_cluster_fallback("rate_limit");
            return;
        }
        let chunk_prepared = Instant::now();
        requests.clear();
        for item in chunk {
            let limiter = &live[item.limiter_idx];
            let (key, interval, tolerance) = limiter.settle_params_identity(item.key);
            requests.push(GcraRequest {
                key,
                interval,
                tolerance,
                count: item.count,
                force: true,
                earliest_age: chunk_prepared.saturating_duration_since(item.earliest_at),
            });
        }

        match store.gcra_batch_anchored(&requests, chunk_prepared).await {
            Ok((replies, send_time)) => {
                for (item, reply) in chunk.iter().zip(replies) {
                    if !reply.debt.is_zero() {
                        live[item.limiter_idx]
                            .local
                            .apply_shared_debt_identity_at(item.key, reply.debt, send_time);
                    }
                }
            }
            // Not sent again, as Redis may have counted it. The next chunk can still arrive.
            Err(_) => metrics.inc_cluster_fallback("rate_limit"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClusterConfig, ClusterRedisConfig};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn rl_cfg(per_second: f64, burst: Option<u32>, strategy: RateLimitStrategy) -> RateLimitConfig {
        RateLimitConfig {
            disabled: false,
            per_second,
            burst,
            strategy,
            header: None,
            claim: None,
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

        let host_a = scope_id_with_hosts(
            &["api.example.com".to_string()],
            "GET",
            Some("/v1/a"),
            &base,
        );
        let host_b = scope_id_with_hosts(
            &["admin.example.com".to_string()],
            "GET",
            Some("/v1/a"),
            &base,
        );
        assert_eq!(ep_id, scope_id_with_hosts(&[], "GET", Some("/v1/a"), &base));
        assert_ne!(ep_id, host_a);
        assert_ne!(host_a, host_b);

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

    #[test]
    fn batched_registration_stores_weak_and_skips_exact() {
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
        let cfg = rl_cfg(10.0, Some(5), RateLimitStrategy::Ip);
        let local_exact = Arc::new(RateLimiter::from_config(&cfg));
        let _exact = ClusterRateLimiter::new(
            local_exact,
            &handle,
            "s1".to_string(),
            &cfg,
            ClusterRateLimitMode::Exact,
        );
        assert_eq!(handle.batched_limiter_count(), 0);

        let local_batched = Arc::new(RateLimiter::from_config(&cfg));
        let batched = ClusterRateLimiter::new(
            local_batched,
            &handle,
            "s2".to_string(),
            &cfg,
            ClusterRateLimitMode::Batched,
        );
        assert_eq!(handle.batched_limiter_count(), 1);
        assert_eq!(batched.mode(), ClusterRateLimitMode::Batched);

        // Verify settle_params maps IP and overflow (None) buckets to distinct keys
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let (ip_key, ip_interval, ip_tol) = batched.settle_params(Some(v4));
        assert_eq!(ip_key, "p:rl:{s2}:198.51.100.7");
        assert_eq!(ip_interval, Duration::from_millis(100));
        assert_eq!(ip_tol, Duration::from_millis(500));

        let (ov_key, ov_interval, ov_tol) = batched.settle_params(None);
        assert_eq!(ov_key, "p:rl:{s2}:overflow");
        assert_eq!(ov_interval, Duration::from_millis(10));
        assert_eq!(ov_tol, Duration::from_millis(500));

        // Dropping the limiter releases the Weak entry
        drop(batched);
        assert_eq!(handle.batched_limiter_count(), 0);
    }

    #[test]
    fn try_check_sync_handles_local_and_batched_synchronously_and_defers_exact() {
        use crate::middleware::rate_limit::EffectiveRateLimiter;

        let cluster_cfg = ClusterConfig {
            enabled: true,
            redis: ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".to_string(),
                key_prefix: "p:".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let handle = ClusterHandle::prepare(&cluster_cfg, Arc::new(Metrics::new())).unwrap();
        let cfg = rl_cfg(10.0, Some(2), RateLimitStrategy::Global);
        let ip: IpAddr = "198.51.100.9".parse().unwrap();

        // Local path stays purely synchronous
        let local_eff = EffectiveRateLimiter::Local(Arc::new(RateLimiter::from_config(&cfg)));
        assert_eq!(local_eff.try_check_sync(ip), Some(true));
        assert_eq!(local_eff.try_check_sync(ip), Some(true));
        assert_eq!(local_eff.try_check_sync(ip), Some(false));

        // Batched cluster path stays purely synchronous (works without any tokio runtime)
        let batched_crl = ClusterRateLimiter::new_unregistered(
            Arc::new(RateLimiter::from_config(&cfg)),
            &handle,
            "sb".to_string(),
            &cfg,
            ClusterRateLimitMode::Batched,
        );
        let batched_eff = EffectiveRateLimiter::Cluster(Arc::clone(&batched_crl));
        assert_eq!(batched_eff.try_check_sync(ip), Some(true));
        assert_eq!(batched_eff.try_check_sync(ip), Some(true));
        assert_eq!(batched_eff.try_check_sync(ip), Some(false));

        // Exact cluster path returns None so callers box only the cold Redis call
        let exact_crl = ClusterRateLimiter::new_unregistered(
            Arc::new(RateLimiter::from_config(&cfg)),
            &handle,
            "se".to_string(),
            &cfg,
            ClusterRateLimitMode::Exact,
        );
        let exact_eff = EffectiveRateLimiter::Cluster(exact_crl);
        assert_eq!(exact_eff.try_check_sync(ip), None);
    }
}
