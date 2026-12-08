use crate::cluster::ClusterRateLimiter;
use crate::config::{RateLimitConfig, RateLimitStrategy};
use dashmap::DashMap;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_IP_BUCKETS: usize = 100_000;
const SWEEP_INTERVAL_MS: u64 = 1_000;
const STALE_BUCKET_SECS: u64 = 60;
const OVERFLOW_WARN_INTERVAL_MS: u64 = 10_000;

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

    #[inline]
    pub fn to_ip(self) -> IpAddr {
        match self {
            Self::V4(v4) => IpAddr::V4(v4),
            Self::V6Prefix(prefix) => IpAddr::V6(Ipv6Addr::from(u128::from(prefix) << 64)),
        }
    }
}

#[derive(Debug, Clone)]
struct BucketState {
    tat_ns: u64,
    last_active: Instant,
    unreported: u32,
    earliest_unreported: Option<Instant>,
    in_dirty: bool,
}

impl BucketState {
    fn new(now: Instant) -> Self {
        Self {
            tat_ns: 0,
            last_active: now,
            unreported: 0,
            earliest_unreported: None,
            in_dirty: false,
        }
    }

    #[inline]
    fn try_acquire(
        &mut self,
        now: Instant,
        now_ns: u64,
        interval_ns: u64,
        burst_window_ns: u64,
    ) -> bool {
        self.last_active = now;
        let base = self.tat_ns.max(now_ns);
        let new_tat = base.saturating_add(interval_ns);
        let limit = now_ns.saturating_add(burst_window_ns);
        if new_tat > limit {
            return false;
        }
        self.tat_ns = new_tat;
        true
    }
}

#[repr(align(64))]
struct AlignedAtomicU64(AtomicU64);

#[derive(Default)]
struct UnreportedBatch {
    count: u32,
    earliest: Option<Instant>,
}

/// Lock-free Generic Cell Rate Algorithm (GCRA) bucket keyed on a single `AtomicU64`
/// theoretical arrival time (nanoseconds since `epoch`), updated via CAS loop.
/// Mathematically equivalent to a token bucket with sustained `per_second` and `burst` capacity.
struct AtomicGcraBucket {
    epoch: Instant,
    interval_ns: u64,
    burst_window_ns: u64,
    tat_ns: AlignedAtomicU64,
    /// Batched-mode unreported count + earliest admission timestamp (never touched on local/exact paths).
    unreported: Mutex<UnreportedBatch>,
}

impl AtomicGcraBucket {
    fn new(rate: f64, burst: u64, epoch: Instant) -> Self {
        let interval_ns = (1_000_000_000.0 / rate).round().clamp(1.0, u64::MAX as f64) as u64;
        let burst_window_ns = interval_ns.saturating_mul(burst.max(1));
        Self {
            epoch,
            interval_ns,
            burst_window_ns,
            tat_ns: AlignedAtomicU64(AtomicU64::new(0)),
            unreported: Mutex::new(UnreportedBatch::default()),
        }
    }

    #[inline]
    fn try_acquire(&self, now: Instant) -> bool {
        let now_ns = now
            .saturating_duration_since(self.epoch)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        let limit = now_ns.saturating_add(self.burst_window_ns);
        let mut tat = self.tat_ns.0.load(Ordering::Relaxed);
        loop {
            let base = tat.max(now_ns);
            let new_tat = base.saturating_add(self.interval_ns);
            if new_tat > limit {
                return false;
            }
            match self.tat_ns.0.compare_exchange_weak(
                tat,
                new_tat,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => tat = actual,
            }
        }
    }

    #[inline]
    fn try_acquire_and_count(&self, now: Instant, max_batch: u32) -> (bool, bool) {
        if !self.try_acquire(now) {
            return (false, false);
        }
        let mut batch = self.unreported.lock();
        batch.earliest = Some(match batch.earliest {
            Some(prev) if prev <= now => prev,
            _ => now,
        });
        batch.count = batch.count.saturating_add(1);
        let flush_now = batch.count >= max_batch.max(1);
        (true, flush_now)
    }

    #[inline]
    fn drain_unreported(&self) -> (u32, Option<Instant>) {
        let mut batch = self.unreported.lock();
        let count = std::mem::replace(&mut batch.count, 0);
        let earliest = batch.earliest.take();
        (count, earliest)
    }

    #[inline]
    fn apply_shared_debt(&self, debt: Duration, reference: Instant) {
        let ref_ns = reference
            .saturating_duration_since(self.epoch)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        let debt_ns = debt.as_nanos().min(u64::MAX as u128) as u64;
        let target_tat = ref_ns.saturating_add(debt_ns);
        self.tat_ns.0.fetch_max(target_tat, Ordering::AcqRel);
    }
}

pub struct RateLimiter {
    inner: RateLimiterInner,
    batched_active: AtomicBool,
}

/// Active rate limiter for a route or global scope.
/// Call sites match on this enum so the local path remains synchronous with zero async overhead.
#[derive(Clone)]
pub enum EffectiveRateLimiter {
    Local(Arc<RateLimiter>),
    Cluster(Arc<ClusterRateLimiter>),
}

impl EffectiveRateLimiter {
    #[inline]
    pub fn local(&self) -> &Arc<RateLimiter> {
        match self {
            Self::Local(l) => l,
            Self::Cluster(c) => c.local(),
        }
    }

    /// Synchronous fast path for `Local` and `Cluster(Batched)` limiters.
    /// Returns `None` only for `Cluster(Exact)`, which must await `ClusterRateLimiter::check_exact`.
    #[inline]
    pub fn try_check_sync(&self, client_ip: IpAddr) -> Option<bool> {
        match self {
            Self::Local(l) => Some(l.check(client_ip)),
            Self::Cluster(c) => c.try_check_sync(client_ip),
        }
    }
}

#[cfg(test)]
type SweepVisitHook = Box<dyn FnMut(IpBucketKey, &AtomicBool) + Send>;

enum RateLimiterInner {
    Global(AtomicGcraBucket),
    PerIp {
        interval_ns: u64,
        burst_window_ns: u64,
        max_buckets: usize,
        sweep_interval_ms: u64,
        stale_after: Duration,
        epoch: Instant,
        last_sweep_ms: AtomicU64,
        overflow_multiplier: u32,
        overflow_warn_interval_ms: u64,
        last_overflow_warn_ms: AtomicU64,
        #[cfg(test)]
        overflow_warn_count: AtomicU64,
        #[cfg(test)]
        on_sweep_visit: Mutex<Option<SweepVisitHook>>,
        buckets: DashMap<IpBucketKey, BucketState>,
        dirty: Mutex<Vec<IpBucketKey>>,
        /// Lock-free shared overflow bucket used when `buckets` is saturated at `max_buckets`,
        /// scaled by `overflow_multiplier` to preserve headroom for legitimate new callers while
        /// keeping memory strictly bounded.
        overflow: AtomicGcraBucket,
    },
}

/// Effective burst capacity for a rate-limit rule.
pub(crate) fn effective_burst(cfg: &RateLimitConfig) -> u64 {
    cfg.burst
        .map(|b| b as u64)
        .unwrap_or_else(|| cfg.per_second.ceil().max(1.0) as u64)
        .max(1)
}

impl RateLimiter {
    pub fn from_config(cfg: &RateLimitConfig) -> Self {
        Self::from_config_with_limits(
            cfg,
            MAX_IP_BUCKETS,
            SWEEP_INTERVAL_MS,
            Duration::from_secs(STALE_BUCKET_SECS),
            OVERFLOW_WARN_INTERVAL_MS,
        )
    }

    fn from_config_with_limits(
        cfg: &RateLimitConfig,
        max_buckets: usize,
        sweep_interval_ms: u64,
        stale_after: Duration,
        overflow_warn_interval_ms: u64,
    ) -> Self {
        let rate = cfg.per_second;
        let burst = effective_burst(cfg);
        let overflow_multiplier = cfg.overflow_multiplier.max(1);
        let now = Instant::now();

        let inner = match cfg.strategy {
            RateLimitStrategy::Global => {
                RateLimiterInner::Global(AtomicGcraBucket::new(rate, burst, now))
            }
            RateLimitStrategy::Ip => {
                let interval_ns =
                    (1_000_000_000.0 / rate).round().clamp(1.0, u64::MAX as f64) as u64;
                let burst_window_ns = interval_ns.saturating_mul(burst.max(1));
                RateLimiterInner::PerIp {
                    interval_ns,
                    burst_window_ns,
                    max_buckets: max_buckets.max(1),
                    sweep_interval_ms,
                    stale_after,
                    epoch: now,
                    last_sweep_ms: AtomicU64::new(0),
                    overflow_multiplier,
                    overflow_warn_interval_ms: overflow_warn_interval_ms.max(1),
                    last_overflow_warn_ms: AtomicU64::new(0),
                    #[cfg(test)]
                    overflow_warn_count: AtomicU64::new(0),
                    #[cfg(test)]
                    on_sweep_visit: Mutex::new(None),
                    buckets: DashMap::with_capacity(max_buckets.min(1024)),
                    dirty: Mutex::new(Vec::new()),
                    overflow: AtomicGcraBucket::new(
                        rate * overflow_multiplier as f64,
                        burst.saturating_mul(overflow_multiplier as u64),
                        now,
                    ),
                }
            }
        };
        Self {
            inner,
            batched_active: AtomicBool::new(false),
        }
    }

    /// Enable or disable batched unreported-count tracking on this limiter.
    ///
    /// - Disabling (`active == false`) turns off recording immediately so in-flight requests
    ///   still executing on a pre-reload `GatewayState` cannot re-dirty buckets, then clears
    ///   any already-recorded unreported counts and dirty-bucket pins.
    /// - Re-enabling (`active == true` after `false`) clears any residual unreported counts
    ///   before turning recording back on so stale pre-reload counts can never be flushed to
    ///   Redis as fresh consumption.
    /// - Calling `set_batched_active(true)` while already active is a no-op so unrelated
    ///   reloads that keep this limiter in batched mode preserve pending counts.
    pub fn set_batched_active(&self, active: bool) {
        if active {
            if !self.batched_active.load(Ordering::Acquire) {
                self.clear_unreported();
                self.batched_active.store(true, Ordering::Release);
            }
        } else {
            self.batched_active.store(false, Ordering::Release);
            self.clear_unreported();
        }
    }

    /// Returns `true` while batched unreported-count tracking is active on this limiter.
    #[inline]
    pub fn is_batched_active(&self) -> bool {
        self.batched_active.load(Ordering::Acquire)
    }

    /// Check whether a request from `client_ip` is permitted.
    /// Global mode uses a lock-free GCRA atomic CAS bucket.
    /// When the per-IP table reaches its hard `max_buckets` cap, stale buckets are swept
    /// at most once per `sweep_interval_ms`; if still full, unknown IPs are routed through a
    /// lock-free shared overflow bucket in O(1) without allocating unbounded entries.
    #[inline]
    pub fn check(&self, client_ip: IpAddr) -> bool {
        self.check_inner(client_ip, None).0
    }

    /// Admit exactly like `check`; when allowed and batched mode is active, increment the
    /// bucket's unreported counter and return `flush_now = true` once the counter reaches
    /// `max_batch`. When batched mode is inactive, behaves like `check` without mutating
    /// unreported counters or dirty-bucket pins.
    #[inline]
    pub fn check_and_count(&self, ip: IpAddr, max_batch: u32) -> (bool, bool) {
        let count_batch = if self.batched_active.load(Ordering::Acquire) {
            Some(max_batch)
        } else {
            None
        };
        self.check_inner(ip, count_batch)
    }

    #[inline]
    fn check_inner(&self, client_ip: IpAddr, count_batch: Option<u32>) -> (bool, bool) {
        let now = Instant::now();
        match &self.inner {
            RateLimiterInner::Global(bucket) => match count_batch {
                Some(max_batch) => bucket.try_acquire_and_count(now, max_batch),
                None => (bucket.try_acquire(now), false),
            },
            RateLimiterInner::PerIp {
                interval_ns,
                burst_window_ns,
                max_buckets,
                sweep_interval_ms,
                stale_after,
                epoch,
                last_sweep_ms,
                overflow_multiplier,
                overflow_warn_interval_ms,
                last_overflow_warn_ms,
                #[cfg(test)]
                overflow_warn_count,
                #[cfg(test)]
                on_sweep_visit,
                buckets,
                dirty,
                overflow,
            } => {
                let key = IpBucketKey::from_ip(client_ip);
                let now_ns = now
                    .saturating_duration_since(*epoch)
                    .as_nanos()
                    .min(u64::MAX as u128) as u64;

                let admit = |entry: &mut BucketState| -> (bool, bool, bool) {
                    if !entry.try_acquire(now, now_ns, *interval_ns, *burst_window_ns) {
                        return (false, false, false);
                    }
                    if let Some(mb) = count_batch {
                        entry.earliest_unreported = Some(match entry.earliest_unreported {
                            Some(prev) if prev <= now => prev,
                            _ => now,
                        });
                        entry.unreported = entry.unreported.saturating_add(1);
                        let flush_now = entry.unreported >= mb.max(1);
                        let needs_queue = !entry.in_dirty;
                        if needs_queue {
                            entry.in_dirty = true;
                        }
                        (true, flush_now, needs_queue)
                    } else {
                        (true, false, false)
                    }
                };

                // Fast path: existing bucket
                if let Some(mut entry) = buckets.get_mut(&key) {
                    let (allowed, flush_now, needs_queue) = admit(&mut entry);
                    drop(entry);
                    if needs_queue {
                        dirty.lock().push(key);
                    }
                    return (allowed, flush_now);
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
                        // Load `batched_active` per visited bucket so a SIGHUP reload flipping
                        // false -> true mid-sweep is observed on subsequent shards rather than
                        // clearing post-reload batched admissions. `dirty` is intentionally not
                        // locked here to preserve lock ordering; any residual keys left in `dirty`
                        // when `in_dirty` is cleared are drained by `set_batched_active(true)`
                        // (`clear_unreported`) and tolerated by `drain_unreported_with_earliest`.
                        buckets.retain(|key, v| {
                            #[cfg(test)]
                            if let Some(hook) = on_sweep_visit.lock().as_mut() {
                                hook(*key, &self.batched_active);
                            }
                            #[cfg(not(test))]
                            let _ = key;
                            if !self.batched_active.load(Ordering::Acquire) {
                                v.unreported = 0;
                                v.earliest_unreported = None;
                                v.in_dirty = false;
                                return now.saturating_duration_since(v.last_active) < stale_limit;
                            }
                            v.unreported > 0
                                || v.in_dirty
                                || now.saturating_duration_since(v.last_active) < stale_limit
                        });
                    }

                    if buckets.len() >= *max_buckets {
                        let warn_ts = now_ms.saturating_add(1);
                        let last_warn = last_overflow_warn_ms.load(Ordering::Acquire);
                        if (last_warn == 0
                            || warn_ts.saturating_sub(last_warn) >= *overflow_warn_interval_ms)
                            && last_overflow_warn_ms
                                .compare_exchange(
                                    last_warn,
                                    warn_ts,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                )
                                .is_ok()
                        {
                            #[cfg(test)]
                            overflow_warn_count.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                max_buckets = *max_buckets,
                                overflow_multiplier = *overflow_multiplier,
                                "per-IP rate limiter table saturated; routing unknown IPs to shared overflow bucket"
                            );
                        }
                        return match count_batch {
                            Some(max_batch) => overflow.try_acquire_and_count(now, max_batch),
                            None => (overflow.try_acquire(now), false),
                        };
                    }
                }

                let (allowed, flush_now, needs_queue) = {
                    let mut entry = buckets.entry(key).or_insert_with(|| BucketState::new(now));
                    admit(&mut entry)
                };
                if needs_queue {
                    dirty.lock().push(key);
                }
                (allowed, flush_now)
            }
        }
    }

    /// Swap unreported admission counters to 0 and invoke `f` for each bucket with count > 0.
    /// In per-IP mode, visits only dirty buckets (O(dirty) rather than O(all buckets)).
    pub fn drain_unreported(&self, f: &mut dyn FnMut(Option<IpAddr>, u32)) {
        self.drain_unreported_with_earliest(&mut |ip, count, _| f(ip, count));
    }

    /// Swap unreported admission counters and earliest-admission timestamps to 0/None and invoke
    /// `f(ip, count, earliest_at)` for each bucket with `count > 0`.
    /// In per-IP mode, visits only dirty buckets (O(dirty) rather than O(all buckets)).
    pub fn drain_unreported_with_earliest(&self, f: &mut dyn FnMut(Option<IpAddr>, u32, Instant)) {
        match &self.inner {
            RateLimiterInner::Global(bucket) => {
                let (count, earliest) = bucket.drain_unreported();
                if count > 0 {
                    f(None, count, earliest.unwrap_or_else(Instant::now));
                }
            }
            RateLimiterInner::PerIp {
                buckets,
                dirty,
                overflow,
                ..
            } => {
                let keys = {
                    let mut guard = dirty.lock();
                    std::mem::take(&mut *guard)
                };
                for key in keys {
                    let (count, earliest) = if let Some(mut entry) = buckets.get_mut(&key) {
                        if !entry.in_dirty && entry.unreported == 0 {
                            (0, None)
                        } else {
                            entry.in_dirty = false;
                            let count = std::mem::replace(&mut entry.unreported, 0);
                            let earliest = entry.earliest_unreported.take();
                            (count, earliest)
                        }
                    } else {
                        (0, None)
                    };
                    if count > 0 {
                        f(
                            Some(key.to_ip()),
                            count,
                            earliest.unwrap_or_else(Instant::now),
                        );
                    }
                }
                let (overflow_count, overflow_earliest) = overflow.drain_unreported();
                if overflow_count > 0 {
                    f(
                        None,
                        overflow_count,
                        overflow_earliest.unwrap_or_else(Instant::now),
                    );
                }
            }
        }
    }

    /// Clear any unreported batched admission counts and dirty-bucket pins.
    /// Called when a carried-over limiter transitions out of `batched` mode on SIGHUP reload
    /// so stale per-IP buckets are no longer pinned from eviction.
    pub fn clear_unreported(&self) {
        self.drain_unreported(&mut |_, _| {});
    }

    /// Advance the local bucket TAT forward only: `tat = max(tat, now + debt)`.
    pub fn apply_shared_debt(&self, ip: Option<IpAddr>, debt: Duration) {
        self.apply_shared_debt_at(ip, debt, Instant::now());
    }

    /// Advance the local bucket TAT forward only relative to `reference`:
    /// `tat = max(tat, reference + debt)`.
    /// Batched settling passes the settle send timestamp so network RTT never shifts local TAT
    /// forward past the true admission deadline.
    pub fn apply_shared_debt_at(&self, ip: Option<IpAddr>, debt: Duration, reference: Instant) {
        if debt.is_zero() {
            return;
        }
        let now = Instant::now();
        match &self.inner {
            RateLimiterInner::Global(bucket) => {
                bucket.apply_shared_debt(debt, reference);
            }
            RateLimiterInner::PerIp {
                epoch,
                buckets,
                overflow,
                max_buckets,
                ..
            } => match ip {
                Some(addr) => {
                    let key = IpBucketKey::from_ip(addr);
                    let ref_ns = reference
                        .saturating_duration_since(*epoch)
                        .as_nanos()
                        .min(u64::MAX as u128) as u64;
                    let debt_ns = debt.as_nanos().min(u64::MAX as u128) as u64;
                    let target_tat = ref_ns.saturating_add(debt_ns);
                    if let Some(mut entry) = buckets.get_mut(&key) {
                        if target_tat > entry.tat_ns {
                            entry.tat_ns = target_tat;
                            entry.last_active = now;
                        }
                    } else if buckets.len() < *max_buckets {
                        let mut entry = buckets.entry(key).or_insert_with(|| BucketState::new(now));
                        if target_tat > entry.tat_ns {
                            entry.tat_ns = target_tat;
                            entry.last_active = now;
                        }
                    }
                }
                None => {
                    overflow.apply_shared_debt(debt, reference);
                }
            },
        }
    }

    #[cfg(test)]
    fn bucket_count(&self) -> usize {
        match &self.inner {
            RateLimiterInner::Global(_) => 1,
            RateLimiterInner::PerIp { buckets, .. } => buckets.len(),
        }
    }

    #[cfg(test)]
    fn overflow_warn_count(&self) -> u64 {
        match &self.inner {
            RateLimiterInner::Global(_) => 0,
            RateLimiterInner::PerIp {
                overflow_warn_count,
                ..
            } => overflow_warn_count.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    fn set_sweep_visit_hook(&self, hook: Option<SweepVisitHook>) {
        if let RateLimiterInner::PerIp { on_sweep_visit, .. } = &self.inner {
            *on_sweep_visit.lock() = hook;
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
            overflow_multiplier: 1,
            cluster_mode: None,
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
            OVERFLOW_WARN_INTERVAL_MS,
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
        assert!(
            rl.check(e),
            "second overflow IP consumes shared overflow burst"
        );
        assert!(
            !rl.check(d),
            "shared overflow bucket enforces configured burst limit"
        );
        assert_eq!(rl.bucket_count(), 3);

        // Existing tracked IP still has its own independent bucket unaffected by overflow
        assert!(rl.check(a));

        // Wait past stale_after and sweep_interval_ms so b and c expire and d gets a tracked slot
        std::thread::sleep(Duration::from_millis(45));
        assert!(rl.check(d));
        assert!(rl.bucket_count() <= 3);
    }

    #[test]
    fn overflow_multiplier_scales_shared_bucket_and_rate_limits_warning() {
        let cfg = RateLimitConfig {
            disabled: false,
            per_second: 10.0,
            burst: Some(2),
            strategy: RateLimitStrategy::Ip,
            overflow_multiplier: 5,
            cluster_mode: None,
        };
        let rl = RateLimiter::from_config_with_limits(&cfg, 2, 10_000, Duration::from_secs(60), 50);

        // Fill tracked table to max_buckets = 2
        assert!(rl.check("10.0.0.1".parse().unwrap()));
        assert!(rl.check("10.0.0.2".parse().unwrap()));
        assert_eq!(rl.bucket_count(), 2);
        assert_eq!(rl.overflow_warn_count(), 0);

        // Overflow bucket has burst = 2 * 5 = 10, rate = 10 * 5 = 50 req/s (20ms/req)
        let overflow_ip: IpAddr = "10.0.0.99".parse().unwrap();
        for i in 0..10 {
            assert!(
                rl.check(overflow_ip),
                "expected overflow request {i} to be admitted under 5x multiplier"
            );
        }
        assert!(
            !rl.check(overflow_ip),
            "11th immediate overflow request must be rejected"
        );
        // Warning is rate-limited to once per interval despite 11 overflow requests
        assert_eq!(rl.overflow_warn_count(), 1);

        // Wait past the 50ms warn interval (which also refills ~2.5 tokens at 50 req/s)
        std::thread::sleep(Duration::from_millis(65));
        assert!(rl.check(overflow_ip));
        assert!(rl.check(overflow_ip));
        assert_eq!(rl.overflow_warn_count(), 2);
    }

    #[test]
    fn global_gcra_matches_token_bucket_burst_and_sustained_rate() {
        let cfg = RateLimitConfig {
            disabled: false,
            per_second: 50.0, // 20ms per token
            burst: Some(4),
            strategy: RateLimitStrategy::Global,
            overflow_multiplier: 10,
            cluster_mode: None,
        };
        let rl = RateLimiter::from_config(&cfg);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // Initial burst of 4 admitted, 5th rejected
        for _ in 0..4 {
            assert!(rl.check(ip));
        }
        assert!(!rl.check(ip));

        // Sleep 45ms (~2.25 tokens refilled): admits 2, rejects 3rd
        std::thread::sleep(Duration::from_millis(45));
        assert!(rl.check(ip));
        assert!(rl.check(ip));
        assert!(!rl.check(ip));

        // Long idle (> 4 * 20ms = 80ms) refills up to burst cap (4), never more
        std::thread::sleep(Duration::from_millis(120));
        for _ in 0..4 {
            assert!(rl.check(ip));
        }
        assert!(!rl.check(ip));
    }

    #[test]
    fn global_gcra_multithreaded_never_exceeds_burst_plus_rate_times_elapsed() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Barrier};

        let rate = 500.0; // 2ms per token
        let burst = 20u32;
        let cfg = RateLimitConfig {
            disabled: false,
            per_second: rate,
            burst: Some(burst),
            strategy: RateLimitStrategy::Global,
            overflow_multiplier: 10,
            cluster_mode: None,
        };
        let rl = Arc::new(RateLimiter::from_config(&cfg));
        let admitted = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let start = Instant::now();
        let run_for = Duration::from_millis(150);

        let handles: Vec<_> = (0..8)
            .map(|i| {
                let rl = Arc::clone(&rl);
                let admitted = Arc::clone(&admitted);
                let barrier = Arc::clone(&barrier);
                let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, (i + 1) as u8));
                std::thread::spawn(move || {
                    barrier.wait();
                    while start.elapsed() < run_for {
                        if rl.check(ip) {
                            admitted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }
        let elapsed = start.elapsed().as_secs_f64();
        let total = admitted.load(Ordering::Relaxed);
        let max_allowed = (burst as f64 + rate * elapsed).ceil() as usize + 1;
        assert!(
            total >= burst as usize,
            "expected at least burst={burst}, got {total}"
        );
        assert!(
            total <= max_allowed,
            "admitted {total} exceeded burst + rate * elapsed ({max_allowed}) over {elapsed:.3}s"
        );
    }

    #[test]
    fn apply_shared_debt_moves_tat_forward_only() {
        for strategy in [RateLimitStrategy::Global, RateLimitStrategy::Ip] {
            let cfg = RateLimitConfig {
                disabled: false,
                per_second: 10.0, // 100ms per token
                burst: Some(4),   // 400ms tolerance
                strategy,
                overflow_multiplier: 1,
                cluster_mode: None,
            };
            let rl = RateLimiter::from_config(&cfg);
            let ip: IpAddr = "198.51.100.42".parse().unwrap();
            let debt_ip = match strategy {
                RateLimitStrategy::Global => None,
                RateLimitStrategy::Ip => Some(ip),
            };

            // Consume 3 of 4 burst tokens -> local debt ~300ms (1 token remaining)
            for i in 0..3 {
                assert!(rl.check(ip), "{strategy:?} initial admit {i}");
            }

            // Applying smaller debt (100ms < ~300ms) leaves local state unchanged:
            // exactly 1 more request is admitted, then the 5th is rejected.
            rl.apply_shared_debt(debt_ip, Duration::from_millis(100));
            assert!(
                rl.check(ip),
                "{strategy:?} 4th request must still be allowed after smaller shared debt"
            );
            assert!(
                !rl.check(ip),
                "{strategy:?} 5th request must be rejected (smaller debt must not move TAT backward)"
            );

            // Fresh limiter: applying debt larger than tolerance blocks until it elapses.
            let cfg2 = RateLimitConfig {
                disabled: false,
                per_second: 20.0, // 50ms per token
                burst: Some(2),   // 100ms tolerance
                strategy,
                overflow_multiplier: 1,
                cluster_mode: None,
            };
            let rl2 = RateLimiter::from_config(&cfg2);
            // Debt of 150ms (> 100ms tolerance): needs 150 + 50 - 100 = 100ms to elapse before 1 admit
            rl2.apply_shared_debt(debt_ip, Duration::from_millis(150));
            assert!(
                !rl2.check(ip),
                "{strategy:?} must reject immediately after large shared debt"
            );

            // Smaller debt applied while large debt is active must not shorten the wait
            rl2.apply_shared_debt(debt_ip, Duration::from_millis(10));
            assert!(
                !rl2.check(ip),
                "{strategy:?} must still reject after applying smaller debt"
            );

            std::thread::sleep(Duration::from_millis(115));
            assert!(
                rl2.check(ip),
                "{strategy:?} must admit once shared debt elapses"
            );
        }
    }

    #[test]
    fn drain_unreported_reports_only_admitted() {
        for strategy in [RateLimitStrategy::Global, RateLimitStrategy::Ip] {
            let cfg = RateLimitConfig {
                disabled: false,
                per_second: 1.0,
                burst: Some(5),
                strategy,
                overflow_multiplier: 1,
                cluster_mode: None,
            };
            let rl = RateLimiter::from_config(&cfg);
            rl.set_batched_active(true);
            let ip: IpAddr = "198.51.100.77".parse().unwrap();

            // 5 admits + 3 rejects with max_batch = 4
            let mut flush_flags = Vec::new();
            for i in 0..5 {
                let (allowed, flush_now) = rl.check_and_count(ip, 4);
                assert!(allowed, "{strategy:?} request {i} should be admitted");
                flush_flags.push(flush_now);
            }
            assert_eq!(
                flush_flags,
                vec![false, false, false, true, true],
                "{strategy:?} flush_now should trigger upon reaching max_batch"
            );

            for i in 0..3 {
                let (allowed, flush_now) = rl.check_and_count(ip, 4);
                assert!(!allowed, "{strategy:?} reject {i} should be denied");
                assert!(!flush_now, "{strategy:?} reject must never trigger flush");
            }

            let mut drained = Vec::new();
            rl.drain_unreported(&mut |reported_ip, count| {
                drained.push((reported_ip, count));
            });

            let expected_ip = match strategy {
                RateLimitStrategy::Global => None,
                RateLimitStrategy::Ip => Some(ip),
            };
            assert_eq!(
                drained,
                vec![(expected_ip, 5)],
                "{strategy:?} first drain must report only the 5 admitted requests"
            );

            let mut second_drain = Vec::new();
            rl.drain_unreported(&mut |reported_ip, count| {
                second_drain.push((reported_ip, count));
            });
            assert!(
                second_drain.is_empty(),
                "{strategy:?} second drain must report nothing, got {second_drain:?}"
            );
        }

        // Per-IP dirty tracking: only buckets with new admissions appear in subsequent drains
        let rl = RateLimiter::from_config(&ip_cfg(10.0, 5));
        rl.set_batched_active(true);
        let ip_a: IpAddr = "10.1.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.1.0.2".parse().unwrap();

        assert!(rl.check_and_count(ip_a, 10).0);
        assert!(rl.check_and_count(ip_b, 10).0);
        assert!(rl.check_and_count(ip_b, 10).0);

        let mut first = Vec::new();
        rl.drain_unreported(&mut |ip, count| first.push((ip, count)));
        first.sort_by_key(|(ip, _)| *ip);
        assert_eq!(first, vec![(Some(ip_a), 1), (Some(ip_b), 2)]);

        // Admit only on ip_a; ip_b must not show up in drain
        assert!(rl.check_and_count(ip_a, 10).0);
        let mut second = Vec::new();
        rl.drain_unreported(&mut |ip, count| second.push((ip, count)));
        assert_eq!(second, vec![(Some(ip_a), 1)]);
    }

    #[test]
    fn clear_unreported_unpins_dirty_ip_buckets_for_sweep() {
        let rl = RateLimiter::from_config_with_limits(
            &ip_cfg(10.0, 2),
            2,
            10,
            Duration::from_millis(25),
            OVERFLOW_WARN_INTERVAL_MS,
        );
        rl.set_batched_active(true);
        let ip_a: IpAddr = "10.2.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.2.0.2".parse().unwrap();
        let ip_c: IpAddr = "10.2.0.3".parse().unwrap();

        // Mark both buckets dirty via batched admission
        assert!(rl.check_and_count(ip_a, 10).0);
        assert!(rl.check_and_count(ip_b, 10).0);
        assert_eq!(rl.bucket_count(), 2);

        // Even past stale_after, dirty buckets stay pinned during sweep
        std::thread::sleep(Duration::from_millis(40));
        assert!(rl.check(ip_c)); // triggers sweep; a & b remain pinned so c uses overflow
        assert_eq!(rl.bucket_count(), 2);
        assert_eq!(rl.overflow_warn_count(), 1);

        // Clearing unreported counts unpins a & b so the next sweep evicts them and tracks c
        rl.clear_unreported();
        std::thread::sleep(Duration::from_millis(20));
        assert!(rl.check(ip_c));
        assert_eq!(rl.bucket_count(), 1);
    }

    #[test]
    fn disabling_batched_prevents_inflight_check_and_count_from_pinning_bucket() {
        let rl = RateLimiter::from_config_with_limits(
            &ip_cfg(10.0, 4),
            2,
            10,
            Duration::from_millis(25),
            OVERFLOW_WARN_INTERVAL_MS,
        );
        let ip_a: IpAddr = "10.3.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.3.0.2".parse().unwrap();
        let ip_c: IpAddr = "10.3.0.3".parse().unwrap();
        let ip_d: IpAddr = "10.3.0.4".parse().unwrap();

        rl.set_batched_active(true);
        assert!(rl.is_batched_active());
        assert!(rl.check_and_count(ip_a, 10).0);
        assert!(rl.check_and_count(ip_b, 10).0);
        assert_eq!(rl.bucket_count(), 2);

        // Simulate reload switching out of batched mode before holder.store() swaps state
        rl.set_batched_active(false);
        assert!(!rl.is_batched_active());

        // Simulate an in-flight request still on the old batched state calling check_and_count
        let (allowed, flush_now) = rl.check_and_count(ip_a, 1);
        assert!(allowed);
        assert!(!flush_now, "inactive batched mode must never request flush");

        // Wait past stale_after and sweep_interval_ms, then trigger sweep with a new IP
        std::thread::sleep(Duration::from_millis(40));
        assert!(rl.check(ip_c));
        assert_eq!(
            rl.bucket_count(),
            1,
            "stale buckets must be evicted after batched mode is disabled, not pinned by old-state check_and_count"
        );
        assert_eq!(rl.overflow_warn_count(), 0);

        let mut drained = Vec::new();
        rl.drain_unreported(&mut |ip, count| drained.push((ip, count)));
        assert!(
            drained.is_empty(),
            "drain_unreported must report nothing after batched mode is disabled, got {drained:?}"
        );

        // Defense-in-depth: even if a racing thread had read batched_active=true just before
        // store(false) and left unreported/in_dirty set on a bucket, the sweep while inactive
        // must ignore and clear those fields and evict the stale bucket.
        assert!(rl.check(ip_d));
        assert_eq!(rl.bucket_count(), 2);
        if let RateLimiterInner::PerIp { buckets, dirty, .. } = &rl.inner {
            let key_c = IpBucketKey::from_ip(ip_c);
            if let Some(mut entry) = buckets.get_mut(&key_c) {
                entry.unreported = 1;
                entry.earliest_unreported = Some(Instant::now());
                entry.in_dirty = true;
            }
            dirty.lock().push(key_c);
        }
        std::thread::sleep(Duration::from_millis(40));
        assert!(rl.check(ip_a));
        assert_eq!(
            rl.bucket_count(),
            1,
            "sweep while batched_active is false must evict stale buckets even if residual dirty/unreported flags remain"
        );
        assert_eq!(rl.overflow_warn_count(), 0);
    }

    #[test]
    fn reenabling_batched_does_not_report_counts_made_while_batched_off() {
        for strategy in [RateLimitStrategy::Global, RateLimitStrategy::Ip] {
            let cfg = RateLimitConfig {
                disabled: false,
                per_second: 10.0,
                burst: Some(10),
                strategy,
                overflow_multiplier: 1,
                cluster_mode: None,
            };
            let rl = RateLimiter::from_config(&cfg);
            let ip: IpAddr = "198.51.100.91".parse().unwrap();

            // Record counts while batched is active
            rl.set_batched_active(true);
            assert!(rl.check_and_count(ip, 10).0);
            assert!(rl.check_and_count(ip, 10).0);

            // Disable batched mode and simulate in-flight old-state check_and_count calls
            rl.set_batched_active(false);
            for _ in 0..3 {
                let (allowed, flush_now) = rl.check_and_count(ip, 1);
                assert!(allowed);
                assert!(!flush_now);
            }

            // Simulate a residual count left by a thread that raced across store(false)
            match &rl.inner {
                RateLimiterInner::Global(bucket) => {
                    let mut batch = bucket.unreported.lock();
                    batch.count = 1;
                    batch.earliest = Some(Instant::now());
                }
                RateLimiterInner::PerIp { buckets, dirty, .. } => {
                    let key = IpBucketKey::from_ip(ip);
                    if let Some(mut entry) = buckets.get_mut(&key) {
                        entry.unreported = 1;
                        entry.earliest_unreported = Some(Instant::now());
                        entry.in_dirty = true;
                    }
                    dirty.lock().push(key);
                }
            }

            // Re-enable batched mode: clears any residual counts before enabling recording
            rl.set_batched_active(true);
            let mut drained_after_reenable = Vec::new();
            rl.drain_unreported(&mut |reported_ip, count| {
                drained_after_reenable.push((reported_ip, count));
            });
            assert!(
                drained_after_reenable.is_empty(),
                "{strategy:?} switching back to batched must not report counts made while off, got {drained_after_reenable:?}"
            );

            // Fresh admission after re-enable is reported, and an idempotent set_batched_active(true)
            // (as on an unrelated reload keeping batched active) preserves that pending count.
            assert!(rl.check_and_count(ip, 10).0);
            rl.set_batched_active(true);
            let mut drained_fresh = Vec::new();
            rl.drain_unreported(&mut |reported_ip, count| {
                drained_fresh.push((reported_ip, count));
            });
            let expected_ip = match strategy {
                RateLimitStrategy::Global => None,
                RateLimitStrategy::Ip => Some(ip),
            };
            assert_eq!(
                drained_fresh,
                vec![(expected_ip, 1)],
                "{strategy:?} must report only fresh post-reenable admissions"
            );
        }
    }

    #[test]
    fn drain_unreported_with_earliest_tracks_first_admission_and_resets() {
        for strategy in [RateLimitStrategy::Global, RateLimitStrategy::Ip] {
            let cfg = RateLimitConfig {
                disabled: false,
                per_second: 100.0,
                burst: Some(10),
                strategy,
                overflow_multiplier: 1,
                cluster_mode: None,
            };
            let rl = RateLimiter::from_config(&cfg);
            rl.set_batched_active(true);
            let ip: IpAddr = "198.51.100.88".parse().unwrap();

            let t0 = Instant::now();
            assert!(rl.check_and_count(ip, 10).0);
            let after_first = Instant::now();
            std::thread::sleep(Duration::from_millis(25));
            assert!(rl.check_and_count(ip, 10).0);

            let mut drained = Vec::new();
            rl.drain_unreported_with_earliest(&mut |reported_ip, count, earliest| {
                drained.push((reported_ip, count, earliest));
            });
            assert_eq!(drained.len(), 1);
            assert_eq!(drained[0].1, 2);
            assert!(
                drained[0].2 >= t0 && drained[0].2 <= after_first,
                "{strategy:?} earliest timestamp must capture the first admission, not the second"
            );

            // Next admission after drain records a fresh earliest timestamp
            let before_third = Instant::now();
            assert!(rl.check_and_count(ip, 10).0);
            let mut drained2 = Vec::new();
            rl.drain_unreported_with_earliest(&mut |reported_ip, count, earliest| {
                drained2.push((reported_ip, count, earliest));
            });
            assert_eq!(drained2.len(), 1);
            assert_eq!(drained2[0].1, 1);
            assert!(
                drained2[0].2 >= before_third,
                "{strategy:?} earliest timestamp must reset after drain"
            );
        }
    }

    #[test]
    fn sweep_observes_batched_active_flip_mid_iteration() {
        let rl = RateLimiter::from_config_with_limits(
            &ip_cfg(10.0, 4),
            2,
            10,
            Duration::from_millis(25),
            OVERFLOW_WARN_INTERVAL_MS,
        );
        let ip_a: IpAddr = "10.4.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.4.0.2".parse().unwrap();
        let ip_c: IpAddr = "10.4.0.3".parse().unwrap();
        let key_a = IpBucketKey::from_ip(ip_a);
        let key_b = IpBucketKey::from_ip(ip_b);

        // Fill table to max_buckets while batched mode is inactive
        assert!(rl.check(ip_a));
        assert!(rl.check(ip_b));
        assert_eq!(rl.bucket_count(), 2);

        // Wait past stale_after and sweep_interval_ms so both buckets are eligible for eviction
        std::thread::sleep(Duration::from_millis(40));

        // Seed both buckets with unreported counts and dirty pins (simulating a pre-flip stale
        // bucket on the first visited shard and a post-flip batched admission on a later shard)
        if let RateLimiterInner::PerIp { buckets, dirty, .. } = &rl.inner {
            for key in [key_a, key_b] {
                if let Some(mut entry) = buckets.get_mut(&key) {
                    entry.unreported = 1;
                    entry.earliest_unreported = Some(Instant::now());
                    entry.in_dirty = true;
                }
                dirty.lock().push(key);
            }
        }

        // Flip batched_active from false to true right before the second bucket is evaluated
        let visited = Arc::new(Mutex::new(Vec::new()));
        let visited_hook = Arc::clone(&visited);
        rl.set_sweep_visit_hook(Some(Box::new(move |key, batched_active| {
            let mut log = visited_hook.lock();
            log.push(key);
            if log.len() == 2 {
                batched_active.store(true, Ordering::Release);
            }
        })));

        // Trigger the saturated-table sweep
        assert!(rl.check(ip_c));
        rl.set_sweep_visit_hook(None);

        let visited_keys = visited.lock().clone();
        assert_eq!(
            visited_keys.len(),
            2,
            "sweep must visit both buckets in the saturated table"
        );
        let first_key = visited_keys[0];
        let second_key = visited_keys[1];

        // First bucket (visited while batched_active == false) was cleared and evicted;
        // second bucket (visited after flip to true) stayed pinned, and ip_c took the freed slot.
        assert_eq!(rl.bucket_count(), 2);
        if let RateLimiterInner::PerIp { buckets, .. } = &rl.inner {
            assert!(
                buckets.get(&first_key).is_none(),
                "bucket visited before batched flip must be evicted"
            );
            let second_entry = buckets
                .get(&second_key)
                .expect("bucket visited after batched flip must remain pinned");
            assert_eq!(second_entry.unreported, 1);
            assert!(second_entry.earliest_unreported.is_some());
            assert!(second_entry.in_dirty);
        }

        // Drain must tolerate the evicted first_key still sitting in dirty and report only second_key once
        let mut drained = Vec::new();
        rl.drain_unreported(&mut |ip, count| drained.push((ip, count)));
        assert_eq!(
            drained,
            vec![(Some(second_key.to_ip()), 1)],
            "drain must preserve post-flip bucket count and ignore evicted dirty key"
        );

        let mut drained_again = Vec::new();
        rl.drain_unreported(&mut |ip, count| drained_again.push((ip, count)));
        assert!(drained_again.is_empty());
    }

    #[test]
    fn inactive_sweep_clearing_in_dirty_does_not_panic_or_double_report_on_drain() {
        let rl = RateLimiter::from_config_with_limits(
            &ip_cfg(10.0, 10),
            2,
            10,
            Duration::from_millis(80),
            OVERFLOW_WARN_INTERVAL_MS,
        );
        let ip_a: IpAddr = "10.5.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.5.0.2".parse().unwrap();
        let ip_c: IpAddr = "10.5.0.3".parse().unwrap();
        let key_b = IpBucketKey::from_ip(ip_b);

        // Admit ip_a, wait until ip_a is stale, then admit fresh ip_b
        assert!(rl.check(ip_a));
        std::thread::sleep(Duration::from_millis(100));
        assert!(rl.check(ip_b));
        assert_eq!(rl.bucket_count(), 2);

        // Simulate residual dirty state on fresh bucket ip_b while batched_active == false
        if let RateLimiterInner::PerIp { buckets, dirty, .. } = &rl.inner {
            if let Some(mut entry) = buckets.get_mut(&key_b) {
                entry.unreported = 1;
                entry.earliest_unreported = Some(Instant::now());
                entry.in_dirty = true;
            }
            dirty.lock().push(key_b);
        }

        // Sweep while inactive: ip_a is evicted; ip_b is retained (fresh) with in_dirty cleared,
        // while key_b remains in the dirty list.
        assert!(rl.check(ip_c));
        assert_eq!(rl.bucket_count(), 2);
        if let RateLimiterInner::PerIp { buckets, dirty, .. } = &rl.inner {
            let entry_b = buckets
                .get(&key_b)
                .expect("fresh bucket ip_b must be retained");
            assert!(!entry_b.in_dirty);
            assert_eq!(entry_b.unreported, 0);
            assert!(entry_b.earliest_unreported.is_none());
            assert_eq!(
                dirty.lock().as_slice(),
                &[key_b],
                "dirty list still contains key_b prior to drain/clear"
            );
        }

        // Case 1: drain directly while key_b is in dirty but bucket is no longer dirty
        let mut drained_empty = Vec::new();
        rl.drain_unreported(&mut |ip, count| drained_empty.push((ip, count)));
        assert!(
            drained_empty.is_empty(),
            "drain must tolerate non-dirty bucket keys without reporting or panicking"
        );

        // Case 2: even if a residual key_b remained in dirty across a batched re-enable race
        // and a subsequent batched admission re-queues key_b (creating a duplicate in dirty),
        // drain must report the fresh admission exactly once without double-reporting.
        if let RateLimiterInner::PerIp { dirty, .. } = &rl.inner {
            dirty.lock().push(key_b);
        }
        rl.batched_active.store(true, Ordering::Release);
        assert!(rl.check_and_count(ip_b, 10).0);

        let mut drained_once = Vec::new();
        rl.drain_unreported(&mut |ip, count| drained_once.push((ip, count)));
        assert_eq!(
            drained_once,
            vec![(Some(ip_b), 1)],
            "duplicate dirty key must not double-report fresh batched admission"
        );

        let mut drained_second = Vec::new();
        rl.drain_unreported(&mut |ip, count| drained_second.push((ip, count)));
        assert!(drained_second.is_empty());
    }
}
