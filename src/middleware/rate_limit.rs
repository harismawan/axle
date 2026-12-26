use crate::cluster::ClusterRateLimiter;
use crate::config::{RateLimitConfig, RateLimitStrategy};
use crate::sharded_map::ShardedMap;
use http::header::{HeaderMap, HeaderName};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Most clients of one limiter, or of all in a group.
pub(crate) const MAX_IP_BUCKETS: usize = 100_000;
const SWEEP_INTERVAL_MS: u64 = 1_000;
const STALE_BUCKET_SECS: u64 = 60;
const OVERFLOW_WARN_INTERVAL_MS: u64 = 10_000;

/// Decision returned by `RateLimiter::check_detailed`.
/// On the allowed hot path, `retry_after_ms` is always 0 with zero extra arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    /// Configured burst limit (`RateLimit-Limit`).
    pub limit: u32,
    /// Milliseconds until the next request can be admitted (`0` when `allowed == true`).
    pub retry_after_ms: u64,
}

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

/// Bucket key for identity-based rate limiting (`header`, `api_key`, `jwt_claim`).
/// Fixed-size `Copy` enum: hashes identity values with SHA-256 (128-bit prefix) so lookups
/// never heap-allocate a `String` and raw API keys/claims are never stored in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdentityBucketKey {
    Ip(IpBucketKey),
    KeyHash([u8; 16]),
}

impl IdentityBucketKey {
    #[inline]
    pub fn from_ip(ip: IpAddr) -> Self {
        Self::Ip(IpBucketKey::from_ip(ip))
    }

    #[inline]
    pub fn from_identity_bytes(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Self::KeyHash(out)
    }

    /// Format Redis key suffix (IPv4, IPv6/64, or hex-encoded 128-bit SHA-256 hash).
    pub fn redis_suffix(&self) -> String {
        match self {
            Self::Ip(IpBucketKey::V4(v4)) => format!(":{v4}"),
            Self::Ip(IpBucketKey::V6Prefix(prefix)) => {
                format!(":{}/64", Ipv6Addr::from(u128::from(*prefix) << 64))
            }
            Self::KeyHash(bytes) => {
                let mut out = String::with_capacity(35);
                out.push_str(":k:");
                for b in bytes {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{b:02x}");
                }
                out
            }
        }
    }
}

#[derive(Default)]
struct BucketBatch {
    unreported: u32,
    earliest_unreported: Option<Instant>,
    in_dirty: bool,
}

/// Lock-free per-key GCRA bucket allowing concurrent requests from the same key or shard
/// to take only a shared `ShardedMap::get` read lock instead of an exclusive write lock.
struct AtomicIpBucket {
    tat_ns: AtomicU64,
    /// Coarse last-activity timestamp in milliseconds (updated at most once per second in production
    /// to avoid division and cache-line bouncing). Uses `u64` to avoid 24.85-day `u32` wraparound.
    last_seen_ms: AtomicU64,
    /// Fast lock-free indicator of whether `batch` has any non-zero/dirty state (avoids locking
    /// `batch` across 100k buckets during local-mode sweeps).
    has_batch_state: AtomicBool,
    /// Cluster batched-mode unreported count & dirty flag (never touched on local/exact paths).
    batch: Mutex<BucketBatch>,
}

impl AtomicIpBucket {
    #[inline]
    fn new(now_ms: u64) -> Self {
        Self {
            tat_ns: AtomicU64::new(0),
            last_seen_ms: AtomicU64::new(now_ms),
            has_batch_state: AtomicBool::new(false),
            batch: Mutex::new(BucketBatch::default()),
        }
    }

    #[inline]
    fn try_acquire(
        &self,
        now_ns: u64,
        now_coarse_ms: u64,
        interval_ns: u64,
        burst_window_ns: u64,
        limit_u32: u32,
    ) -> RateLimitDecision {
        if self.last_seen_ms.load(Ordering::Relaxed) != now_coarse_ms {
            self.last_seen_ms.store(now_coarse_ms, Ordering::Relaxed);
        }
        gcra_try_acquire(
            &self.tat_ns,
            now_ns,
            interval_ns,
            burst_window_ns,
            limit_u32,
        )
    }

    #[inline]
    fn record_batched(&self, now: Instant, max_batch: u32) -> (bool, bool) {
        let mut batch = self.batch.lock();
        batch.earliest_unreported = Some(match batch.earliest_unreported {
            Some(prev) if prev <= now => prev,
            _ => now,
        });
        batch.unreported = batch.unreported.saturating_add(1);
        let flush_now = batch.unreported >= max_batch.max(1);
        let needs_queue = !batch.in_dirty;
        if needs_queue {
            batch.in_dirty = true;
        }
        self.has_batch_state.store(true, Ordering::Release);
        (flush_now, needs_queue)
    }

    #[inline]
    fn apply_shared_debt(&self, target_tat: u64, now_coarse_ms: u64) {
        if self.tat_ns.fetch_max(target_tat, Ordering::AcqRel) < target_tat {
            self.last_seen_ms.store(now_coarse_ms, Ordering::Relaxed);
        }
    }
}

#[inline]
fn duration_to_ns_and_coarse_ms(elapsed: Duration, coarse_1s: bool) -> (u64, u64) {
    let secs = elapsed.as_secs();
    let now_ns = secs
        .saturating_mul(1_000_000_000)
        .saturating_add(elapsed.subsec_nanos() as u64);
    let now_ms = if coarse_1s {
        secs.saturating_mul(1000)
    } else {
        secs.saturating_mul(1000)
            .saturating_add(elapsed.subsec_millis() as u64)
    };
    (now_ns, now_ms)
}

/// Saturating freshness check: concurrent writers may advance `last_seen_ms`
/// past `now_ms` during a background sweep (`saturating_sub` yields 0 -> kept).
#[inline]
fn is_bucket_fresh(now_ms: u64, last_seen_ms: u64, stale_after_ms: u64) -> bool {
    now_ms.saturating_sub(last_seen_ms) < stale_after_ms
}

#[inline]
fn gcra_try_acquire(
    tat_atomic: &AtomicU64,
    now_ns: u64,
    interval_ns: u64,
    burst_window_ns: u64,
    limit_u32: u32,
) -> RateLimitDecision {
    // Perform limit/TAT comparisons in u128 so extreme low rates or large burst*interval
    // products never saturate `limit_ns` to `u64::MAX` and accidentally fail open.
    let limit_ns = (now_ns as u128) + (burst_window_ns as u128);
    let mut tat = tat_atomic.load(Ordering::Relaxed);
    loop {
        let base = tat.max(now_ns) as u128;
        let new_tat = base + (interval_ns as u128);
        if new_tat > limit_ns {
            let wait_ns = (new_tat - limit_ns).min(u64::MAX as u128) as u64;
            return RateLimitDecision {
                allowed: false,
                limit: limit_u32,
                retry_after_ms: wait_ns.div_ceil(1_000_000).max(1),
            };
        }
        let next_tat = new_tat.min(u64::MAX as u128) as u64;
        match tat_atomic.compare_exchange_weak(tat, next_tat, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => {
                return RateLimitDecision {
                    allowed: true,
                    limit: limit_u32,
                    retry_after_ms: 0,
                };
            }
            Err(actual) => tat = actual,
        }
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
    limit_u32: u32,
    tat_ns: AlignedAtomicU64,
    /// Batched-mode unreported count + earliest admission timestamp (never touched on local/exact paths).
    unreported: Mutex<UnreportedBatch>,
}

impl AtomicGcraBucket {
    fn new(rate: f64, burst: u64, epoch: Instant) -> Self {
        let interval_ns = interval_ns(rate);
        let burst_clamped = burst.max(1);
        let burst_window_ns = interval_ns.saturating_mul(burst_clamped);
        Self {
            epoch,
            interval_ns,
            burst_window_ns,
            limit_u32: burst_clamped.min(u32::MAX as u64) as u32,
            tat_ns: AlignedAtomicU64(AtomicU64::new(0)),
            unreported: Mutex::new(UnreportedBatch::default()),
        }
    }

    #[inline]
    fn try_acquire(&self, now: Instant) -> RateLimitDecision {
        let elapsed = now.saturating_duration_since(self.epoch);
        let now_ns = elapsed
            .as_secs()
            .saturating_mul(1_000_000_000)
            .saturating_add(elapsed.subsec_nanos() as u64);
        gcra_try_acquire(
            &self.tat_ns.0,
            now_ns,
            self.interval_ns,
            self.burst_window_ns,
            self.limit_u32,
        )
    }

    #[inline]
    fn try_acquire_and_count(&self, now: Instant, max_batch: u32) -> (RateLimitDecision, bool) {
        let decision = self.try_acquire(now);
        if !decision.allowed {
            return (decision, false);
        }
        let mut batch = self.unreported.lock();
        batch.earliest = Some(match batch.earliest {
            Some(prev) if prev <= now => prev,
            _ => now,
        });
        batch.count = batch.count.saturating_add(1);
        let flush_now = batch.count >= max_batch.max(1);
        (decision, flush_now)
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

#[inline]
fn should_retain_bucket(
    v: &AtomicIpBucket,
    batched_active: &AtomicBool,
    now_ms: u64,
    stale_ms: u64,
) -> bool {
    if !batched_active.load(Ordering::Acquire) {
        if v.has_batch_state.load(Ordering::Acquire) {
            let mut b = v.batch.lock();
            b.unreported = 0;
            b.earliest_unreported = None;
            b.in_dirty = false;
            v.has_batch_state.store(false, Ordering::Release);
        }
        return is_bucket_fresh(now_ms, v.last_seen_ms.load(Ordering::Relaxed), stale_ms);
    }
    let pinned = v.has_batch_state.load(Ordering::Acquire) && {
        let b = v.batch.lock();
        b.unreported > 0 || b.in_dirty
    };
    pinned || is_bucket_fresh(now_ms, v.last_seen_ms.load(Ordering::Relaxed), stale_ms)
}

/// The clients of all rate limiters of a group, such as those for the routes of a namespace. They share
/// one table, as thousands of tables with a few clients each take many times as much. New clients beyond
/// `max` share the overflow bucket of their limiter.
///
/// Only a control plane creates it, which has to call [`Self::remove_recovered`] from time to time.
pub struct ClientTable {
    /// Theoretical arrival times by limiter and client, in nanoseconds since `epoch`.
    clients: ShardedMap<(u64, IpBucketKey), AtomicU64>,
    epoch: Instant,
    max: usize,
    last_warn_ms: AtomicU64,
}

impl ClientTable {
    pub fn new(max: usize) -> Self {
        Self {
            clients: ShardedMap::new(),
            epoch: Instant::now(),
            max,
            last_warn_ms: AtomicU64::new(0),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    fn nanos(&self, now: Instant) -> u64 {
        duration_to_ns_and_coarse_ms(now.saturating_duration_since(self.epoch), false).0
    }

    /// Remove clients that are the same as new ones, because their limit has recovered completely, and
    /// those of limiters that were replaced: all before `newer` that are not among `limiters`. A client
    /// that was only idle for a while could start again otherwise.
    #[cfg(feature = "k8s")]
    pub(crate) fn remove_recovered(
        &self,
        limiters: &std::collections::HashSet<u64>,
        newer: LimiterId,
    ) {
        let now = self.nanos(Instant::now());
        let is_kept = |(limiter, _): &(u64, IpBucketKey), arrival: &mut AtomicU64| {
            let is_replaced = *limiter < newer.0 && !limiters.contains(limiter);
            *arrival.get_mut() > now && !is_replaced
        };
        self.clients.retain(is_kept);
    }

    /// A warning is due, which others do not log for a while then.
    fn may_warn(&self, now: u64) -> bool {
        let now = now / 1_000_000 + 1;
        let last = self.last_warn_ms.load(Ordering::Relaxed);
        let is_due = last == 0 || now.saturating_sub(last) >= OVERFLOW_WARN_INTERVAL_MS;
        let next = || {
            let exchanged =
                self.last_warn_ms
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed);
            exchanged.is_ok()
        };
        is_due && next()
    }
}

static NEXT_LIMITER: AtomicU64 = AtomicU64::new(0);

/// Limiters of groups in the order in which they were created.
#[cfg(feature = "k8s")]
#[derive(Clone, Copy)]
pub(crate) struct LimiterId(u64);

#[cfg(feature = "k8s")]
impl LimiterId {
    /// Of the next one.
    pub(crate) fn next() -> Self {
        Self(NEXT_LIMITER.load(Ordering::Relaxed))
    }
}

/// A limit for each client, which are kept in the table of a group.
struct GroupLimiter {
    id: u64,
    table: Arc<ClientTable>,
    interval_ns: u64,
    burst_window_ns: u64,
    limit_u32: u32,
    overflow: AtomicGcraBucket,
    overflow_events: Arc<AtomicU64>,
}

impl GroupLimiter {
    fn check(&self, client: IpBucketKey, now: Instant) -> RateLimitDecision {
        let table = &self.table;
        let now_ns = table.nanos(now);
        let acquire = |arrival: &AtomicU64| {
            gcra_try_acquire(
                arrival,
                now_ns,
                self.interval_ns,
                self.burst_window_ns,
                self.limit_u32,
            )
        };
        let key = (self.id, client);
        if let Some(arrival) = table.clients.get(&key) {
            return acquire(&arrival);
        }
        if table.clients.len() >= table.max {
            self.overflow_events.fetch_add(1, Ordering::Relaxed);
            if table.may_warn(now_ns) {
                tracing::warn!(
                    max_clients = table.max,
                    "too many clients of rate limits in one namespace; new ones share a limit"
                );
            }
            return self.overflow.try_acquire(now);
        }
        table
            .clients
            .or_insert_with_and(key, || AtomicU64::new(0), acquire)
    }
}

struct SweepGuard(Arc<AtomicBool>);

impl Drop for SweepGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
type KeySweepVisitHook<K> = Box<dyn FnMut(K, &AtomicBool) + Send>;

struct BoundedKeyTable<K: Eq + std::hash::Hash + Send + Sync + 'static> {
    interval_ns: u64,
    burst_window_ns: u64,
    limit_u32: u32,
    max_buckets: usize,
    sweep_interval_ms: u64,
    stale_after_ms: u64,
    coarse_last_seen: bool,
    epoch: Instant,
    last_sweep_ms: AtomicU64,
    sweeping: Arc<AtomicBool>,
    overflow_multiplier: u32,
    overflow_warn_interval_ms: u64,
    last_overflow_warn_ms: AtomicU64,
    overflow_events: Arc<AtomicU64>,
    #[cfg(test)]
    overflow_warn_count: AtomicU64,
    #[cfg(test)]
    on_sweep_visit: Mutex<Option<KeySweepVisitHook<K>>>,
    buckets: Arc<ShardedMap<K, AtomicIpBucket>>,
    dirty: Mutex<Vec<K>>,
    overflow: AtomicGcraBucket,
}

struct BoundedKeyTableSpec {
    rate: f64,
    burst: u64,
    overflow_multiplier: u32,
    max_buckets: usize,
    sweep_interval_ms: u64,
    stale_after: Duration,
    overflow_warn_interval_ms: u64,
    overflow_events: Arc<AtomicU64>,
    now: Instant,
}

impl<K: Eq + std::hash::Hash + Copy + Send + Sync + 'static> BoundedKeyTable<K> {
    fn new(spec: BoundedKeyTableSpec) -> Self {
        let BoundedKeyTableSpec {
            rate,
            burst,
            overflow_multiplier,
            max_buckets,
            sweep_interval_ms,
            stale_after,
            overflow_warn_interval_ms,
            overflow_events,
            now,
        } = spec;
        let interval_ns = interval_ns(rate);
        let burst_window_ns = interval_ns.saturating_mul(burst);
        let limit_u32 = burst.min(u32::MAX as u64) as u32;
        let stale_after_ms = u64::try_from(stale_after.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let coarse_last_seen = stale_after >= Duration::from_secs(2);
        Self {
            interval_ns,
            burst_window_ns,
            limit_u32,
            max_buckets: max_buckets.max(1),
            sweep_interval_ms,
            stale_after_ms,
            coarse_last_seen,
            epoch: now,
            last_sweep_ms: AtomicU64::new(0),
            sweeping: Arc::new(AtomicBool::new(false)),
            overflow_multiplier,
            overflow_warn_interval_ms: overflow_warn_interval_ms.max(1),
            last_overflow_warn_ms: AtomicU64::new(0),
            overflow_events,
            #[cfg(test)]
            overflow_warn_count: AtomicU64::new(0),
            #[cfg(test)]
            on_sweep_visit: Mutex::new(None),
            buckets: Arc::new(ShardedMap::new()),
            dirty: Mutex::new(Vec::new()),
            overflow: AtomicGcraBucket::new(
                rate * overflow_multiplier as f64,
                burst.saturating_mul(overflow_multiplier as u64),
                now,
            ),
        }
    }

    #[inline]
    fn check(
        &self,
        key: K,
        now: Instant,
        count_batch: Option<u32>,
        batched_active: &Arc<AtomicBool>,
    ) -> (RateLimitDecision, bool) {
        let elapsed = now.saturating_duration_since(self.epoch);
        let (now_ns, now_coarse_ms) = duration_to_ns_and_coarse_ms(elapsed, self.coarse_last_seen);

        // Fast path: existing bucket via shared read lock + lock-free atomic GCRA
        if let Some(entry) = self.buckets.get(&key) {
            let decision = entry.try_acquire(
                now_ns,
                now_coarse_ms,
                self.interval_ns,
                self.burst_window_ns,
                self.limit_u32,
            );
            if !decision.allowed {
                return (decision, false);
            }
            if let Some(mb) = count_batch {
                let (flush_now, needs_queue) = entry.record_batched(now, mb);
                drop(entry);
                if needs_queue {
                    self.dirty.lock().push(key);
                }
                return (decision, flush_now);
            }
            return (decision, false);
        }

        // Hard memory cap: offload stale sweep to spawn_blocking when inside Tokio (unless a test hook is attached)
        if self.buckets.len() >= self.max_buckets {
            let now_ms_u64 = elapsed
                .as_secs()
                .saturating_mul(1000)
                .saturating_add(elapsed.subsec_millis() as u64);
            let last = self.last_sweep_ms.load(Ordering::Acquire);
            if now_ms_u64.saturating_sub(last) >= self.sweep_interval_ms
                && self
                    .last_sweep_ms
                    .compare_exchange(last, now_ms_u64, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                && !self.sweeping.swap(true, Ordering::AcqRel)
            {
                let stale_ms = self.stale_after_ms;
                #[cfg(test)]
                let has_hook = self.on_sweep_visit.lock().is_some();
                #[cfg(not(test))]
                let has_hook = false;

                if !has_hook {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let buckets_bg = Arc::clone(&self.buckets);
                        let sweeping_bg = Arc::clone(&self.sweeping);
                        let batched_bg = Arc::clone(batched_active);
                        let epoch = self.epoch;
                        let coarse_last_seen = self.coarse_last_seen;
                        handle.spawn_blocking(move || {
                            let _guard = SweepGuard(sweeping_bg);
                            let (_, sweep_now_ms) = duration_to_ns_and_coarse_ms(
                                Instant::now().saturating_duration_since(epoch),
                                coarse_last_seen,
                            );
                            buckets_bg.retain(|_, v| {
                                should_retain_bucket(v, &batched_bg, sweep_now_ms, stale_ms)
                            });
                        });
                    } else {
                        let _guard = SweepGuard(Arc::clone(&self.sweeping));
                        self.buckets.retain(|_, v| {
                            should_retain_bucket(v, batched_active, now_coarse_ms, stale_ms)
                        });
                    }
                } else {
                    let _guard = SweepGuard(Arc::clone(&self.sweeping));
                    self.buckets.retain(|k, v| {
                        #[cfg(test)]
                        if let Some(hook) = self.on_sweep_visit.lock().as_mut() {
                            hook(*k, batched_active);
                        }
                        #[cfg(not(test))]
                        let _ = k;
                        should_retain_bucket(v, batched_active, now_coarse_ms, stale_ms)
                    });
                }
            }

            if self.buckets.len() >= self.max_buckets {
                self.overflow_events.fetch_add(1, Ordering::Relaxed);
                let warn_ts = now_ms_u64.saturating_add(1);
                let last_warn = self.last_overflow_warn_ms.load(Ordering::Acquire);
                if (last_warn == 0
                    || warn_ts.saturating_sub(last_warn) >= self.overflow_warn_interval_ms)
                    && self
                        .last_overflow_warn_ms
                        .compare_exchange(last_warn, warn_ts, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    #[cfg(test)]
                    self.overflow_warn_count.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        max_buckets = self.max_buckets,
                        overflow_multiplier = self.overflow_multiplier,
                        "rate limiter table saturated; routing unknown keys to shared overflow bucket"
                    );
                }
                return match count_batch {
                    Some(max_batch) => self.overflow.try_acquire_and_count(now, max_batch),
                    None => (self.overflow.try_acquire(now), false),
                };
            }
        }

        let (decision, flush_now, needs_queue) = self.buckets.or_insert_with_and(
            key,
            || AtomicIpBucket::new(now_coarse_ms),
            |entry| {
                let decision = entry.try_acquire(
                    now_ns,
                    now_coarse_ms,
                    self.interval_ns,
                    self.burst_window_ns,
                    self.limit_u32,
                );
                if decision.allowed {
                    if let Some(mb) = count_batch {
                        let (flush_now, needs_queue) = entry.record_batched(now, mb);
                        (decision, flush_now, needs_queue)
                    } else {
                        (decision, false, false)
                    }
                } else {
                    (decision, false, false)
                }
            },
        );
        if needs_queue {
            self.dirty.lock().push(key);
        }
        (decision, flush_now)
    }

    fn drain_unreported_with_earliest(&self, f: &mut dyn FnMut(Option<K>, u32, Instant)) {
        let keys = {
            let mut guard = self.dirty.lock();
            std::mem::take(&mut *guard)
        };
        for key in keys {
            let (count, earliest) = if let Some(entry) = self.buckets.get(&key) {
                let mut b = entry.batch.lock();
                if !b.in_dirty && b.unreported == 0 {
                    (0, None)
                } else {
                    b.in_dirty = false;
                    let count = std::mem::replace(&mut b.unreported, 0);
                    let earliest = b.earliest_unreported.take();
                    entry.has_batch_state.store(false, Ordering::Release);
                    (count, earliest)
                }
            } else {
                (0, None)
            };
            if count > 0 {
                f(Some(key), count, earliest.unwrap_or_else(Instant::now));
            }
        }
        let (overflow_count, overflow_earliest) = self.overflow.drain_unreported();
        if overflow_count > 0 {
            f(
                None,
                overflow_count,
                overflow_earliest.unwrap_or_else(Instant::now),
            );
        }
    }

    /// Track `key` in the bounded table for cluster `Exact` mode without mutating GCRA debt.
    /// Returns `true` if `key` is admitted (already present or inserted below `max_buckets`),
    /// or `false` if the table is saturated (caller must route to the shared overflow key).
    fn admit_key_bounded(&self, key: K) -> bool {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.epoch);
        let (_, now_coarse_ms) = duration_to_ns_and_coarse_ms(elapsed, self.coarse_last_seen);
        if let Some(entry) = self.buckets.get(&key) {
            entry.last_seen_ms.store(now_coarse_ms, Ordering::Relaxed);
            return true;
        }
        if self.buckets.len() >= self.max_buckets {
            let now_ms_u64 = elapsed
                .as_secs()
                .saturating_mul(1000)
                .saturating_add(elapsed.subsec_millis() as u64);
            let last = self.last_sweep_ms.load(Ordering::Acquire);
            if now_ms_u64.saturating_sub(last) >= self.sweep_interval_ms
                && self
                    .last_sweep_ms
                    .compare_exchange(last, now_ms_u64, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                && !self.sweeping.swap(true, Ordering::AcqRel)
            {
                let stale_ms = self.stale_after_ms;
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let buckets_bg = Arc::clone(&self.buckets);
                    let sweeping_bg = Arc::clone(&self.sweeping);
                    let epoch = self.epoch;
                    let coarse_last_seen = self.coarse_last_seen;
                    handle.spawn_blocking(move || {
                        let _guard = SweepGuard(sweeping_bg);
                        let (_, sweep_now_ms) = duration_to_ns_and_coarse_ms(
                            Instant::now().saturating_duration_since(epoch),
                            coarse_last_seen,
                        );
                        buckets_bg.retain(|_, v| {
                            is_bucket_fresh(
                                sweep_now_ms,
                                v.last_seen_ms.load(Ordering::Relaxed),
                                stale_ms,
                            )
                        });
                    });
                } else {
                    let _guard = SweepGuard(Arc::clone(&self.sweeping));
                    self.buckets.retain(|_, v| {
                        is_bucket_fresh(
                            now_coarse_ms,
                            v.last_seen_ms.load(Ordering::Relaxed),
                            stale_ms,
                        )
                    });
                }
            }
            if self.buckets.len() >= self.max_buckets {
                self.overflow_events.fetch_add(1, Ordering::Relaxed);
                let warn_ts = now_ms_u64.saturating_add(1);
                let last_warn = self.last_overflow_warn_ms.load(Ordering::Acquire);
                if (last_warn == 0
                    || warn_ts.saturating_sub(last_warn) >= self.overflow_warn_interval_ms)
                    && self
                        .last_overflow_warn_ms
                        .compare_exchange(last_warn, warn_ts, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    #[cfg(test)]
                    self.overflow_warn_count.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        max_buckets = self.max_buckets,
                        overflow_multiplier = self.overflow_multiplier,
                        "rate limiter exact table saturated; routing unknown keys to shared overflow key"
                    );
                }
                return false;
            }
        }
        self.buckets.or_insert_with_and(
            key,
            || AtomicIpBucket::new(now_coarse_ms),
            |entry| {
                entry.last_seen_ms.store(now_coarse_ms, Ordering::Relaxed);
            },
        );
        true
    }

    fn apply_shared_debt_at(&self, key: Option<K>, debt: Duration, reference: Instant) {
        match key {
            Some(k) => {
                let now = Instant::now();
                let (_, now_coarse_ms) = duration_to_ns_and_coarse_ms(
                    now.saturating_duration_since(self.epoch),
                    self.coarse_last_seen,
                );
                let ref_ns = reference
                    .saturating_duration_since(self.epoch)
                    .as_nanos()
                    .min(u64::MAX as u128) as u64;
                let debt_ns = debt.as_nanos().min(u64::MAX as u128) as u64;
                let target_tat = ref_ns.saturating_add(debt_ns);
                if let Some(entry) = self.buckets.get(&k) {
                    entry.apply_shared_debt(target_tat, now_coarse_ms);
                } else if self.buckets.len() < self.max_buckets {
                    self.buckets.or_insert_with_and(
                        k,
                        || AtomicIpBucket::new(now_coarse_ms),
                        |entry| entry.apply_shared_debt(target_tat, now_coarse_ms),
                    );
                }
            }
            None => {
                self.overflow.apply_shared_debt(debt, reference);
            }
        }
    }
}

struct PerKeyLimiter {
    strategy: RateLimitStrategy,
    header: Option<HeaderName>,
    claim_path: Vec<String>,
    table: BoundedKeyTable<IdentityBucketKey>,
}

pub struct RateLimiter {
    inner: RateLimiterInner,
    batched_active: Arc<AtomicBool>,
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

    /// Synchronous pre-auth check supporting `global`, `ip`, and `header` strategies.
    /// Returns `None` only for `Cluster(Exact)`, which must await `ClusterRateLimiter::check_exact_pre_auth`.
    #[inline]
    pub fn try_check_pre_auth_sync(
        &self,
        client_ip: IpAddr,
        headers: &HeaderMap,
    ) -> Option<RateLimitDecision> {
        match self {
            Self::Local(l) => Some(l.check_pre_auth(client_ip, headers)),
            Self::Cluster(c) => c.try_check_pre_auth_sync(client_ip, headers),
        }
    }

    /// Synchronous post-auth identity check (`api_key`, `jwt_claim`).
    /// Returns `None` only for `Cluster(Exact)`, which must await `ClusterRateLimiter::check_exact_identity`.
    #[inline]
    pub fn try_check_identity_sync(&self, key: IdentityBucketKey) -> Option<RateLimitDecision> {
        match self {
            Self::Local(l) => Some(l.check_with_identity(key)),
            Self::Cluster(c) => c.try_check_identity_sync(key),
        }
    }
}

#[cfg(test)]
type SweepVisitHook = Box<dyn FnMut(IpBucketKey, &AtomicBool) + Send>;

enum RateLimiterInner {
    Global(AtomicGcraBucket),
    PerIp(BoundedKeyTable<IpBucketKey>),
    PerKey(Box<PerKeyLimiter>),
    /// Never part of a cluster.
    Group(Box<GroupLimiter>),
}

/// Nanoseconds between two requests at this rate per second.
pub(crate) fn interval_ns(rate: f64) -> u64 {
    (1_000_000_000.0 / rate).round().clamp(1.0, u64::MAX as f64) as u64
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
        Self::from_config_with_overflow_counter(cfg, Arc::new(AtomicU64::new(0)))
    }

    pub fn from_config_with_overflow_counter(
        cfg: &RateLimitConfig,
        overflow_events: Arc<AtomicU64>,
    ) -> Self {
        Self::from_config_with_limits_and_counter(
            cfg,
            MAX_IP_BUCKETS,
            SWEEP_INTERVAL_MS,
            Duration::from_secs(STALE_BUCKET_SECS),
            OVERFLOW_WARN_INTERVAL_MS,
            overflow_events,
        )
    }

    #[cfg(test)]
    fn from_config_with_limits(
        cfg: &RateLimitConfig,
        max_buckets: usize,
        sweep_interval_ms: u64,
        stale_after: Duration,
        overflow_warn_interval_ms: u64,
    ) -> Self {
        Self::from_config_with_limits_and_counter(
            cfg,
            max_buckets,
            sweep_interval_ms,
            stale_after,
            overflow_warn_interval_ms,
            Arc::new(AtomicU64::new(0)),
        )
    }

    fn from_config_with_limits_and_counter(
        cfg: &RateLimitConfig,
        max_buckets: usize,
        sweep_interval_ms: u64,
        stale_after: Duration,
        overflow_warn_interval_ms: u64,
        overflow_events: Arc<AtomicU64>,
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
                RateLimiterInner::PerIp(BoundedKeyTable::new(BoundedKeyTableSpec {
                    rate,
                    burst,
                    overflow_multiplier,
                    max_buckets,
                    sweep_interval_ms,
                    stale_after,
                    overflow_warn_interval_ms,
                    overflow_events,
                    now,
                }))
            }
            strategy @ (RateLimitStrategy::Header
            | RateLimitStrategy::ApiKey
            | RateLimitStrategy::JwtClaim) => {
                let header = cfg
                    .header
                    .as_deref()
                    .and_then(|h| HeaderName::from_bytes(h.trim().as_bytes()).ok());
                let claim_path = cfg
                    .claim
                    .as_deref()
                    .map(|c| {
                        c.split('.')
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                RateLimiterInner::PerKey(Box::new(PerKeyLimiter {
                    strategy,
                    header,
                    claim_path,
                    table: BoundedKeyTable::new(BoundedKeyTableSpec {
                        rate,
                        burst,
                        overflow_multiplier,
                        max_buckets,
                        sweep_interval_ms,
                        stale_after,
                        overflow_warn_interval_ms,
                        overflow_events,
                        now,
                    }),
                }))
            }
        };
        Self {
            inner,
            batched_active: Arc::new(AtomicBool::new(false)),
        }
    }

    /// A limiter for each client IP that keeps them in the table of a group.
    pub fn for_group(
        cfg: &RateLimitConfig,
        table: Arc<ClientTable>,
        overflow_events: Arc<AtomicU64>,
    ) -> Self {
        let burst = effective_burst(cfg);
        let shared = u64::from(cfg.overflow_multiplier.max(1));
        let limit = |times: u64| {
            let rate = cfg.per_second * times as f64;
            AtomicGcraBucket::new(rate, burst.saturating_mul(times), Instant::now())
        };
        let own = limit(1);
        let limiter = GroupLimiter {
            id: NEXT_LIMITER.fetch_add(1, Ordering::Relaxed),
            table,
            interval_ns: own.interval_ns,
            burst_window_ns: own.burst_window_ns,
            limit_u32: own.limit_u32,
            overflow: limit(shared),
            overflow_events,
        };
        Self {
            inner: RateLimiterInner::Group(Box::new(limiter)),
            batched_active: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The table of the group, and what identifies this limiter in it.
    #[cfg(feature = "k8s")]
    pub(crate) fn group(&self) -> Option<(&Arc<ClientTable>, u64)> {
        match &self.inner {
            RateLimiterInner::Group(limiter) => Some((&limiter.table, limiter.id)),
            _ => None,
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

    #[inline]
    pub fn strategy(&self) -> RateLimitStrategy {
        match &self.inner {
            RateLimiterInner::Global(_) => RateLimitStrategy::Global,
            RateLimiterInner::PerIp(_) | RateLimiterInner::Group(_) => RateLimitStrategy::Ip,
            RateLimiterInner::PerKey(pk) => pk.strategy,
        }
    }

    /// Returns `true` when this limiter partitions by authenticated identity (`api_key` or `jwt_claim`)
    /// and must therefore run immediately after authentication succeeds.
    #[inline]
    pub fn is_post_auth(&self) -> bool {
        matches!(
            self.strategy(),
            RateLimitStrategy::ApiKey | RateLimitStrategy::JwtClaim
        )
    }

    /// Dot-separated JWT/introspection claim path when `strategy == JwtClaim`.
    #[inline]
    pub fn claim_path(&self) -> Option<&[String]> {
        match &self.inner {
            RateLimiterInner::PerKey(pk)
                if pk.strategy == RateLimitStrategy::JwtClaim && !pk.claim_path.is_empty() =>
            {
                Some(pk.claim_path.as_slice())
            }
            _ => None,
        }
    }

    /// Resolve the pre-auth identity bucket key for `strategy == Header` (falls back to `client_ip`
    /// when the header is absent/empty or for non-header strategies).
    #[inline]
    pub fn pre_auth_identity_key(
        &self,
        client_ip: IpAddr,
        headers: &HeaderMap,
    ) -> IdentityBucketKey {
        if let RateLimiterInner::PerKey(pk) = &self.inner {
            if pk.strategy == RateLimitStrategy::Header {
                if let Some(hn) = pk.header.as_ref() {
                    let mut iter = headers
                        .get_all(hn)
                        .iter()
                        .map(|v| v.as_bytes().trim_ascii())
                        .filter(|b| !b.is_empty());
                    if let Some(first) = iter.next() {
                        if iter.next().is_some() {
                            // Ambiguous duplicate identity headers: fall back to client IP so
                            // attackers cannot mint unbounded distinct rate-limit buckets by
                            // appending/prepending dummy header values.
                            return IdentityBucketKey::from_ip(client_ip);
                        }
                        return IdentityBucketKey::from_identity_bytes(first);
                    }
                }
                return IdentityBucketKey::from_ip(client_ip);
            }
        }
        IdentityBucketKey::from_ip(client_ip)
    }

    /// Track `client_ip` in the local bounded key table for cluster `Exact` mode.
    /// Returns `false` when the table is saturated so callers route to the shared overflow Redis key.
    #[inline]
    pub(crate) fn admit_exact_ip(&self, client_ip: IpAddr) -> bool {
        match &self.inner {
            RateLimiterInner::Global(_) | RateLimiterInner::Group(_) => true,
            RateLimiterInner::PerIp(table) => {
                table.admit_key_bounded(IpBucketKey::from_ip(client_ip))
            }
            RateLimiterInner::PerKey(pk) => pk
                .table
                .admit_key_bounded(IdentityBucketKey::from_ip(client_ip)),
        }
    }

    #[inline]
    fn ip_bucket(key: IdentityBucketKey) -> IpBucketKey {
        match key {
            IdentityBucketKey::Ip(ip) => ip,
            IdentityBucketKey::KeyHash(h) => Self::fold_key_hash_to_ip_bucket(h),
        }
    }

    #[inline]
    fn fold_key_hash_to_ip_bucket(h: [u8; 16]) -> IpBucketKey {
        IpBucketKey::V6Prefix(u64::from_be_bytes(h[..8].try_into().unwrap()))
    }

    /// Track an `IdentityBucketKey` in the local bounded key table for cluster `Exact` mode.
    /// Returns `false` when the table is saturated so callers route to the shared overflow Redis key.
    #[inline]
    pub(crate) fn admit_exact_identity(&self, id_key: IdentityBucketKey) -> bool {
        match &self.inner {
            RateLimiterInner::Global(_) | RateLimiterInner::Group(_) => true,
            RateLimiterInner::PerIp(table) => match id_key {
                IdentityBucketKey::Ip(ip_key) => table.admit_key_bounded(ip_key),
                IdentityBucketKey::KeyHash(h) => {
                    table.admit_key_bounded(Self::fold_key_hash_to_ip_bucket(h))
                }
            },
            RateLimiterInner::PerKey(pk) => pk.table.admit_key_bounded(id_key),
        }
    }

    /// Check whether a request from `client_ip` is permitted.
    #[inline]
    pub fn check(&self, client_ip: IpAddr) -> bool {
        self.check_detailed(client_ip).allowed
    }

    /// Check whether a request from `client_ip` is permitted and return exact `Retry-After`
    /// metadata on rejection with zero extra overhead on allowed requests.
    #[inline]
    pub fn check_detailed(&self, client_ip: IpAddr) -> RateLimitDecision {
        self.check_ip_inner(client_ip, None).0
    }

    /// Admit exactly like `check`; when allowed and batched mode is active, increment the
    /// bucket's unreported counter and return `flush_now = true` once the counter reaches
    /// `max_batch`. When batched mode is inactive, behaves like `check` without mutating
    /// unreported counters or dirty-bucket pins.
    #[inline]
    pub fn check_and_count(&self, ip: IpAddr, max_batch: u32) -> (bool, bool) {
        let (decision, flush_now) = self.check_ip_inner(ip, self.active_batch_cap(max_batch));
        (decision.allowed, flush_now)
    }

    #[inline]
    fn active_batch_cap(&self, max_batch: u32) -> Option<u32> {
        if self.batched_active.load(Ordering::Acquire) {
            Some(max_batch)
        } else {
            None
        }
    }

    #[inline]
    fn check_ip_inner(
        &self,
        client_ip: IpAddr,
        count_batch: Option<u32>,
    ) -> (RateLimitDecision, bool) {
        let now = Instant::now();
        match &self.inner {
            RateLimiterInner::Global(bucket) => match count_batch {
                Some(max_batch) => bucket.try_acquire_and_count(now, max_batch),
                None => (bucket.try_acquire(now), false),
            },
            RateLimiterInner::PerIp(table) => table.check(
                IpBucketKey::from_ip(client_ip),
                now,
                count_batch,
                &self.batched_active,
            ),
            RateLimiterInner::PerKey(pk) => pk.table.check(
                IdentityBucketKey::from_ip(client_ip),
                now,
                count_batch,
                &self.batched_active,
            ),
            RateLimiterInner::Group(limiter) => {
                (limiter.check(IpBucketKey::from_ip(client_ip), now), false)
            }
        }
    }

    /// Pre-auth rate-limit check supporting `global`, `ip`, and `header` strategies.
    /// When `strategy == Header` and the header is absent/empty, safely falls back to `client_ip`.
    #[inline]
    pub fn check_pre_auth(&self, client_ip: IpAddr, headers: &HeaderMap) -> RateLimitDecision {
        self.check_pre_auth_inner(client_ip, headers, None).0
    }

    /// Pre-auth rate-limit check with batched unreported counting for cluster batched mode.
    #[inline]
    pub fn check_pre_auth_and_count(
        &self,
        client_ip: IpAddr,
        headers: &HeaderMap,
        max_batch: u32,
    ) -> (RateLimitDecision, bool) {
        self.check_pre_auth_inner(client_ip, headers, self.active_batch_cap(max_batch))
    }

    #[inline]
    fn check_pre_auth_inner(
        &self,
        client_ip: IpAddr,
        headers: &HeaderMap,
        count_batch: Option<u32>,
    ) -> (RateLimitDecision, bool) {
        let now = Instant::now();
        match &self.inner {
            RateLimiterInner::Global(bucket) => match count_batch {
                Some(max_batch) => bucket.try_acquire_and_count(now, max_batch),
                None => (bucket.try_acquire(now), false),
            },
            RateLimiterInner::PerIp(table) => table.check(
                IpBucketKey::from_ip(client_ip),
                now,
                count_batch,
                &self.batched_active,
            ),
            RateLimiterInner::PerKey(pk) => {
                let key = self.pre_auth_identity_key(client_ip, headers);
                pk.table.check(key, now, count_batch, &self.batched_active)
            }
            RateLimiterInner::Group(limiter) => {
                (limiter.check(IpBucketKey::from_ip(client_ip), now), false)
            }
        }
    }

    /// Post-auth identity check using a pre-hashed `IdentityBucketKey` (for `api_key` or `jwt_claim`).
    #[inline]
    pub fn check_with_identity(&self, key: IdentityBucketKey) -> RateLimitDecision {
        self.check_with_identity_inner(key, None).0
    }

    /// Post-auth identity check with batched unreported counting for cluster batched mode.
    #[inline]
    pub fn check_with_identity_and_count(
        &self,
        key: IdentityBucketKey,
        max_batch: u32,
    ) -> (RateLimitDecision, bool) {
        self.check_with_identity_inner(key, self.active_batch_cap(max_batch))
    }

    #[inline]
    fn check_with_identity_inner(
        &self,
        key: IdentityBucketKey,
        count_batch: Option<u32>,
    ) -> (RateLimitDecision, bool) {
        let now = Instant::now();
        match &self.inner {
            RateLimiterInner::Global(bucket) => match count_batch {
                Some(max_batch) => bucket.try_acquire_and_count(now, max_batch),
                None => (bucket.try_acquire(now), false),
            },
            RateLimiterInner::PerKey(pk) => {
                pk.table.check(key, now, count_batch, &self.batched_active)
            }
            RateLimiterInner::PerIp(table) => {
                table.check(Self::ip_bucket(key), now, count_batch, &self.batched_active)
            }
            RateLimiterInner::Group(limiter) => (limiter.check(Self::ip_bucket(key), now), false),
        }
    }

    /// Total number of requests routed through the shared overflow bucket.
    #[inline]
    pub fn overflow_events(&self) -> u64 {
        match &self.inner {
            RateLimiterInner::Global(_) => 0,
            RateLimiterInner::PerIp(table) => table.overflow_events.load(Ordering::Relaxed),
            RateLimiterInner::PerKey(pk) => pk.table.overflow_events.load(Ordering::Relaxed),
            RateLimiterInner::Group(limiter) => limiter.overflow_events.load(Ordering::Relaxed),
        }
    }

    /// Swap unreported admission counters to 0 and invoke `f` for each bucket with count > 0.
    /// In per-IP mode, visits only dirty buckets (O(dirty) rather than O(all buckets)).
    pub fn drain_unreported(&self, f: &mut dyn FnMut(Option<IpAddr>, u32)) {
        self.drain_unreported_with_earliest(&mut |ip, count, _| f(ip, count));
    }

    /// Swap unreported admission counters and earliest-admission timestamps to 0/None and invoke
    /// `f(ip, count, earliest_at)` for each bucket with `count > 0`.
    pub fn drain_unreported_with_earliest(&self, f: &mut dyn FnMut(Option<IpAddr>, u32, Instant)) {
        self.drain_unreported_identities_with_earliest(&mut |key, count, earliest| {
            let ip = key.and_then(|k| match k {
                IdentityBucketKey::Ip(ipk) => Some(ipk.to_ip()),
                IdentityBucketKey::KeyHash(_) => None,
            });
            f(ip, count, earliest);
        });
    }

    /// Drain and discard any unreported batched admission counts and dirty-bucket pins,
    /// returning `true` if at least one non-zero count was present.
    pub fn clear_unreported_if_any(&self) -> bool {
        let mut had_any = false;
        self.drain_unreported_identities_with_earliest(&mut |_, count, _| {
            if count > 0 {
                had_any = true;
            }
        });
        had_any
    }

    /// Swap unreported admission counters and earliest-admission timestamps to 0/None for all
    /// strategies (including identity strategies `header`, `api_key`, `jwt_claim`).
    pub fn drain_unreported_identities_with_earliest(
        &self,
        f: &mut dyn FnMut(Option<IdentityBucketKey>, u32, Instant),
    ) {
        match &self.inner {
            RateLimiterInner::Global(bucket) => {
                let (count, earliest) = bucket.drain_unreported();
                if count > 0 {
                    f(None, count, earliest.unwrap_or_else(Instant::now));
                }
            }
            RateLimiterInner::PerIp(table) => {
                table.drain_unreported_with_earliest(&mut |key, count, earliest| {
                    f(key.map(IdentityBucketKey::Ip), count, earliest);
                });
            }
            RateLimiterInner::PerKey(pk) => {
                pk.table.drain_unreported_with_earliest(f);
            }
            RateLimiterInner::Group(_) => {}
        }
    }

    /// Clear any unreported batched admission counts and dirty-bucket pins.
    /// Called when a carried-over limiter transitions out of `batched` mode on SIGHUP reload
    /// so stale buckets are no longer pinned from eviction.
    pub fn clear_unreported(&self) {
        self.drain_unreported_identities_with_earliest(&mut |_, _, _| {});
    }

    /// Advance the local bucket TAT forward only: `tat = max(tat, now + debt)`.
    pub fn apply_shared_debt(&self, ip: Option<IpAddr>, debt: Duration) {
        self.apply_shared_debt_at(ip, debt, Instant::now());
    }

    /// Advance the local bucket TAT forward only relative to `reference`:
    /// `tat = max(tat, reference + debt)`.
    pub fn apply_shared_debt_at(&self, ip: Option<IpAddr>, debt: Duration, reference: Instant) {
        self.apply_shared_debt_identity_at(ip.map(IdentityBucketKey::from_ip), debt, reference);
    }

    /// Advance the local bucket TAT forward only for any strategy key relative to `reference`.
    pub fn apply_shared_debt_identity_at(
        &self,
        key: Option<IdentityBucketKey>,
        debt: Duration,
        reference: Instant,
    ) {
        if debt.is_zero() {
            return;
        }
        match &self.inner {
            RateLimiterInner::Global(bucket) => {
                bucket.apply_shared_debt(debt, reference);
            }
            RateLimiterInner::PerIp(table) => {
                table.apply_shared_debt_at(key.map(Self::ip_bucket), debt, reference);
            }
            RateLimiterInner::PerKey(pk) => {
                pk.table.apply_shared_debt_at(key, debt, reference);
            }
            RateLimiterInner::Group(_) => {}
        }
    }

    #[cfg(test)]
    fn bucket_count(&self) -> usize {
        match &self.inner {
            RateLimiterInner::Global(_) => 1,
            RateLimiterInner::PerIp(table) => table.buckets.len(),
            RateLimiterInner::PerKey(pk) => pk.table.buckets.len(),
            RateLimiterInner::Group(limiter) => limiter.table.clients.len(),
        }
    }

    #[cfg(test)]
    fn overflow_warn_count(&self) -> u64 {
        match &self.inner {
            RateLimiterInner::Global(_) | RateLimiterInner::Group(_) => 0,
            RateLimiterInner::PerIp(table) => table.overflow_warn_count.load(Ordering::Relaxed),
            RateLimiterInner::PerKey(pk) => pk.table.overflow_warn_count.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    fn set_sweep_visit_hook(&self, hook: Option<SweepVisitHook>) {
        if let RateLimiterInner::PerIp(table) = &self.inner {
            *table.on_sweep_visit.lock() = hook;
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
            header: None,
            claim: None,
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
            header: None,
            claim: None,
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
            header: None,
            claim: None,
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
            header: None,
            claim: None,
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
                header: None,
                claim: None,
                overflow_multiplier: 1,
                cluster_mode: None,
            };
            let rl = RateLimiter::from_config(&cfg);
            let ip: IpAddr = "198.51.100.42".parse().unwrap();
            let debt_ip = match strategy {
                RateLimitStrategy::Global => None,
                _ => Some(ip),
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
                header: None,
                claim: None,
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
                header: None,
                claim: None,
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
                _ => Some(ip),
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
        if let RateLimiterInner::PerIp(table) = &rl.inner {
            let key_c = IpBucketKey::from_ip(ip_c);
            if let Some(entry) = table.buckets.get(&key_c) {
                let mut b = entry.batch.lock();
                b.unreported = 1;
                b.earliest_unreported = Some(Instant::now());
                b.in_dirty = true;
                entry.has_batch_state.store(true, Ordering::Release);
            }
            table.dirty.lock().push(key_c);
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
                header: None,
                claim: None,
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
                RateLimiterInner::PerIp(table) => {
                    let key = IpBucketKey::from_ip(ip);
                    if let Some(entry) = table.buckets.get(&key) {
                        let mut b = entry.batch.lock();
                        b.unreported = 1;
                        b.earliest_unreported = Some(Instant::now());
                        b.in_dirty = true;
                    }
                    table.dirty.lock().push(key);
                }
                RateLimiterInner::PerKey(_) | RateLimiterInner::Group(_) => {}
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
                _ => Some(ip),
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
                header: None,
                claim: None,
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
        if let RateLimiterInner::PerIp(table) = &rl.inner {
            for key in [key_a, key_b] {
                if let Some(entry) = table.buckets.get(&key) {
                    let mut b = entry.batch.lock();
                    b.unreported = 1;
                    b.earliest_unreported = Some(Instant::now());
                    b.in_dirty = true;
                    entry.has_batch_state.store(true, Ordering::Release);
                }
                table.dirty.lock().push(key);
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
        if let RateLimiterInner::PerIp(table) = &rl.inner {
            assert!(
                table.buckets.get(&first_key).is_none(),
                "bucket visited before batched flip must be evicted"
            );
            let second_entry = table
                .buckets
                .get(&second_key)
                .expect("bucket visited after batched flip must remain pinned");
            let b = second_entry.batch.lock();
            assert_eq!(b.unreported, 1);
            assert!(b.earliest_unreported.is_some());
            assert!(b.in_dirty);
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
        if let RateLimiterInner::PerIp(table) = &rl.inner {
            if let Some(entry) = table.buckets.get(&key_b) {
                let mut b = entry.batch.lock();
                b.unreported = 1;
                b.earliest_unreported = Some(Instant::now());
                b.in_dirty = true;
                entry.has_batch_state.store(true, Ordering::Release);
            }
            table.dirty.lock().push(key_b);
        }

        // Sweep while inactive: ip_a is evicted; ip_b is retained (fresh) with in_dirty cleared,
        // while key_b remains in the dirty list.
        assert!(rl.check(ip_c));
        assert_eq!(rl.bucket_count(), 2);
        if let RateLimiterInner::PerIp(table) = &rl.inner {
            let entry_b = table
                .buckets
                .get(&key_b)
                .expect("fresh bucket ip_b must be retained");
            let b = entry_b.batch.lock();
            assert!(!b.in_dirty);
            assert_eq!(b.unreported, 0);
            assert!(b.earliest_unreported.is_none());
            drop(b);
            assert_eq!(
                table.dirty.lock().as_slice(),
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
        if let RateLimiterInner::PerIp(table) = &rl.inner {
            table.dirty.lock().push(key_b);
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

    #[test]
    fn check_detailed_returns_accurate_retry_after_and_overflow_count() {
        let rl = RateLimiter::from_config_with_limits(
            &ip_cfg(2.0, 1), // 500ms per token, burst 1
            1,
            10_000,
            Duration::from_secs(60),
            10_000,
        );
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();

        let d1 = rl.check_detailed(ip1);
        assert!(d1.allowed);
        assert_eq!(d1.limit, 1);
        assert_eq!(d1.retry_after_ms, 0);

        let d2 = rl.check_detailed(ip1);
        assert!(!d2.allowed);
        assert_eq!(d2.limit, 1);
        assert!(
            d2.retry_after_ms >= 400 && d2.retry_after_ms <= 550,
            "expected ~500ms retry_after, got {}ms",
            d2.retry_after_ms
        );

        // Table cap = 1 -> ip2 routes to overflow and increments overflow_events
        assert_eq!(rl.overflow_events(), 0);
        let d_ov = rl.check_detailed(ip2);
        assert!(d_ov.allowed);
        assert_eq!(rl.overflow_events(), 1);
    }

    #[test]
    fn bucket_freshness_keeps_concurrent_newer_timestamps_and_handles_long_uptimes() {
        let stale_ms = 60_000u64;
        // Normal fresh & stale checks
        assert!(is_bucket_fresh(10_000, 10_000, stale_ms));
        assert!(is_bucket_fresh(69_999, 10_000, stale_ms));
        assert!(!is_bucket_fresh(70_000, 10_000, stale_ms));

        // Concurrent writer advanced `last_seen_ms` past sweep snapshot `now_ms`: must NEVER evict!
        assert!(is_bucket_fresh(10_000, 11_000, stale_ms));
        assert!(is_bucket_fresh(10_000, 12_000, stale_ms));

        // Idle for >24.85 days (2^31 ms) and >49.7 days (2^32 ms): must be evicted, never wrap.
        let past_25_days = (1u64 << 31) + 100_000;
        assert!(!is_bucket_fresh(past_25_days, 10_000, stale_ms));
        let past_50_days = (u32::MAX as u64) + 100_000;
        assert!(!is_bucket_fresh(past_50_days, 10_000, stale_ms));
        assert!(is_bucket_fresh(
            past_50_days,
            past_50_days - 1_000,
            stale_ms
        ));
    }

    #[test]
    fn unused_limiter_allocates_no_buckets() {
        let limiter = RateLimiter::from_config(&RateLimitConfig {
            per_second: 10.0,
            strategy: RateLimitStrategy::Ip,
            ..Default::default()
        });
        let RateLimiterInner::PerIp(table) = &limiter.inner else {
            panic!("expected a per-IP limiter");
        };
        assert_eq!(table.buckets.allocated_capacity(), 0);
        assert!(limiter.check("192.0.2.1".parse().unwrap()));
        assert!(table.buckets.allocated_capacity() > 0);
    }

    #[test]
    fn admit_exact_identity_bounds_key_hash_on_per_ip_limiter() {
        let rl = RateLimiter::from_config_with_limits(
            &ip_cfg(10.0, 10),
            2,
            10_000,
            Duration::from_secs(60),
            10_000,
        );
        let k1 = IdentityBucketKey::from_identity_bytes(b"host-a.example.com");
        let k2 = IdentityBucketKey::from_identity_bytes(b"host-b.example.com");
        let k3 = IdentityBucketKey::from_identity_bytes(b"host-c.example.com");
        assert!(rl.admit_exact_identity(k1));
        assert!(rl.admit_exact_identity(k2));
        // 3rd distinct KeyHash exceeds max_buckets=2 -> must route to overflow (return false).
        assert!(!rl.admit_exact_identity(k3));
    }
}
