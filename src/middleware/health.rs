use crate::cluster::events::{ClusterEvent, ClusterEventSink, EventBus};
use crate::config::compiled::{CompiledUrlTemplate, HostOverride};
use crate::config::redact_configured_url;
use crate::config::{
    DiscoveryConfig, HealthCheckConfig, HealthCheckMode, LbStrategy, OutlierDetectionConfig,
};
use crate::proxy::l7::client::{UpstreamBody, UpstreamClient};
use arc_swap::ArcSwap;
use futures_util::stream::{self, StreamExt};
use http::header::HOST;
use http::{Method, Request, Uri};
use http_body_util::BodyExt;
use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

/// Maximum number of concurrent active health probes per backend tick.
const HEALTH_PROBE_CONCURRENCY: usize = 32;
/// Default cap for remote ejection durations when passive outlier detection is not configured.
const DEFAULT_REMOTE_EJECTION_CAP: Duration = Duration::from_secs(30);
/// Default maximum percentage of a backend's hosts that may remain ejected via remote signals.
const DEFAULT_MAX_REMOTE_EJECTION_PERCENT: u8 = 50;

/// State transition reported by [`HostSlot::record_active_result`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTransition {
    Unchanged,
    BecameUnhealthy,
    StillUnhealthy,
    BecameHealthy,
}

/// RAII container of background tasks (health probes, DNS discovery) tied to a `GatewayState`.
/// Dropping the `GatewayState` (e.g. after SIGHUP reload or shutdown) aborts every task cleanly.
#[derive(Default)]
pub struct BackgroundTaskGuard {
    handles: Vec<JoinHandle<()>>,
}

impl BackgroundTaskGuard {
    pub fn new() -> Self {
        Self {
            handles: Vec::new(),
        }
    }

    pub fn push(&mut self, handle: JoinHandle<()>) {
        self.handles.push(handle);
    }

    pub fn len(&self) -> usize {
        self.handles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }
}

impl Drop for BackgroundTaskGuard {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

/// Maximum pre-expanded Nginx Smooth Weighted Round-Robin table length (O(1) array lookup).
const MAX_PREEXPANDED_SWRR_SLOTS: u64 = 4096;

#[inline]
fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

/// Lock-free weighted host selection schedule pre-computed at compile time.
/// - `Uniform`: all weights equal -> single modulo (`0` extra overhead).
/// - `SmoothTable`: exact Nginx Smooth Weighted Round-Robin sequence (`O(1)` lookup, zero locks).
/// - `Cumulative`: fallback for huge coprime weights (`sum > 4096`) using coprime-stride binary search.
#[derive(Debug, Clone)]
pub enum WeightedSchedule {
    Uniform,
    SmoothTable(Vec<u16>),
    Cumulative {
        prefix: Vec<u64>,
        total: u64,
        stride: u64,
    },
}

impl WeightedSchedule {
    pub fn from_weights(weights: &[u32]) -> Self {
        if weights.len() <= 1 {
            return Self::Uniform;
        }
        let first = weights[0].max(1);
        if weights.iter().all(|&w| w.max(1) == first) {
            return Self::Uniform;
        }

        let mut g = weights[0].max(1) as u64;
        for &w in &weights[1..] {
            g = gcd_u64(g, w.max(1) as u64);
        }
        let reduced: Vec<u64> = weights.iter().map(|&w| (w.max(1) as u64) / g).collect();
        let sum: u64 = reduced.iter().copied().fold(0u64, u64::saturating_add);

        if sum <= MAX_PREEXPANDED_SWRR_SLOTS && weights.len() <= u16::MAX as usize {
            // Exact Nginx Smooth Weighted Round-Robin pre-expanded once at compile time
            let mut current = vec![0i64; reduced.len()];
            let total_i = sum as i64;
            let mut slots = Vec::with_capacity(sum as usize);
            for _ in 0..sum {
                let mut best_idx = 0usize;
                let mut best_val = i64::MIN;
                for i in 0..reduced.len() {
                    current[i] += reduced[i] as i64;
                    if current[i] > best_val {
                        best_val = current[i];
                        best_idx = i;
                    }
                }
                current[best_idx] -= total_i;
                slots.push(best_idx as u16);
            }
            return Self::SmoothTable(slots);
        }

        let mut prefix = Vec::with_capacity(reduced.len());
        let mut acc = 0u64;
        for r in reduced {
            acc = acc.saturating_add(r);
            prefix.push(acc);
        }
        let total = acc.max(1);
        // Compute a Weyl/golden-ratio stride strictly coprime to `total` so every residue
        // `0..total` is visited evenly and no tail host is ever starved (note: the raw
        // golden-ratio constant 0x9e37_79b9_7f4a_7c15 is divisible by 5).
        let mut stride = (((total as u128).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 64) as u64;
        if total == 1 {
            stride = 1;
        } else {
            if stride == 0 {
                stride = 1;
            }
            while gcd_u64(stride, total) != 1 {
                stride += 1;
                if stride >= total {
                    stride = 1;
                }
            }
        }
        Self::Cumulative {
            prefix,
            total,
            stride,
        }
    }

    /// Pick the primary host index for `cursor` (`attempt == 0`) in O(1) (or O(log N) for huge coprime weights).
    #[inline]
    pub fn pick(&self, cursor: usize, host_len: usize) -> usize {
        if host_len <= 1 {
            return 0;
        }
        match self {
            Self::Uniform => cursor % host_len,
            Self::SmoothTable(slots) => (slots[cursor % slots.len()] as usize) % host_len,
            Self::Cumulative {
                prefix,
                total,
                stride,
            } => {
                let target = (((cursor as u128) * (*stride as u128)) % (*total as u128)) as u64;
                let idx = prefix.partition_point(|&c| c <= target);
                idx.min(host_len - 1)
            }
        }
    }
}

/// RAII guard tracking an active upstream request on a `HostSlot` for `least_connections` LB.
/// Only created when `lb_strategy: least_connections` is active (zero cost for `round_robin`).
pub struct HostInFlightGuard(Arc<HostSlot>);

impl Drop for HostInFlightGuard {
    #[inline]
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

#[inline]
pub(crate) fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Deterministic rendezvous-hash seed for a client IP (stable across processes and replicas so
/// every Axle node maps the same client to the same host).
#[inline]
pub fn hrw_client_seed(client_ip: IpAddr) -> usize {
    let h = match client_ip.to_canonical() {
        IpAddr::V4(v4) => splitmix64(u32::from(v4) as u64),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            splitmix64((bits >> 64) as u64) ^ splitmix64(bits as u64).rotate_left(17)
        }
    };
    h as usize
}

fn hrw_host_key(host: &str) -> u64 {
    use sha2::{Digest as _, Sha256};
    let d = Sha256::digest(host.as_bytes());
    u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

/// Per-host health, weight, active in-flight load, and passive outlier state.
pub struct HostSlot {
    pub host: String,
    hrw_key: u64,
    pub static_uri: Option<Uri>,
    pub weight: u32,
    in_flight: AtomicUsize,
    active_healthy: AtomicBool,
    active_successes: AtomicU32,
    active_failures: AtomicU32,
    outlier_failures: AtomicU32,
    ejection_count: AtomicU32,
    /// Ejection deadline in milliseconds since `HostHealthPool::epoch` (0 = not ejected).
    ejected_until_ms: AtomicU64,
    /// Remote ejection deadline in milliseconds since `HostHealthPool::epoch` (0 = not remotely ejected).
    remote_ejected_until_ms: AtomicU64,
    /// Timestamp (ms since epoch) after which a healthy response decays `ejection_count` by 1.
    decay_after_ms: AtomicU64,
}

impl HostSlot {
    pub fn new(host: String, static_uri: Option<Uri>) -> Self {
        Self::with_weight(host, static_uri, 1)
    }

    /// Distinguish the `n`th repetition of a host in `hosts` so `hrw` adds up the weights of
    /// duplicates instead of scoring them identically.
    pub fn with_duplicate_index(mut self, n: usize) -> Self {
        if n > 0 {
            self.hrw_key = splitmix64(self.hrw_key ^ n as u64);
        }
        self
    }

    pub fn with_weight(host: String, static_uri: Option<Uri>, weight: u32) -> Self {
        Self {
            hrw_key: hrw_host_key(&host),
            host,
            static_uri,
            weight: weight.max(1),
            in_flight: AtomicUsize::new(0),
            active_healthy: AtomicBool::new(true),
            active_successes: AtomicU32::new(0),
            active_failures: AtomicU32::new(0),
            outlier_failures: AtomicU32::new(0),
            ejection_count: AtomicU32::new(0),
            ejected_until_ms: AtomicU64::new(0),
            remote_ejected_until_ms: AtomicU64::new(0),
            decay_after_ms: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn acquire_in_flight(self: &Arc<Self>) -> HostInFlightGuard {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        HostInFlightGuard(Arc::clone(self))
    }

    /// Returns `true` when this host is actively healthy AND not currently ejected locally or remotely.
    #[inline]
    pub fn is_available(&self, now_ms: u64) -> bool {
        if !self.active_healthy.load(Ordering::Relaxed) {
            return false;
        }
        let until = self.ejected_until_ms.load(Ordering::Relaxed);
        if until != 0 && now_ms < until {
            return false;
        }
        let remote_until = self.remote_ejected_until_ms.load(Ordering::Relaxed);
        remote_until == 0 || now_ms >= remote_until
    }

    /// Update active health state from a single probe result and report the transition.
    pub fn record_active_result(&self, ok: bool, cfg: &HealthCheckConfig) -> ActiveTransition {
        if ok {
            self.active_failures.store(0, Ordering::Relaxed);
            let succ = self.active_successes.fetch_add(1, Ordering::Relaxed) + 1;
            if succ >= cfg.healthy_threshold {
                let was_healthy = self.active_healthy.swap(true, Ordering::Relaxed);
                if !was_healthy {
                    return ActiveTransition::BecameHealthy;
                }
            }
            ActiveTransition::Unchanged
        } else {
            self.active_successes.store(0, Ordering::Relaxed);
            let fail = self.active_failures.fetch_add(1, Ordering::Relaxed) + 1;
            if fail >= cfg.unhealthy_threshold {
                let was_healthy = self.active_healthy.swap(false, Ordering::Relaxed);
                if was_healthy {
                    ActiveTransition::BecameUnhealthy
                } else {
                    ActiveTransition::StillUnhealthy
                }
            } else if !self.active_healthy.load(Ordering::Relaxed) {
                ActiveTransition::StillUnhealthy
            } else {
                ActiveTransition::Unchanged
            }
        }
    }

    /// Record a successful proxied response: resets consecutive outlier failures and gradually
    /// decays `ejection_count` by 1 only after a sustained healthy period (`ejection_decay`,
    /// defaulting to `base_ejection_time`) beyond ejection expiry so flapping hosts still grow backoff.
    #[inline]
    pub fn record_passive_success(&self, now_ms: u64, cfg: &OutlierDetectionConfig) {
        if self.outlier_failures.load(Ordering::Relaxed) != 0 {
            self.outlier_failures.store(0, Ordering::Relaxed);
        }
        // Never cancel an active passive ejection early (e.g., from an already in-flight 200 OK)
        // and never decay `ejection_count` while still actively ejected.
        let until = self.ejected_until_ms.load(Ordering::Acquire);
        if until != 0 {
            if now_ms < until {
                return;
            }
            let _ = self.ejected_until_ms.compare_exchange(
                until,
                0,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
        if self.ejection_count.load(Ordering::Acquire) > 0 {
            let decay_at = self.decay_after_ms.load(Ordering::Acquire);
            if decay_at != 0 && now_ms >= decay_at {
                let decay_ms = u64::try_from(
                    cfg.ejection_decay
                        .unwrap_or(cfg.base_ejection_time)
                        .as_millis(),
                )
                .unwrap_or(u64::MAX)
                .max(1);
                let next_decay_at = now_ms.saturating_add(decay_ms);
                if self
                    .decay_after_ms
                    .compare_exchange(decay_at, next_decay_at, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    let mut c = self.ejection_count.load(Ordering::Acquire);
                    while c > 0 {
                        match self.ejection_count.compare_exchange_weak(
                            c,
                            c - 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => {
                                if c == 1 {
                                    // Only clear `decay_after_ms` if no concurrent ejection overwrote it.
                                    let _ = self.decay_after_ms.compare_exchange(
                                        next_decay_at,
                                        0,
                                        Ordering::AcqRel,
                                        Ordering::Relaxed,
                                    );
                                }
                                break;
                            }
                            Err(actual) => c = actual,
                        }
                    }
                }
            }
        }
    }

    /// Record a connect/timeout/5xx failure for passive outlier detection with exponential ejection.
    /// Returns `Some(duration)` when this failure triggered a passive ejection.
    #[inline]
    pub fn record_passive_failure(
        &self,
        now_ms: u64,
        cfg: &OutlierDetectionConfig,
    ) -> Option<Duration> {
        // If already passively ejected, ignore concurrent in-flight failures from the same outage
        // so backoff doesn't explode straight to `max_ejection_time`.
        let mut cur_until = self.ejected_until_ms.load(Ordering::Acquire);
        if cur_until != 0 && now_ms < cur_until {
            return None;
        }
        let fails = self.outlier_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= cfg.consecutive_failures {
            // Serialize ejection transition via CAS on `ejected_until_ms` so only one concurrent
            // failure in a burst advances `ejection_count` and emits a cluster event.
            // Retry the CAS if a concurrent `record_passive_success` merely cleared an expired
            // timestamp (`T1 -> 0`) while we were computing `until`.
            let next_count = self.ejection_count.load(Ordering::Acquire);
            let shift = next_count.min(16);
            let dur = cfg
                .base_ejection_time
                .saturating_mul(1u32 << shift)
                .min(cfg.max_ejection_time);
            let dur_ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX).max(1);
            let until = now_ms.saturating_add(dur_ms);
            loop {
                match self.ejected_until_ms.compare_exchange_weak(
                    cur_until,
                    until,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => {
                        if actual != 0 && now_ms < actual {
                            self.outlier_failures.store(0, Ordering::Relaxed);
                            return None;
                        }
                        cur_until = actual;
                    }
                }
            }
            self.outlier_failures.store(0, Ordering::Relaxed);
            let decay_ms = u64::try_from(
                cfg.ejection_decay
                    .unwrap_or(cfg.base_ejection_time)
                    .as_millis(),
            )
            .unwrap_or(u64::MAX)
            .max(1);
            // Publish `decay_after_ms` before incrementing `ejection_count` so a concurrent
            // `record_passive_success` never sees `ejection_count > 0` with stale `decay_after_ms`.
            self.decay_after_ms
                .store(until.saturating_add(decay_ms), Ordering::Release);
            let prev_ejects = self.ejection_count.fetch_add(1, Ordering::AcqRel);
            warn!(
                host = %redact_configured_url(&self.host),
                ejection_ms = dur_ms,
                ejections = prev_ejects + 1,
                "passive outlier detection ejected upstream host"
            );
            Some(dur)
        } else {
            None
        }
    }
}

/// Lock-free host pool supporting active health checks, passive outlier detection,
/// weighted smooth round-robin / least-connections selection, fail-open fallback,
/// and atomic host list replacement (for DNS discovery).
pub struct HostHealthPool {
    pub hosts: ArcSwap<Vec<Arc<HostSlot>>>,
    schedule: ArcSwap<WeightedSchedule>,
    pub lb_strategy: LbStrategy,
    epoch: Instant,
    pub health_check: Option<HealthCheckConfig>,
    pub outlier_detection: Option<OutlierDetectionConfig>,
    rr_counter: AtomicUsize,
    fallback_counter: AtomicUsize,
    cluster_sink: ClusterEventSink,
    max_remote_ejection_percent: AtomicU8,
    remote_eject_lock: Mutex<()>,
}

/// Weighted rendezvous score: `weight / -ln(u)` with `u` uniform in `(0, 1)`; the highest wins,
/// so each host receives a share proportional to its weight.
#[inline]
fn hrw_score(seed: usize, slot: &HostSlot) -> f64 {
    let h = splitmix64(seed as u64 ^ slot.hrw_key);
    let u = ((h >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
    slot.weight as f64 / -u.ln()
}

#[inline]
fn less_weighted_load(a: &HostSlot, b: &HostSlot) -> bool {
    let load_a = (a.in_flight_count() as u64).saturating_mul(b.weight as u64);
    let load_b = (b.in_flight_count() as u64).saturating_mul(a.weight as u64);
    load_a < load_b
}

impl HostHealthPool {
    pub fn new(
        initial_slots: Vec<Arc<HostSlot>>,
        health_check: Option<HealthCheckConfig>,
        outlier_detection: Option<OutlierDetectionConfig>,
    ) -> Self {
        Self::with_strategy(
            initial_slots,
            LbStrategy::RoundRobin,
            health_check,
            outlier_detection,
        )
    }

    pub fn with_strategy(
        initial_slots: Vec<Arc<HostSlot>>,
        lb_strategy: LbStrategy,
        health_check: Option<HealthCheckConfig>,
        outlier_detection: Option<OutlierDetectionConfig>,
    ) -> Self {
        let weights: Vec<u32> = initial_slots.iter().map(|s| s.weight).collect();
        let schedule = WeightedSchedule::from_weights(&weights);
        Self {
            hosts: ArcSwap::from_pointee(initial_slots),
            schedule: ArcSwap::from_pointee(schedule),
            lb_strategy,
            epoch: Instant::now(),
            health_check,
            outlier_detection,
            rr_counter: AtomicUsize::new(0),
            fallback_counter: AtomicUsize::new(0),
            cluster_sink: ClusterEventSink::empty(),
            max_remote_ejection_percent: AtomicU8::new(DEFAULT_MAX_REMOTE_EJECTION_PERCENT),
            remote_eject_lock: Mutex::new(()),
        }
    }

    /// Attach (or re-attach) this pool to the cluster event bus.
    ///
    /// Replaces any previously attached sink (e.g. across SIGHUP cluster reloads) and stores only
    /// a `Weak` reference to `bus` so pools held in old reload state never prevent `ClusterHandle`
    /// shutdown.
    pub fn attach_cluster(&self, bus: &Arc<EventBus>, id: String, max_remote_ejection_percent: u8) {
        self.max_remote_ejection_percent
            .store(max_remote_ejection_percent.min(100), Ordering::Relaxed);
        self.cluster_sink.attach(id, bus);
    }

    /// Detach this pool from any previously attached cluster event bus.
    pub fn detach_cluster(&self) {
        self.cluster_sink.detach();
    }

    /// Returns `true` if a cluster event sink is currently attached to this pool.
    pub fn has_cluster_sink(&self) -> bool {
        self.cluster_sink.is_attached()
    }

    #[cfg(test)]
    fn attach_test_sink(
        &self,
        id: String,
        max_remote_ejection_percent: u8,
        sink: impl Fn(ClusterEvent) + Send + Sync + 'static,
    ) {
        self.max_remote_ejection_percent
            .store(max_remote_ejection_percent.min(100), Ordering::Relaxed);
        self.cluster_sink.attach_test(id, sink);
    }

    #[inline]
    fn emit_host_eject(&self, host: &str, dur: Duration) {
        self.cluster_sink.emit_with(|id| ClusterEvent::HostEject {
            id,
            host: host.to_string(),
            for_ms: u64::try_from(dur.as_millis()).unwrap_or(u64::MAX).max(1),
        });
    }

    #[inline]
    fn emit_host_down(&self, host: &str, dur: Duration) {
        self.cluster_sink.emit_with(|id| ClusterEvent::HostDown {
            id,
            host: host.to_string(),
            for_ms: u64::try_from(dur.as_millis()).unwrap_or(u64::MAX).max(1),
        });
    }

    #[inline]
    fn emit_host_up(&self, host: &str) {
        self.cluster_sink.emit_with(|id| ClusterEvent::HostUp {
            id,
            host: host.to_string(),
        });
    }

    /// Apply a remote ejection (`HostEject` or `HostDown`) for `host`.
    ///
    /// Caps `dur` at `outlier_detection.base_ejection_time` (or 30s when outlier detection is not
    /// configured). Returns `false` and ignores the event when `host` is unknown, `dur` is zero,
    /// or applying it would make `unavailable_hosts * 100 > total_hosts * max_remote_ejection_percent`
    /// (exceeding the maximum percentage of hosts that may remain ejected via remote signals).
    /// Never emits a cluster event.
    pub fn apply_remote_ejection(&self, host: &str, dur: Duration) -> bool {
        self.apply_remote_unavailability(host, dur, self.remote_ejection_cap())
    }

    /// Apply a remote `HostDown`: like [`Self::apply_remote_ejection`], but allowed to last until
    /// the reporting peer's next probe when probes are rarer than the ejection cap.
    pub fn apply_remote_host_down(&self, host: &str, dur: Duration) -> bool {
        let probe_gap = self
            .health_check
            .as_ref()
            .map_or(Duration::ZERO, host_down_ttl);
        self.apply_remote_unavailability(host, dur, self.remote_ejection_cap().max(probe_gap))
    }

    fn remote_ejection_cap(&self) -> Duration {
        self.outlier_detection
            .as_ref()
            .map(|od| od.base_ejection_time)
            .unwrap_or(DEFAULT_REMOTE_EJECTION_CAP)
    }

    fn apply_remote_unavailability(&self, host: &str, dur: Duration, cap: Duration) -> bool {
        if dur.is_zero() {
            return false;
        }
        let effective = dur.min(cap);
        if effective.is_zero() {
            return false;
        }

        let _guard = self.remote_eject_lock.lock();
        let list = self.hosts.load();
        let total_hosts = list.len();
        let Some(target) = list.iter().find(|s| s.host == host) else {
            return false;
        };

        let now_ms = self.now_ms();
        let available_after = list
            .iter()
            .filter(|s| !Arc::ptr_eq(s, target) && s.is_available(now_ms))
            .count();
        let unavailable_after = total_hosts.saturating_sub(available_after);
        let max_pct = self.max_remote_ejection_percent.load(Ordering::Relaxed) as usize;
        if unavailable_after.saturating_mul(100) > total_hosts.saturating_mul(max_pct) {
            return false;
        }

        let dur_ms = u64::try_from(effective.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let until = now_ms.saturating_add(dur_ms);
        target
            .remote_ejected_until_ms
            .fetch_max(until, Ordering::Relaxed);
        true
    }

    /// Clear any active remote ejection for `host` (e.g. upon receiving `HostUp`).
    /// Never touches local health/outlier state and never emits a cluster event.
    pub fn clear_remote_ejection(&self, host: &str) {
        let list = self.hosts.load();
        if let Some(slot) = list.iter().find(|s| s.host == host) {
            slot.remote_ejected_until_ms.store(0, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn tracks_in_flight(&self) -> bool {
        self.lb_strategy == LbStrategy::LeastConnections
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        // +1 so valid ejection deadlines are always non-zero (0 means not ejected)
        (self.epoch.elapsed().as_millis() as u64).saturating_add(1)
    }

    /// Pick a starting round-robin cursor for a new request.
    #[inline]
    pub fn next_cursor(&self) -> usize {
        self.rr_counter.fetch_add(1, Ordering::Relaxed)
    }

    /// Select a host for `(start_cursor, attempt)`:
    /// - Honors `lb_strategy` (`RoundRobin` with smooth weights, or `LeastConnections` weighted).
    /// - Skips unhealthy or currently ejected hosts (preserving proportional weights when a host is down).
    /// - Retries (`attempt > 0`) step to other hosts to avoid retrying the same failing host.
    /// - If ALL hosts are unhealthy/ejected, fails open.
    /// - Returns `None` only when the host list is empty (e.g. unresolved DNS discovery).
    pub fn select_host(&self, start_cursor: usize, attempt: u32) -> Option<Arc<HostSlot>> {
        self.select_host_avoiding(start_cursor, attempt, None)
    }

    /// Select a host for `(start_cursor, attempt)`, avoiding `avoid` on retries (`attempt > 0`)
    /// whenever another healthy host is available (critical for `least_connections` failover when
    /// a fast-failing host immediately drops back to 0 in-flight).
    pub fn select_host_avoiding(
        &self,
        start_cursor: usize,
        attempt: u32,
        avoid: Option<&HostSlot>,
    ) -> Option<Arc<HostSlot>> {
        let list = self.hosts.load();
        let len = list.len();
        if len == 0 {
            return None;
        }
        if len == 1 {
            return Some(Arc::clone(&list[0]));
        }
        let now_ms = self.now_ms();

        match self.lb_strategy {
            LbStrategy::RoundRobin => {
                let sched = self.schedule.load();
                let primary = sched.pick(start_cursor, len);

                if attempt == 0 {
                    if list[primary].is_available(now_ms) {
                        return Some(Arc::clone(&list[primary]));
                    }
                    // Primary host is unhealthy/ejected: redistribute proportionally across remaining
                    // healthy hosts using a dedicated fallback counter and GCD-reduced weights so
                    // distribution is independent of which slots the unhealthy host occupied.
                    let mut g = 0u64;
                    for slot in list.iter() {
                        if slot.is_available(now_ms) {
                            let w = slot.weight as u64;
                            g = if g == 0 { w } else { gcd_u64(g, w) };
                        }
                    }
                    if let Some(g) = std::num::NonZeroU64::new(g) {
                        let avail_reduced: u64 = list
                            .iter()
                            .filter(|s| s.is_available(now_ms))
                            .map(|s| (s.weight as u64) / g)
                            .sum();
                        if avail_reduced > 0 {
                            let fb = self.fallback_counter.fetch_add(1, Ordering::Relaxed) as u64;
                            let mut target = fb % avail_reduced;
                            for slot in list.iter() {
                                if !slot.is_available(now_ms) {
                                    continue;
                                }
                                let w = (slot.weight as u64) / g;
                                if target < w {
                                    return Some(Arc::clone(slot));
                                }
                                target -= w;
                            }
                        }
                    }
                    // Fail open: all hosts are unhealthy/ejected
                    Some(Arc::clone(&list[primary]))
                } else {
                    // Retry failover: step away from primary host and avoid the just-failed host
                    // whenever another healthy (or fail-open) host exists.
                    let base = (primary + attempt as usize) % len;
                    let mut avoided_avail: Option<&Arc<HostSlot>> = None;
                    for offset in 0..len {
                        let idx = (base + offset) % len;
                        let slot = &list[idx];
                        if !slot.is_available(now_ms) {
                            continue;
                        }
                        if avoid.is_some_and(|a| std::ptr::eq(a, Arc::as_ptr(slot))) {
                            avoided_avail = Some(slot);
                            continue;
                        }
                        return Some(Arc::clone(slot));
                    }
                    if let Some(slot) = avoided_avail {
                        return Some(Arc::clone(slot));
                    }
                    for offset in 0..len {
                        let idx = (base + offset) % len;
                        let slot = &list[idx];
                        if !avoid.is_some_and(|a| std::ptr::eq(a, Arc::as_ptr(slot))) {
                            return Some(Arc::clone(slot));
                        }
                    }
                    Some(Arc::clone(&list[base]))
                }
            }
            LbStrategy::LeastConnections => {
                // Seed starting slot via weighted schedule so idle/equal-load pools honor host weights.
                let primary = self.schedule.load().pick(start_cursor, len);
                let start = if attempt == 0 {
                    primary
                } else {
                    (primary + attempt as usize) % len
                };
                if len > 8 && attempt == 0 {
                    // Power-of-Two-Choices (P2C) for large pools (> 8 hosts)
                    let idx_a = start;
                    let step = ((start_cursor.wrapping_mul(0x9e37_79b9) ^ (start_cursor >> 7))
                        % (len - 1))
                        + 1;
                    let idx_b = (idx_a + step) % len;
                    let a = &list[idx_a];
                    let b = &list[idx_b];
                    match (a.is_available(now_ms), b.is_available(now_ms)) {
                        (true, true) => {
                            return Some(if less_weighted_load(b, a) {
                                Arc::clone(b)
                            } else {
                                Arc::clone(a)
                            });
                        }
                        (true, false) => return Some(Arc::clone(a)),
                        (false, true) => return Some(Arc::clone(b)),
                        (false, false) => {}
                    }
                }

                // Exact scan across available hosts, rotating tie-break by `start` and avoiding the
                // just-failed host on retries whenever another healthy host exists.
                let mut best: Option<&Arc<HostSlot>> = None;
                let mut avoided_avail: Option<&Arc<HostSlot>> = None;
                for offset in 0..len {
                    let slot = &list[(start + offset) % len];
                    if !slot.is_available(now_ms) {
                        continue;
                    }
                    if attempt > 0 && avoid.is_some_and(|a| std::ptr::eq(a, Arc::as_ptr(slot))) {
                        avoided_avail = Some(slot);
                        continue;
                    }
                    if best.is_none_or(|cur| less_weighted_load(slot, cur)) {
                        best = Some(slot);
                    }
                }
                if let Some(chosen) = best.or(avoided_avail) {
                    return Some(Arc::clone(chosen));
                }

                // Fail open: pick least-loaded host even though all are unhealthy/ejected
                let mut fallback: Option<&Arc<HostSlot>> = None;
                let mut avoided_fb: Option<&Arc<HostSlot>> = None;
                for offset in 0..len {
                    let slot = &list[(start + offset) % len];
                    if attempt > 0 && avoid.is_some_and(|a| std::ptr::eq(a, Arc::as_ptr(slot))) {
                        avoided_fb = Some(slot);
                        continue;
                    }
                    if fallback.is_none_or(|cur| less_weighted_load(slot, cur)) {
                        fallback = Some(slot);
                    }
                }
                Some(Arc::clone(fallback.or(avoided_fb).unwrap_or(&list[start])))
            }
            LbStrategy::Hrw => {
                if attempt == 0 {
                    let best = |only_available: bool| {
                        list.iter()
                            .filter(|s| !only_available || s.is_available(now_ms))
                            .max_by(|a, b| {
                                hrw_score(start_cursor, a).total_cmp(&hrw_score(start_cursor, b))
                            })
                    };
                    return best(true).or_else(|| best(false)).map(Arc::clone);
                }
                let mut ranked: smallvec::SmallVec<[(f64, usize); 16]> = list
                    .iter()
                    .enumerate()
                    .map(|(i, s)| (hrw_score(start_cursor, s), i))
                    .collect();
                ranked.sort_unstable_by(|a, b| b.0.total_cmp(&a.0));
                let not_avoided = |i: usize| !avoid.is_some_and(|a| a.host == list[i].host);
                let step = attempt as usize - 1;
                for only_available in [true, false] {
                    let candidates: smallvec::SmallVec<[usize; 16]> = ranked
                        .iter()
                        .map(|(_, i)| *i)
                        .filter(|&i| not_avoided(i))
                        .filter(|&i| !only_available || list[i].is_available(now_ms))
                        .collect();
                    if let Some(&i) = candidates.get(step).or(candidates.last()) {
                        return Some(Arc::clone(&list[i]));
                    }
                }
                Some(Arc::clone(&list[ranked[0].1]))
            }
        }
    }

    /// Replace the active host list atomically (used by DNS discovery), preserving existing
    /// health/outlier state for hosts that remain in the new set.
    pub fn replace_hosts(&self, new_hosts: Vec<(String, Option<Uri>)>) {
        let current = self.hosts.load();
        let mut existing_by_host: HashMap<&str, &Arc<HostSlot>> =
            HashMap::with_capacity(current.len());
        for slot in current.iter() {
            existing_by_host.insert(slot.host.as_str(), slot);
        }

        let mut next = Vec::with_capacity(new_hosts.len());
        for (host, static_uri) in new_hosts {
            if let Some(prev) = existing_by_host.get(host.as_str()) {
                next.push(Arc::clone(prev));
            } else {
                next.push(Arc::new(HostSlot::new(host, static_uri)));
            }
        }
        let weights: Vec<u32> = next.iter().map(|s| s.weight).collect();
        self.schedule
            .store(Arc::new(WeightedSchedule::from_weights(&weights)));
        self.hosts.store(Arc::new(next));
    }

    /// Record a passive request outcome on `slot` if outlier detection is configured.
    #[inline]
    pub fn record_passive_outcome(&self, slot: &HostSlot, failed: bool) {
        if let Some(cfg) = &self.outlier_detection {
            if failed {
                if let Some(dur) = slot.record_passive_failure(self.now_ms(), cfg) {
                    self.emit_host_eject(&slot.host, dur);
                }
            } else {
                slot.record_passive_success(self.now_ms(), cfg);
            }
        }
    }

    /// Returns `true` if at least one host slot is currently available (actively healthy
    /// and neither locally nor remotely ejected).
    pub fn has_available_host(&self) -> bool {
        let list = self.hosts.load();
        if list.is_empty() {
            return false;
        }
        let now_ms = self.now_ms();
        list.iter().any(|s| s.is_available(now_ms))
    }

    /// Snapshot `(host, is_healthy)` pairs for `/__metrics`.
    pub fn metrics_snapshot(&self) -> Vec<(String, bool)> {
        let list = self.hosts.load();
        let now_ms = self.now_ms();
        list.iter()
            .map(|s| (s.host.clone(), s.is_available(now_ms)))
            .collect()
    }
}

/// How long peers keep a host out after `HostDown`: until this node's next probe, including its
/// timeout, can refresh it.
fn host_down_ttl(hc: &HealthCheckConfig) -> Duration {
    hc.interval
        .max(hc.unhealthy_interval.unwrap_or(hc.interval))
        .saturating_mul(hc.healthy_threshold.max(1))
        .saturating_add(hc.timeout)
}

/// Fixed-rate schedule that skips missed ticks instead of bursting.
struct ProbeSchedule {
    next: tokio::time::Instant,
    every: Duration,
}

impl ProbeSchedule {
    fn new(every: Duration) -> Self {
        Self {
            next: tokio::time::Instant::now(),
            every: every.max(Duration::from_millis(1)),
        }
    }

    fn take_due(&mut self, now: tokio::time::Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next += self.every;
        if self.next <= now {
            self.next = now + self.every;
        }
        true
    }
}

/// Spawn a background active health-check loop for `pool`.
/// Returns a `JoinHandle` that MUST be stored in `BackgroundTaskGuard` so it aborts on SIGHUP/drop.
pub fn spawn_health_check_task(
    pool: Arc<HostHealthPool>,
    hc: HealthCheckConfig,
    client: UpstreamClient,
    host_override: HostOverride,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let unhealthy_interval = hc.unhealthy_interval.unwrap_or(hc.interval);
        let down_for = host_down_ttl(&hc);
        let mut healthy_due = ProbeSchedule::new(hc.interval);
        let mut unhealthy_due = ProbeSchedule::new(unhealthy_interval);

        loop {
            tokio::time::sleep_until(healthy_due.next.min(unhealthy_due.next)).await;
            let now = tokio::time::Instant::now();
            let probe_healthy = healthy_due.take_due(now);
            let probe_unhealthy = unhealthy_due.take_due(now);
            let snapshot = pool.hosts.load_full();
            stream::iter(
                snapshot
                    .iter()
                    .filter(|s| {
                        if s.active_healthy.load(Ordering::Relaxed) {
                            probe_healthy
                        } else {
                            probe_unhealthy
                        }
                    })
                    .cloned()
                    .collect::<Vec<_>>(),
            )
            .map(|slot| {
                let pool = Arc::clone(&pool);
                let client = client.clone();
                let hc = hc.clone();
                let host_override = host_override.clone();
                async move {
                    let ok = match (hc.mode, build_probe_url(&slot.host, &hc)) {
                        (_, None) => false,
                        (HealthCheckMode::Http, Some(probe_url)) => {
                            probe_single_host(&client, &probe_url, &hc, &host_override).await
                        }
                        (HealthCheckMode::Grpc, Some(probe_url)) => {
                            probe_grpc_host(&client, &probe_url, &hc, &host_override).await
                        }
                    };
                    match slot.record_active_result(ok, &hc) {
                        ActiveTransition::BecameUnhealthy | ActiveTransition::StillUnhealthy => {
                            pool.emit_host_down(&slot.host, down_for);
                        }
                        ActiveTransition::BecameHealthy => {
                            pool.emit_host_up(&slot.host);
                        }
                        ActiveTransition::Unchanged => {}
                    }
                }
            })
            .buffer_unordered(HEALTH_PROBE_CONCURRENCY)
            .for_each(|()| async {})
            .await;
        }
    })
}

/// Maximum response bytes drained from an active health probe so HTTP/1.1 keep-alive
/// connections can be returned to the upstream pool without unbounded memory reads.
const MAX_HEALTH_PROBE_DRAIN_BYTES: usize = 64 * 1024;
/// Maximum same-origin HTTP redirects followed during a single active health check probe.
const MAX_HEALTH_PROBE_REDIRECTS: usize = 5;

/// Construct the active health-check probe URL for `slot_host`, honoring optional `hc.scheme`
/// and `hc.port` overrides and stripping any server base path (`preservePath`).
fn build_probe_url(slot_host: &str, hc: &HealthCheckConfig) -> Option<String> {
    let uri: Uri = slot_host.parse().ok()?;
    let orig_scheme = uri.scheme_str()?;
    let scheme = match hc
        .scheme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) if s.eq_ignore_ascii_case("https") => "https",
        Some(s) if s.eq_ignore_ascii_case("http") => "http",
        Some(_) => return None,
        None => orig_scheme,
    };
    let auth = uri.authority()?;
    let host_part = auth.host();
    let effective_port = hc.port.or_else(|| auth.port_u16());
    let path = match hc.mode {
        HealthCheckMode::Grpc => GRPC_HEALTH_CHECK_PATH,
        HealthCheckMode::Http if hc.path.starts_with('/') => hc.path.as_str(),
        HealthCheckMode::Http => return None,
    };
    let authority = match effective_port {
        Some(p) => format!("{host_part}:{p}"),
        None => host_part.to_string(),
    };
    Some(format!("{scheme}://{authority}{path}"))
}

/// Resolve a `Location` header for `follow_redirects` strictly within the same scheme + authority
/// (origin) as `current_uri` to prevent cross-host SSRF during health probes.
fn resolve_same_origin_redirect(current_uri: &Uri, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() || loc.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let cur_scheme = current_uri.scheme_str()?;
    let cur_auth = current_uri.authority()?;
    if loc.starts_with('/') && !loc.starts_with("//") && !loc.starts_with("/\\") {
        return Some(format!("{cur_scheme}://{cur_auth}{loc}"));
    }
    let target: Uri = loc.parse().ok()?;
    let t_scheme = target.scheme_str()?;
    let t_auth = target.authority()?;
    if !t_scheme.eq_ignore_ascii_case(cur_scheme)
        || !t_auth.as_str().eq_ignore_ascii_case(cur_auth.as_str())
    {
        return None;
    }
    let pq = target.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    Some(format!("{cur_scheme}://{cur_auth}{pq}"))
}

const GRPC_HEALTH_CHECK_PATH: &str = "/grpc.health.v1.Health/Check";
/// Upper bound on a gRPC health reply body (a `HealthCheckResponse` is a few bytes).
const MAX_GRPC_HEALTH_REPLY_BYTES: usize = 4 * 1024;

/// Decode a gRPC-framed `grpc.health.v1.HealthCheckResponse` and return `true` for `SERVING`.
fn grpc_health_reply_is_serving(body: &[u8]) -> bool {
    if body.len() < 5 || body[0] != 0 {
        return false;
    }
    let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    let Some(msg) = body.get(5..5 + len) else {
        return false;
    };
    // `ServingStatus status = 1;` is an enum varint; unset means UNKNOWN (0).
    let mut i = 0usize;
    let mut status = 0u64;
    let read_varint = |i: &mut usize| -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = *msg.get(*i)?;
            *i += 1;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    };
    while i < msg.len() {
        let Some(tag) = read_varint(&mut i) else {
            return false;
        };
        match (tag >> 3, tag & 7) {
            (1, 0) => match read_varint(&mut i) {
                Some(v) => status = v,
                None => return false,
            },
            (_, 0) => {
                if read_varint(&mut i).is_none() {
                    return false;
                }
            }
            (_, 2) => {
                let Some(n) = read_varint(&mut i) else {
                    return false;
                };
                i = i.saturating_add(n as usize);
            }
            (_, 5) => i += 4,
            (_, 1) => i += 8,
            _ => return false,
        }
    }
    status == 1
}

/// Probe a host with the gRPC health checking protocol (unary `Check` for the overall server).
async fn probe_grpc_host(
    client: &UpstreamClient,
    probe_url: &str,
    hc: &HealthCheckConfig,
    host_override: &HostOverride,
) -> bool {
    let Ok(uri) = probe_url.parse::<Uri>() else {
        return false;
    };
    let mut builder = Request::builder()
        .method(Method::POST)
        .version(http::Version::HTTP_2)
        .uri(&uri)
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header(http::header::TE, "trailers");
    let configured_host = hc.hostname.as_deref().or_else(|| {
        hc.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str())
    });
    if let Some(hn) = configured_host {
        builder = builder.header(HOST, hn.trim());
    } else if let HostOverride::Fixed(hv) = host_override {
        builder = builder.header(HOST, hv.clone());
    }
    for (k, v) in &hc.headers {
        let Ok(name) = http::header::HeaderName::from_bytes(k.as_bytes()) else {
            continue;
        };
        if name == HOST
            || name == http::header::CONTENT_TYPE
            || crate::util::is_hop_by_hop_or_framing(name.as_str())
        {
            continue;
        }
        if let Ok(hv) = http::header::HeaderValue::from_str(v) {
            builder = builder.header(name, hv);
        }
    }
    let Ok(req) = builder.body(UpstreamBody::full(bytes::Bytes::from_static(&[
        0, 0, 0, 0, 0,
    ]))) else {
        return false;
    };
    let deadline = tokio::time::Instant::now() + hc.timeout;
    let resp = match tokio::time::timeout_at(deadline, client.request(req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            debug!(url = %redact_configured_url(probe_url), error = %err, "gRPC health probe request failed");
            return false;
        }
        Err(_) => {
            debug!(url = %redact_configured_url(probe_url), "gRPC health probe timed out");
            return false;
        }
    };
    let grpc_status_ok = |headers: &http::HeaderMap| {
        headers
            .get("grpc-status")
            .map(|v| v.as_bytes().trim_ascii() == b"0")
    };
    if resp.status() != http::StatusCode::OK || grpc_status_ok(resp.headers()) == Some(false) {
        debug!(
            url = %redact_configured_url(probe_url),
            status = resp.status().as_u16(),
            "gRPC health probe returned an error status"
        );
        return false;
    }
    let mut body = resp.into_body();
    let mut data = Vec::new();
    let mut trailers_ok = None;
    loop {
        match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(chunk) => {
                    if data.len() + chunk.len() > MAX_GRPC_HEALTH_REPLY_BYTES {
                        return false;
                    }
                    data.extend_from_slice(&chunk);
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        trailers_ok = grpc_status_ok(&trailers);
                    }
                }
            },
            Ok(None) => break,
            Ok(Some(Err(_))) | Err(_) => return false,
        }
    }
    let ok = trailers_ok == Some(true) && grpc_health_reply_is_serving(&data);
    if !ok {
        debug!(url = %redact_configured_url(probe_url), "gRPC health probe did not report SERVING");
    }
    ok
}

async fn probe_single_host(
    client: &UpstreamClient,
    probe_url: &str,
    hc: &HealthCheckConfig,
    host_override: &HostOverride,
) -> bool {
    let deadline = tokio::time::Instant::now()
        .checked_add(hc.timeout)
        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(60));
    let max_hops = if hc.follow_redirects {
        MAX_HEALTH_PROBE_REDIRECTS
    } else {
        0
    };
    let mut current_url = probe_url.to_string();
    let method = hc
        .method
        .as_deref()
        .and_then(|m| Method::from_bytes(m.trim().as_bytes()).ok())
        .unwrap_or(Method::GET);

    for hop in 0..=max_hops {
        let Ok(parsed_uri) = current_url.parse::<Uri>() else {
            return false;
        };
        let mut builder = Request::builder().method(method.clone()).uri(&parsed_uri);
        let mut custom_host_set = false;
        if let Some(ref hn) = hc.hostname {
            if let Ok(hv) = http::header::HeaderValue::from_str(hn.trim()) {
                builder = builder.header(HOST, hv);
                custom_host_set = true;
            }
        } else if let HostOverride::Fixed(hv) = host_override {
            builder = builder.header(HOST, hv.clone());
            custom_host_set = true;
        }
        for (k, v) in &hc.headers {
            let Ok(hn) = http::header::HeaderName::from_bytes(k.as_bytes()) else {
                continue;
            };
            if hn == HOST {
                if custom_host_set {
                    continue;
                }
                let trimmed = v.trim();
                if trimmed.is_empty() || trimmed.parse::<http::uri::Authority>().is_err() {
                    continue;
                }
                if let Ok(hv) = http::header::HeaderValue::from_str(trimmed) {
                    builder = builder.header(HOST, hv);
                    custom_host_set = true;
                }
                continue;
            }
            if matches!(
                hn.as_str(),
                "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "keep-alive"
                    | "upgrade"
                    | "te"
                    | "proxy-connection"
                    | "proxy-authenticate"
                    | "proxy-authorization"
            ) {
                continue;
            }
            if let Ok(hv) = http::header::HeaderValue::from_str(v) {
                builder = builder.header(hn, hv);
            }
        }
        let Ok(req) = builder.body(UpstreamBody::empty()) else {
            return false;
        };

        match tokio::time::timeout_at(deadline, client.request(req)).await {
            Ok(Ok(resp)) => {
                enum RedirectAction {
                    None,
                    Follow(String),
                    Reject,
                }

                let status = resp.status().as_u16();
                let redirect_action =
                    if hc.follow_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
                        if let Some(loc_hv) = resp.headers().get(http::header::LOCATION) {
                            if hop >= max_hops {
                                RedirectAction::Reject
                            } else {
                                match loc_hv
                                    .to_str()
                                    .ok()
                                    .and_then(|loc| resolve_same_origin_redirect(&parsed_uri, loc))
                                {
                                    Some(next_url) => RedirectAction::Follow(next_url),
                                    None => RedirectAction::Reject,
                                }
                            }
                        } else {
                            RedirectAction::None
                        }
                    } else {
                        RedirectAction::None
                    };

                // Drain small probe bodies to EOF so hyper returns the HTTP/1.1 connection to the pool.
                let mut body = resp.into_body();
                let mut drained = 0usize;
                while drained < MAX_HEALTH_PROBE_DRAIN_BYTES {
                    match tokio::time::timeout_at(deadline, body.frame()).await {
                        Ok(Some(Ok(frame))) => {
                            if let Some(data) = frame.data_ref() {
                                drained = drained.saturating_add(data.len());
                            }
                        }
                        _ => break,
                    }
                }

                match redirect_action {
                    RedirectAction::Follow(next_url) => {
                        current_url = next_url;
                        continue;
                    }
                    RedirectAction::Reject => {
                        debug!(
                            url = %redact_configured_url(&current_url),
                            status,
                            hop,
                            "active health probe rejected cross-origin redirect or exceeded max redirect hops"
                        );
                        return false;
                    }
                    RedirectAction::None => {}
                }

                let ok = if hc.accept_2xx_3xx {
                    (200..400).contains(&status)
                } else {
                    status == hc.expected_status
                };
                if !ok {
                    debug!(
                        url = %redact_configured_url(&current_url),
                        status,
                        expected = hc.expected_status,
                        accept_2xx_3xx = hc.accept_2xx_3xx,
                        "active health probe returned unexpected status"
                    );
                }
                return ok;
            }
            Ok(Err(err)) => {
                debug!(url = %redact_configured_url(&current_url), error = %err, "active health probe request failed");
                return false;
            }
            Err(_) => {
                debug!(url = %redact_configured_url(&current_url), "active health probe timed out");
                return false;
            }
        }
    }
    false
}

/// Format a resolved IP address into a canonical `scheme://host:port` base URL (bracketing IPv6).
pub fn format_discovered_host(scheme: &str, ip: IpAddr, port: u16) -> String {
    let scheme_lower = scheme.to_ascii_lowercase();
    match ip {
        IpAddr::V4(v4) => format!("{scheme_lower}://{v4}:{port}"),
        IpAddr::V6(v6) => format!("{scheme_lower}://[{v6}]:{port}"),
    }
}

/// Apply a DNS resolution result to `pool`:
/// - On non-empty `Ok(ips)`: atomically swaps the host list (preserving health/outlier state of existing hosts).
/// - On `Err` or empty result: keeps the last good host list unchanged.
pub fn apply_dns_resolution(
    pool: &HostHealthPool,
    cfg: &DiscoveryConfig,
    url_template: &CompiledUrlTemplate,
    resolved: Result<Vec<IpAddr>, String>,
) -> bool {
    match resolved {
        Ok(ips) if !ips.is_empty() => {
            let mut unique = BTreeSet::new();
            for ip in ips {
                unique.insert(format_discovered_host(&cfg.scheme, ip, cfg.port));
            }
            let has_params = url_template.has_params();
            let entries: Vec<(String, Option<Uri>)> = unique
                .into_iter()
                .map(|host| {
                    let static_uri = if !has_params {
                        url_template.render(&host, &[], None).parse::<Uri>().ok()
                    } else {
                        None
                    };
                    (host, static_uri)
                })
                .collect();
            pool.replace_hosts(entries);
            true
        }
        Ok(_) => {
            warn!(
                dns = %cfg.dns,
                port = cfg.port,
                "DNS discovery returned 0 addresses; keeping last known host set"
            );
            false
        }
        Err(err) => {
            warn!(
                dns = %cfg.dns,
                port = cfg.port,
                error = %err,
                "DNS discovery resolution failed; keeping last known host set"
            );
            false
        }
    }
}

/// Spawn a background DNS A/AAAA discovery loop for `pool`.
/// Returns a `JoinHandle` that MUST be stored in `BackgroundTaskGuard` so it aborts on SIGHUP/drop.
pub fn spawn_dns_discovery_task(
    pool: Arc<HostHealthPool>,
    cfg: DiscoveryConfig,
    url_template: CompiledUrlTemplate,
) -> JoinHandle<()> {
    let lookup_timeout = cfg
        .refresh_interval
        .min(Duration::from_secs(5))
        .max(Duration::from_millis(500));
    spawn_dns_discovery_with_resolver(pool, cfg, url_template, move |dns, port| async move {
        match tokio::time::timeout(
            lookup_timeout,
            tokio::net::lookup_host((dns.as_str(), port)),
        )
        .await
        {
            Ok(Ok(iter)) => Ok(iter.map(|sa| sa.ip()).collect()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("DNS lookup timed out".to_string()),
        }
    })
}

pub fn spawn_dns_discovery_with_resolver<F, Fut>(
    pool: Arc<HostHealthPool>,
    cfg: DiscoveryConfig,
    url_template: CompiledUrlTemplate,
    resolver: F,
) -> JoinHandle<()>
where
    F: Fn(String, u16) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Vec<IpAddr>, String>> + Send + 'static,
{
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cfg.refresh_interval.max(Duration::from_millis(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let res = resolver(cfg.dns.clone(), cfg.port).await;
            apply_dns_resolution(&pool, &cfg, &url_template, res);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outlier_detection_ejects_with_exponential_backoff_and_decays_gradually_on_flapping() {
        let od = OutlierDetectionConfig {
            consecutive_failures: 2,
            base_ejection_time: Duration::from_millis(40),
            max_ejection_time: Duration::from_millis(200),
            ejection_decay: Some(Duration::from_millis(50)),
        };
        let s1 = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2 = Arc::new(HostSlot::new("http://h2".into(), None));
        let pool = HostHealthPool::new(vec![Arc::clone(&s1), Arc::clone(&s2)], None, Some(od));

        // 1 failure does not eject yet
        pool.record_passive_outcome(&s1, true);
        assert!(s1.is_available(pool.now_ms()));

        // 2nd consecutive failure ejects s1 for 40ms (ejection_count=1)
        pool.record_passive_outcome(&s1, true);
        assert!(!s1.is_available(pool.now_ms()));
        assert_eq!(s1.ejection_count.load(Ordering::Relaxed), 1);

        // Round-robin skips ejected s1 and selects s2
        for _ in 0..4 {
            let picked = pool.select_host(pool.next_cursor(), 0).unwrap();
            assert_eq!(picked.host, "http://h2");
        }

        // Wait past first ejection (40ms): s1 becomes available again
        std::thread::sleep(Duration::from_millis(45));
        assert!(s1.is_available(pool.now_ms()));

        // Flapping host: ONE immediate lucky success must NOT reset ejection_count!
        pool.record_passive_outcome(&s1, false);
        assert_eq!(
            s1.ejection_count.load(Ordering::Relaxed),
            1,
            "single immediate success must not zero ejection_count for a flapping host"
        );

        // Two more failures eject s1 again with DOUBLED backoff (80ms, ejection_count=2)
        pool.record_passive_outcome(&s1, true);
        pool.record_passive_outcome(&s1, true);
        assert_eq!(s1.ejection_count.load(Ordering::Relaxed), 2);
        assert!(!s1.is_available(pool.now_ms()));
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !s1.is_available(pool.now_ms()),
            "flapping host's second ejection must grow to ~80ms (exponential backoff)"
        );
        std::thread::sleep(Duration::from_millis(40));
        assert!(s1.is_available(pool.now_ms()));

        // Sustained health past ejection_decay (50ms) decays ejection_count gradually (2 -> 1 -> 0)
        std::thread::sleep(Duration::from_millis(60));
        pool.record_passive_outcome(&s1, false);
        assert_eq!(s1.ejection_count.load(Ordering::Relaxed), 1);

        std::thread::sleep(Duration::from_millis(60));
        pool.record_passive_outcome(&s1, false);
        assert_eq!(s1.ejection_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn fails_open_when_all_hosts_are_unhealthy() {
        let hc = HealthCheckConfig {
            path: "/health".into(),
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            healthy_threshold: 1,
            unhealthy_threshold: 1,
            expected_status: 200,
            ..Default::default()
        };
        let s1 = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2 = Arc::new(HostSlot::new("http://h2".into(), None));
        s1.record_active_result(false, &hc);
        s2.record_active_result(false, &hc);

        let pool = HostHealthPool::new(vec![s1, s2], Some(hc), None);
        let first = pool.select_host(0, 0).unwrap();
        let second = pool.select_host(1, 0).unwrap();
        assert_eq!(first.host, "http://h1");
        assert_eq!(second.host, "http://h2");
    }

    #[tokio::test]
    async fn dns_discovery_keeps_last_good_set_preserves_health_and_aborts_on_drop() {
        let hc = HealthCheckConfig {
            path: "/health".into(),
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            healthy_threshold: 1,
            unhealthy_threshold: 1,
            expected_status: 200,
            ..Default::default()
        };
        let pool = Arc::new(HostHealthPool::new(Vec::new(), Some(hc.clone()), None));
        let disc = DiscoveryConfig {
            dns: "svc.internal".into(),
            port: 8080,
            scheme: "http".into(),
            refresh_interval: Duration::from_millis(30),
        };
        let tpl = CompiledUrlTemplate::compile("/api");

        // Before first resolution: empty -> select_host returns None (503)
        assert!(pool.select_host(0, 0).is_none());

        // Step 1: Resolve to 2 IPs (IPv4 + IPv6)
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "2001:db8::2".parse().unwrap();
        let ip3: IpAddr = "10.0.0.3".parse().unwrap();
        assert!(apply_dns_resolution(&pool, &disc, &tpl, Ok(vec![ip1, ip2])));
        assert_eq!(pool.hosts.load().len(), 2);

        // Mark ip1 unhealthy
        {
            let list = pool.hosts.load();
            let slot1 = list
                .iter()
                .find(|s| s.host == "http://10.0.0.1:8080")
                .unwrap();
            slot1.record_active_result(false, &hc);
        }

        // Step 2: Resolution failure keeps last good set [ip1, ip2] AND ip1 stays unhealthy
        assert!(!apply_dns_resolution(
            &pool,
            &disc,
            &tpl,
            Err("NXDOMAIN".into())
        ));
        assert_eq!(pool.hosts.load().len(), 2);
        let picked = pool.select_host(0, 0).unwrap();
        assert_eq!(picked.host, "http://[2001:db8::2]:8080");

        // Step 3: DNS rotates to [ip1, ip3]: ip1 preserves unhealthy state, ip3 starts healthy
        assert!(apply_dns_resolution(&pool, &disc, &tpl, Ok(vec![ip1, ip3])));
        let picked2 = pool.select_host(0, 0).unwrap();
        assert_eq!(picked2.host, "http://10.0.0.3:8080");

        // Step 4: Background task aborts when BackgroundTaskGuard is dropped
        let calls = Arc::new(AtomicUsize::new(0));
        let c_ref = Arc::clone(&calls);
        let mut guard = BackgroundTaskGuard::new();
        guard.push(spawn_dns_discovery_with_resolver(
            Arc::clone(&pool),
            disc,
            tpl,
            move |_dns, _port| {
                c_ref.fetch_add(1, Ordering::Relaxed);
                async { Ok(vec!["10.0.0.9".parse().unwrap()]) }
            },
        ));
        tokio::time::sleep(Duration::from_millis(75)).await;
        assert!(calls.load(Ordering::Relaxed) >= 2);
        drop(guard);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let snap = calls.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            calls.load(Ordering::Relaxed),
            snap,
            "DNS discovery task must stop when BackgroundTaskGuard drops"
        );
    }

    #[test]
    fn local_success_does_not_clear_remote_ejection() {
        let od = OutlierDetectionConfig {
            consecutive_failures: 2,
            base_ejection_time: Duration::from_secs(30),
            max_ejection_time: Duration::from_secs(60),
            ejection_decay: None,
        };
        let s1 = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2 = Arc::new(HostSlot::new("http://h2".into(), None));
        let pool = HostHealthPool::new(vec![Arc::clone(&s1), Arc::clone(&s2)], None, Some(od));

        assert!(pool.apply_remote_ejection("http://h1", Duration::from_secs(10)));
        assert!(!s1.is_available(pool.now_ms()));

        pool.record_passive_outcome(&s1, false);
        assert!(
            !s1.is_available(pool.now_ms()),
            "local passive success must not clear remote ejection"
        );
    }

    #[test]
    fn remote_ejection_capped_at_base_ejection_time() {
        let od = OutlierDetectionConfig {
            consecutive_failures: 2,
            base_ejection_time: Duration::from_secs(1),
            max_ejection_time: Duration::from_secs(30),
            ejection_decay: None,
        };
        let s1 = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2 = Arc::new(HostSlot::new("http://h2".into(), None));
        let pool = HostHealthPool::new(vec![Arc::clone(&s1), Arc::clone(&s2)], None, Some(od));

        assert!(pool.apply_remote_ejection("http://h1", Duration::from_secs(300)));
        assert!(!s1.is_available(pool.now_ms()));

        std::thread::sleep(Duration::from_millis(1100));
        assert!(
            s1.is_available(pool.now_ms()),
            "remote ejection must be capped at base_ejection_time (1s)"
        );
    }

    #[test]
    fn remote_ejection_respects_blast_radius_cap() {
        let od = OutlierDetectionConfig {
            consecutive_failures: 2,
            base_ejection_time: Duration::from_secs(10),
            max_ejection_time: Duration::from_secs(30),
            ejection_decay: None,
        };
        let s1 = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2 = Arc::new(HostSlot::new("http://h2".into(), None));
        let s3 = Arc::new(HostSlot::new("http://h3".into(), None));
        let s4 = Arc::new(HostSlot::new("http://h4".into(), None));
        let pool = HostHealthPool::new(
            vec![
                Arc::clone(&s1),
                Arc::clone(&s2),
                Arc::clone(&s3),
                Arc::clone(&s4),
            ],
            None,
            Some(od),
        );

        // Default blast-radius cap is 50%: with 4 hosts, 2 may be remotely ejected, 3rd rejected.
        assert!(pool.apply_remote_ejection("http://h1", Duration::from_secs(10)));
        assert!(!s1.is_available(pool.now_ms()));
        assert!(pool.apply_remote_ejection("http://h2", Duration::from_secs(10)));
        assert!(!s2.is_available(pool.now_ms()));

        assert!(
            !pool.apply_remote_ejection("http://h3", Duration::from_secs(10)),
            "3rd remote ejection of 4 hosts must be rejected by 50% blast-radius cap"
        );
        assert!(s3.is_available(pool.now_ms()));

        // Unknown host returns false.
        assert!(!pool.apply_remote_ejection("http://unknown", Duration::from_secs(10)));

        // Local outlier ejection of the 3rd host is unaffected by the remote blast-radius cap.
        pool.record_passive_outcome(&s3, true);
        pool.record_passive_outcome(&s3, true);
        assert!(
            !s3.is_available(pool.now_ms()),
            "local outlier ejection must still work regardless of remote blast-radius cap"
        );
    }

    #[test]
    fn active_result_reports_transitions() {
        let hc = HealthCheckConfig {
            path: "/health".into(),
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            healthy_threshold: 2,
            unhealthy_threshold: 3,
            expected_status: 200,
            ..Default::default()
        };
        let slot = HostSlot::new("http://h1".into(), None);

        assert_eq!(
            slot.record_active_result(false, &hc),
            ActiveTransition::Unchanged
        );
        assert_eq!(
            slot.record_active_result(false, &hc),
            ActiveTransition::Unchanged
        );
        assert_eq!(
            slot.record_active_result(false, &hc),
            ActiveTransition::BecameUnhealthy
        );
        assert_eq!(
            slot.record_active_result(false, &hc),
            ActiveTransition::StillUnhealthy
        );
        assert_eq!(
            slot.record_active_result(true, &hc),
            ActiveTransition::Unchanged
        );
        // Flapping back to failure before healthy_threshold stays unhealthy.
        assert_eq!(
            slot.record_active_result(false, &hc),
            ActiveTransition::StillUnhealthy
        );
        assert_eq!(
            slot.record_active_result(true, &hc),
            ActiveTransition::Unchanged
        );
        assert_eq!(
            slot.record_active_result(true, &hc),
            ActiveTransition::BecameHealthy
        );
        // Subsequent ok while already healthy is Unchanged.
        assert_eq!(
            slot.record_active_result(true, &hc),
            ActiveTransition::Unchanged
        );
    }

    #[test]
    fn dns_replacement_preserves_remote_ejection_for_remaining_hosts() {
        let pool = HostHealthPool::new(Vec::new(), None, None);
        let disc = DiscoveryConfig {
            dns: "svc.internal".into(),
            port: 8080,
            scheme: "http".into(),
            refresh_interval: Duration::from_secs(5),
        };
        let tpl = CompiledUrlTemplate::compile("/api");

        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        let ip3: IpAddr = "10.0.0.3".parse().unwrap();
        assert!(apply_dns_resolution(&pool, &disc, &tpl, Ok(vec![ip1, ip2])));

        assert!(pool.apply_remote_ejection("http://10.0.0.1:8080", Duration::from_secs(10)));

        // Rotate ip2 -> ip3 while keeping ip1: ip1 must keep its remote ejection state.
        assert!(apply_dns_resolution(&pool, &disc, &tpl, Ok(vec![ip1, ip3])));
        let list = pool.hosts.load();
        let s1 = list
            .iter()
            .find(|s| s.host == "http://10.0.0.1:8080")
            .unwrap();
        let s3 = list
            .iter()
            .find(|s| s.host == "http://10.0.0.3:8080")
            .unwrap();
        assert!(
            !s1.is_available(pool.now_ms()),
            "remaining host must keep remote ejection across DNS host-list replacement"
        );
        assert!(s3.is_available(pool.now_ms()));

        // Removing ip1 drops its state; re-adding ip1 later starts fresh and available.
        assert!(apply_dns_resolution(&pool, &disc, &tpl, Ok(vec![ip3])));
        assert!(apply_dns_resolution(&pool, &disc, &tpl, Ok(vec![ip1, ip3])));
        let list2 = pool.hosts.load();
        let s1_readded = list2
            .iter()
            .find(|s| s.host == "http://10.0.0.1:8080")
            .unwrap();
        assert!(s1_readded.is_available(pool.now_ms()));
    }

    #[test]
    fn passive_ejection_emits_host_eject_and_remote_ops_never_emit() {
        let od = OutlierDetectionConfig {
            consecutive_failures: 2,
            base_ejection_time: Duration::from_secs(5),
            max_ejection_time: Duration::from_secs(30),
            ejection_decay: None,
        };
        let s1 = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2 = Arc::new(HostSlot::new("http://h2".into(), None));
        let pool = HostHealthPool::new(vec![Arc::clone(&s1), Arc::clone(&s2)], None, Some(od));

        let events: Arc<Mutex<Vec<ClusterEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        pool.attach_test_sink("pool-1".to_string(), 50, move |ev| {
            captured.lock().push(ev);
        });

        // Remote operations must never emit events (no ping-pong loops).
        assert!(pool.apply_remote_ejection("http://h1", Duration::from_secs(5)));
        // Refreshing an already-ejected host at the 50% boundary (2 hosts, 1 other available) must succeed.
        assert!(pool.apply_remote_ejection("http://h1", Duration::from_secs(5)));
        pool.clear_remote_ejection("http://h1");
        assert!(s1.is_available(pool.now_ms()));
        assert!(
            events.lock().is_empty(),
            "remote ejection and clear must never emit cluster events"
        );

        // Local passive failure below threshold emits nothing; hitting threshold emits HostEject.
        pool.record_passive_outcome(&s1, true);
        assert!(events.lock().is_empty());
        pool.record_passive_outcome(&s1, true);
        assert_eq!(
            *events.lock(),
            vec![ClusterEvent::HostEject {
                id: "pool-1".to_string(),
                host: "http://h1".to_string(),
                for_ms: 5_000,
            }]
        );
    }

    #[test]
    fn remote_ejection_without_outlier_detection_caps_at_30s() {
        let s1 = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2 = Arc::new(HostSlot::new("http://h2".into(), None));
        let pool = HostHealthPool::new(vec![Arc::clone(&s1), Arc::clone(&s2)], None, None);

        let before = pool.now_ms();
        assert!(pool.apply_remote_ejection("http://h1", Duration::from_secs(300)));
        let until = s1.remote_ejected_until_ms.load(Ordering::Relaxed);
        let after = pool.now_ms();

        assert!(
            until >= before + 30_000 && until <= after + 30_000,
            "without outlier_detection, remote ejection must be capped at 30s (before={before}, until={until}, after={after})"
        );
    }

    #[test]
    fn remote_ejection_blast_radius_caps_25_0_100() {
        use crate::cluster::RedisStore;
        use crate::config::ClusterRedisConfig;
        use crate::metrics::Metrics;

        let metrics = Arc::new(Metrics::new());
        let store = RedisStore::new(
            &ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".to_string(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("dummy store");
        let (bus, _rx) = EventBus::new(store, metrics);

        let make_4_host_pool = |max_pct: u8| {
            let slots: Vec<Arc<HostSlot>> = (1..=4)
                .map(|i| Arc::new(HostSlot::new(format!("http://h{i}"), None)))
                .collect();
            let pool = HostHealthPool::new(slots.clone(), None, None);
            pool.attach_cluster(&bus, format!("pool-{max_pct}"), max_pct);
            (pool, slots)
        };

        // 25% of 4 hosts = 1 host may be ejected; 2nd is rejected.
        let (pool25, slots25) = make_4_host_pool(25);
        assert!(
            pool25.apply_remote_ejection("http://h1", Duration::from_secs(10)),
            "1st of 4 hosts (25%) must be allowed under 25% cap"
        );
        assert!(!slots25[0].is_available(pool25.now_ms()));
        assert!(
            pool25.apply_remote_ejection("http://h1", Duration::from_secs(10)),
            "refreshing already-ejected 1st host must still succeed under 25% cap"
        );
        assert!(
            !pool25.apply_remote_ejection("http://h2", Duration::from_secs(10)),
            "2nd of 4 hosts (50%) must be rejected under 25% cap"
        );
        assert!(slots25[1].is_available(pool25.now_ms()));

        // 0% cap: every remote ejection is rejected.
        let (pool0, slots0) = make_4_host_pool(0);
        assert!(
            !pool0.apply_remote_ejection("http://h1", Duration::from_secs(10)),
            "0% cap must reject every remote ejection"
        );
        assert!(slots0[0].is_available(pool0.now_ms()));

        // 100% cap: all 4 hosts may be remotely ejected.
        let (pool100, slots100) = make_4_host_pool(100);
        for (idx, host) in ["http://h1", "http://h2", "http://h3", "http://h4"]
            .iter()
            .enumerate()
        {
            assert!(
                pool100.apply_remote_ejection(host, Duration::from_secs(10)),
                "100% cap must allow ejecting host {host}"
            );
            assert!(!slots100[idx].is_available(pool100.now_ms()));
        }
    }

    #[test]
    fn reattach_cluster_emits_to_new_bus_and_detach_stops_emission() {
        use crate::cluster::RedisStore;
        use crate::config::ClusterRedisConfig;
        use crate::metrics::Metrics;
        use tokio::sync::mpsc::error::TryRecvError;

        let metrics = Arc::new(Metrics::new());
        let store1 = RedisStore::new(
            &ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".to_string(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("dummy store 1");
        let store2 = RedisStore::new(
            &ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".to_string(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("dummy store 2");
        let (bus1, mut rx1) = EventBus::new(store1, Arc::clone(&metrics));
        let (bus2, mut rx2) = EventBus::new(store2, metrics);

        let od = OutlierDetectionConfig {
            consecutive_failures: 1,
            base_ejection_time: Duration::from_secs(5),
            max_ejection_time: Duration::from_secs(30),
            ejection_decay: None,
        };
        let s1 = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2 = Arc::new(HostSlot::new("http://h2".into(), None));
        let s3 = Arc::new(HostSlot::new("http://h3".into(), None));
        let pool = HostHealthPool::new(
            vec![Arc::clone(&s1), Arc::clone(&s2), Arc::clone(&s3)],
            None,
            Some(od),
        );

        // Attach to bus1: emits to bus1 only.
        pool.attach_cluster(&bus1, "pool-bus1".to_string(), 50);
        pool.record_passive_outcome(&s1, true);
        assert_eq!(
            rx1.try_recv().expect("bus1 must receive HostEject"),
            ClusterEvent::HostEject {
                id: "pool-bus1".to_string(),
                host: "http://h1".to_string(),
                for_ms: 5_000,
            }
        );
        assert_eq!(rx2.try_recv(), Err(TryRecvError::Empty));

        // Re-attach to bus2: emits to bus2 and NOT bus1.
        pool.attach_cluster(&bus2, "pool-bus2".to_string(), 50);
        pool.record_passive_outcome(&s2, true);
        assert_eq!(
            rx2.try_recv()
                .expect("bus2 must receive HostEject after re-attach"),
            ClusterEvent::HostEject {
                id: "pool-bus2".to_string(),
                host: "http://h2".to_string(),
                for_ms: 5_000,
            }
        );
        assert_eq!(
            rx1.try_recv(),
            Err(TryRecvError::Empty),
            "old bus1 must not receive events after re-attach"
        );

        // Detach: stops emitting to either bus.
        pool.detach_cluster();
        pool.record_passive_outcome(&s3, true);
        assert_eq!(rx1.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(rx2.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn weighted_swrr_smooth_canary_redistribution_and_least_connections() {
        // 1. Smooth weighted round-robin: [90, 10] reduces to period 10 with exact 9:1 split
        let sched = WeightedSchedule::from_weights(&[90, 10]);
        let mut counts = [0usize; 2];
        for c in 0..20 {
            counts[sched.pick(c, 2)] += 1;
        }
        assert_eq!(counts, [18, 2]);

        // 2. When heavy host (80) is unhealthy, remaining [15, 5] keep exact 3:1 ratio
        let hc = HealthCheckConfig {
            path: "/h".into(),
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            healthy_threshold: 1,
            unhealthy_threshold: 1,
            expected_status: 200,
            ..Default::default()
        };
        let s0 = Arc::new(HostSlot::with_weight("http://h0".into(), None, 80));
        let s1 = Arc::new(HostSlot::with_weight("http://h1".into(), None, 15));
        let s2 = Arc::new(HostSlot::with_weight("http://h2".into(), None, 5));
        s0.record_active_result(false, &hc);
        let pool =
            HostHealthPool::with_strategy(vec![s0, s1, s2], LbStrategy::RoundRobin, Some(hc), None);
        let mut h1 = 0usize;
        let mut h2 = 0usize;
        for c in 0..40 {
            let picked = pool.select_host(c, 0).unwrap();
            if picked.host == "http://h1" {
                h1 += 1;
            } else if picked.host == "http://h2" {
                h2 += 1;
            } else {
                panic!("unhealthy host h0 must be skipped");
            }
        }
        assert_eq!(h1, 30);
        assert_eq!(h2, 10);

        // 3. Weighted least-connections: picks host with lowest (in_flight / weight)
        let lc0 = Arc::new(HostSlot::with_weight("http://a".into(), None, 2));
        let lc1 = Arc::new(HostSlot::with_weight("http://b".into(), None, 1));
        let lc_pool = HostHealthPool::with_strategy(
            vec![Arc::clone(&lc0), Arc::clone(&lc1)],
            LbStrategy::LeastConnections,
            None,
            None,
        );
        // Load lc0 with 1 in-flight (1/2 = 0.5), lc1 has 0 in-flight (0/1 = 0.0) -> must pick lc1
        let _g0 = lc0.acquire_in_flight();
        assert_eq!(lc_pool.select_host(0, 0).unwrap().host, "http://b");

        // Load lc1 with 1 in-flight (1/1 = 1.0) while lc0 has 1/2 = 0.5 -> must pick lc0!
        let _g1 = lc1.acquire_in_flight();
        assert_eq!(lc_pool.select_host(1, 0).unwrap().host, "http://a");
    }

    #[test]
    fn fallback_redistribution_uncorrelated_and_least_connections_idle_weights_and_retry_avoid() {
        let hc = HealthCheckConfig {
            path: "/h".into(),
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            healthy_threshold: 1,
            unhealthy_threshold: 1,
            expected_status: 200,
            ..Default::default()
        };
        // 1. [4, 1, 1] with host 0 down must split exact 50/50 between equal-weight h1 and h2
        let f0 = Arc::new(HostSlot::with_weight("http://h0".into(), None, 4));
        let f1 = Arc::new(HostSlot::with_weight("http://h1".into(), None, 1));
        let f2 = Arc::new(HostSlot::with_weight("http://h2".into(), None, 1));
        f0.record_active_result(false, &hc);
        let fb_pool =
            HostHealthPool::with_strategy(vec![f0, f1, f2], LbStrategy::RoundRobin, Some(hc), None);
        let (mut c1, mut c2) = (0usize, 0usize);
        for c in 0..60 {
            match fb_pool.select_host(c, 0).unwrap().host.as_str() {
                "http://h1" => c1 += 1,
                "http://h2" => c2 += 1,
                other => panic!("unexpected host {other}"),
            }
        }
        assert_eq!((c1, c2), (30, 30));

        // 2. LeastConnections idle pool with [90, 10] weights honors exact 9:1 split
        let w0 = Arc::new(HostSlot::with_weight("http://stable".into(), None, 90));
        let w1 = Arc::new(HostSlot::with_weight("http://canary".into(), None, 10));
        let lc_weighted = HostHealthPool::with_strategy(
            vec![Arc::clone(&w0), Arc::clone(&w1)],
            LbStrategy::LeastConnections,
            None,
            None,
        );
        let (mut ws, mut wc) = (0usize, 0usize);
        for c in 0..20 {
            if lc_weighted.select_host(c, 0).unwrap().host == "http://stable" {
                ws += 1;
            } else {
                wc += 1;
            }
        }
        assert_eq!((ws, wc), (18, 2));

        // 3. LeastConnections retry (attempt > 0) avoids fast-failing host (0 in-flight) even if peer is busy
        let _busy_canary = w1.acquire_in_flight();
        let retried = lc_weighted
            .select_host_avoiding(0, 1, Some(w0.as_ref()))
            .unwrap();
        assert_eq!(retried.host, "http://canary");
    }

    fn hrw_pool(hosts: &[(&str, u32)]) -> HostHealthPool {
        let slots = hosts
            .iter()
            .map(|(h, w)| Arc::new(HostSlot::with_weight((*h).to_string(), None, *w)))
            .collect();
        HostHealthPool::with_strategy(slots, LbStrategy::Hrw, None, None)
    }

    #[test]
    fn hrw_is_sticky_weighted_and_minimally_disruptive() {
        let full = hrw_pool(&[("http://a", 1), ("http://b", 1), ("http://c", 2)]);
        let without_b = hrw_pool(&[("http://a", 1), ("http://c", 2)]);
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut moved_other = 0;
        for i in 0..8000u32 {
            let seed = hrw_client_seed(IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i)));
            let first = full.select_host(seed, 0).unwrap().host.clone();
            assert_eq!(full.select_host(seed, 0).unwrap().host, first);
            let retry = full
                .select_host_avoiding(seed, 1, Some(&full.select_host(seed, 0).unwrap()))
                .unwrap();
            assert_ne!(retry.host, first);
            let reduced = without_b.select_host(seed, 0).unwrap().host.clone();
            if first != "http://b" && reduced != first {
                moved_other += 1;
            }
            *counts.entry(first).or_default() += 1;
        }
        assert_eq!(moved_other, 0, "only clients of the removed host may move");
        let share = |h: &str| counts[h] as f64 / 8000.0;
        assert!((share("http://a") - 0.25).abs() < 0.04, "{counts:?}");
        assert!((share("http://c") - 0.50).abs() < 0.04, "{counts:?}");
        let v6: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(hrw_client_seed(v6), hrw_client_seed(v4));
    }

    #[test]
    fn hrw_adds_duplicate_weights_and_retries_another_server() {
        let slots = vec![
            Arc::new(HostSlot::new("http://a".into(), None)),
            Arc::new(HostSlot::new("http://a".into(), None).with_duplicate_index(1)),
            Arc::new(HostSlot::new("http://b".into(), None)),
        ];
        let pool = HostHealthPool::with_strategy(slots, LbStrategy::Hrw, None, None);
        let mut a = 0;
        for i in 0..6000u32 {
            let seed = hrw_client_seed(IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i)));
            let first = pool.select_host(seed, 0).unwrap();
            a += usize::from(first.host == "http://a");
            let retry = pool.select_host_avoiding(seed, 1, Some(&first)).unwrap();
            assert_ne!(retry.host, first.host);
        }
        assert!(
            (3700..=4300).contains(&a),
            "expected about 2/3 on a, got {a}"
        );
    }

    #[test]
    fn probe_schedule_keeps_independent_intervals() {
        let start = tokio::time::Instant::now();
        let mut healthy = ProbeSchedule::new(Duration::from_secs(10));
        let mut unhealthy = ProbeSchedule::new(Duration::from_secs(7));
        let (mut healthy_at, mut unhealthy_at) = (Vec::new(), Vec::new());
        (healthy.next, unhealthy.next) = (start, start);
        loop {
            let now = healthy.next.min(unhealthy.next);
            let at = (now - start).as_secs();
            if at > 30 {
                break;
            }
            if healthy.take_due(now) {
                healthy_at.push(at);
            }
            if unhealthy.take_due(now) {
                unhealthy_at.push(at);
            }
        }
        assert_eq!(healthy_at, [0, 10, 20, 30]);
        assert_eq!(unhealthy_at, [0, 7, 14, 21, 28]);
    }

    #[test]
    fn remote_host_down_outlasts_slow_probe_intervals() {
        let slots = ["a", "b", "c", "d"]
            .map(|h| Arc::new(HostSlot::new(h.into(), None)))
            .to_vec();
        let hc = HealthCheckConfig {
            path: "/".into(),
            unhealthy_interval: Some(Duration::from_secs(60)),
            healthy_threshold: 2,
            ..Default::default()
        };
        let pool = HostHealthPool::new(slots, Some(hc), None);
        assert!(pool.apply_remote_ejection("a", Duration::from_secs(120)));
        assert!(pool.apply_remote_host_down("b", Duration::from_secs(600)));
        let later = pool.now_ms() + 60_000;
        let hosts = pool.hosts.load();
        assert!(
            hosts[0].is_available(later),
            "HostEject stays capped at 30s"
        );
        // 2 * 60s between probes plus the 2s probe timeout.
        assert!(!hosts[1].is_available(pool.now_ms() + 121_000));
        assert!(hosts[1].is_available(pool.now_ms() + 122_500));
        assert!(!hosts[1].is_available(later));
    }

    #[test]
    fn grpc_health_reply_decoding() {
        assert!(grpc_health_reply_is_serving(&[0, 0, 0, 0, 2, 0x08, 0x01]));
        assert!(!grpc_health_reply_is_serving(&[0, 0, 0, 0, 2, 0x08, 0x02]));
        assert!(!grpc_health_reply_is_serving(&[0, 0, 0, 0, 0]));
        assert!(!grpc_health_reply_is_serving(&[1, 0, 0, 0, 2, 0x08, 0x01]));
        assert!(!grpc_health_reply_is_serving(&[0, 0, 0, 0, 9, 0x08, 0x01]));
        assert!(!grpc_health_reply_is_serving(&[0, 0, 0, 0, 1, 0x80]));
    }

    #[tokio::test]
    async fn grpc_health_probe_requires_serving_and_ok_trailer() {
        use bytes::Bytes;
        use http_body_util::StreamBody;
        use hyper::body::Frame;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::convert::Infallible;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let serving = req.headers().get("x-want").is_none();
                        let ok = req.uri().path() == GRPC_HEALTH_CHECK_PATH
                            && req.headers().get(http::header::TE).is_some();
                        let status: &'static str = if ok { "0" } else { "12" };
                        let msg: &'static [u8] = if serving {
                            &[0, 0, 0, 0, 2, 0x08, 0x01]
                        } else {
                            &[0, 0, 0, 0, 2, 0x08, 0x02]
                        };
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", status.parse().unwrap());
                        let frames = vec![
                            Ok::<_, Infallible>(Frame::data(Bytes::from_static(msg))),
                            Ok(Frame::trailers(trailers)),
                        ];
                        Ok::<_, Infallible>(
                            http::Response::builder()
                                .header("content-type", "application/grpc")
                                .body(StreamBody::new(futures_util::stream::iter(frames)))
                                .unwrap(),
                        )
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let client = crate::proxy::l7::client::build_upstream_client_h2c(
            &crate::config::ServerConfig::default(),
        );
        let mut hc = HealthCheckConfig {
            path: "/".into(),
            mode: HealthCheckMode::Grpc,
            timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let url = build_probe_url(&format!("http://{addr}"), &hc).unwrap();
        assert!(url.ends_with(GRPC_HEALTH_CHECK_PATH));
        assert!(probe_grpc_host(&client, &url, &hc, &HostOverride::Default).await);
        assert!(
            !probe_grpc_host(
                &client,
                &format!("http://{addr}/other.Service/Check"),
                &hc,
                &HostOverride::Default
            )
            .await,
            "non-zero grpc-status must be unhealthy"
        );
        hc.headers.insert("X-Want".into(), "not-serving".into());
        assert!(!probe_grpc_host(&client, &url, &hc, &HostOverride::Default).await);
    }

    #[tokio::test]
    async fn probe_follow_redirects_allows_same_origin_and_rejects_cross_origin_and_loops() {
        use bytes::Bytes;
        use http::{Response, StatusCode};
        use http_body_util::Full;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(|req: Request<hyper::body::Incoming>| async move {
                                let host_count = req.headers().get_all(HOST).iter().count();
                                let resp = match req.uri().path() {
                                    "/ok-redir" => Response::builder()
                                        .status(StatusCode::FOUND)
                                        .header(http::header::LOCATION, "/ok")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                    "/ok" => Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(b"ok")))
                                        .unwrap(),
                                    "/evil-redir" => Response::builder()
                                        .status(StatusCode::FOUND)
                                        .header(http::header::LOCATION, "http://evil.example/")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                    "/loop" => Response::builder()
                                        .status(StatusCode::FOUND)
                                        .header(http::header::LOCATION, "/loop")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                    "/check-host" => {
                                        let st = if host_count == 1 {
                                            StatusCode::OK
                                        } else {
                                            StatusCode::BAD_REQUEST
                                        };
                                        Response::builder()
                                            .status(st)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap()
                                    }
                                    _ => Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                };
                                Ok::<_, std::convert::Infallible>(resp)
                            }),
                        )
                        .await;
                });
            }
        });

        let client = crate::proxy::l7::client::build_upstream_client(
            &crate::config::ServerConfig::default(),
        );
        let base_hc = |path: &str| HealthCheckConfig {
            path: path.into(),
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(2),
            healthy_threshold: 1,
            unhealthy_threshold: 1,
            expected_status: 200,
            accept_2xx_3xx: true,
            follow_redirects: true,
            ..Default::default()
        };

        // (a) Same-origin 302 -> /ok (200) is healthy
        assert!(
            probe_single_host(
                &client,
                &format!("http://{addr}/ok-redir"),
                &base_hc("/ok-redir"),
                &HostOverride::Default,
            )
            .await,
            "same-origin 302 -> 200 must be healthy"
        );

        // (b) Cross-origin 302 -> http://evil.example/ is UNHEALTHY even when accept_2xx_3xx=true
        assert!(
            !probe_single_host(
                &client,
                &format!("http://{addr}/evil-redir"),
                &base_hc("/evil-redir"),
                &HostOverride::Default,
            )
            .await,
            "cross-origin redirect must be marked unhealthy"
        );

        // (c) Redirect loop (>5 hops) is UNHEALTHY even when accept_2xx_3xx=true
        assert!(
            !probe_single_host(
                &client,
                &format!("http://{addr}/loop"),
                &base_hc("/loop"),
                &HostOverride::Default,
            )
            .await,
            "redirect loop exceeding max hops must be marked unhealthy"
        );

        // (d) Duplicate/invalid Host entries in hc.headers must never emit duplicate Host headers
        let mut hdrs = HashMap::new();
        hdrs.insert("Host".to_string(), "valid.example.com".to_string());
        hdrs.insert("host".to_string(), "second.example.com".to_string());
        hdrs.insert("HOST".to_string(), "invalid host/path".to_string());
        let mut hc_host = base_hc("/check-host");
        hc_host.headers = hdrs;
        assert!(
            probe_single_host(
                &client,
                &format!("http://{addr}/check-host"),
                &hc_host,
                &HostOverride::Default,
            )
            .await,
            "probe must emit at most one validated Host header"
        );

        srv.abort();
    }
}
