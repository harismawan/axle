use crate::cluster::events::{ClusterEvent, EventBus};
use crate::config::compiled::{CompiledUrlTemplate, HostOverride};
use crate::config::{DiscoveryConfig, HealthCheckConfig, OutlierDetectionConfig};
use crate::proxy::client::{UpstreamBody, UpstreamClient};
use arc_swap::{ArcSwap, ArcSwapOption};
use futures_util::stream::{self, StreamExt};
use http::header::HOST;
use http::{Method, Request, Uri};
use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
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

struct ClusterSink {
    id: String,
    target: SinkTarget,
}

enum SinkTarget {
    Bus(Weak<EventBus>),
    #[cfg(test)]
    Test(Arc<dyn Fn(ClusterEvent) + Send + Sync>),
}

impl ClusterSink {
    fn emit(&self, ev: ClusterEvent) {
        match &self.target {
            SinkTarget::Bus(weak) => {
                if let Some(bus) = weak.upgrade() {
                    bus.emit(ev);
                }
            }
            #[cfg(test)]
            SinkTarget::Test(f) => f(ev),
        }
    }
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

/// Per-host health and passive outlier state.
pub struct HostSlot {
    pub host: String,
    pub static_uri: Option<Uri>,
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
        Self {
            host,
            static_uri,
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
        if self.ejected_until_ms.load(Ordering::Relaxed) != 0 {
            self.ejected_until_ms.store(0, Ordering::Relaxed);
        }
        if self.ejection_count.load(Ordering::Relaxed) > 0 {
            let decay_at = self.decay_after_ms.load(Ordering::Acquire);
            if decay_at == 0 || now_ms >= decay_at {
                let decay_ms = cfg
                    .ejection_decay
                    .unwrap_or(cfg.base_ejection_time)
                    .as_millis()
                    .max(1) as u64;
                if self
                    .decay_after_ms
                    .compare_exchange(
                        decay_at,
                        now_ms.saturating_add(decay_ms),
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    let mut c = self.ejection_count.load(Ordering::Relaxed);
                    while c > 0 {
                        match self.ejection_count.compare_exchange_weak(
                            c,
                            c - 1,
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => {
                                if c == 1 {
                                    self.decay_after_ms.store(0, Ordering::Release);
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
        let fails = self.outlier_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= cfg.consecutive_failures {
            self.outlier_failures.store(0, Ordering::Relaxed);
            let prev_ejects = self.ejection_count.fetch_add(1, Ordering::Relaxed);
            let shift = prev_ejects.min(16);
            let dur = cfg
                .base_ejection_time
                .saturating_mul(1u32 << shift)
                .min(cfg.max_ejection_time);
            let until = now_ms.saturating_add(dur.as_millis().max(1) as u64);
            let decay_ms = cfg
                .ejection_decay
                .unwrap_or(cfg.base_ejection_time)
                .as_millis()
                .max(1) as u64;
            self.ejected_until_ms.store(until, Ordering::Relaxed);
            self.decay_after_ms
                .store(until.saturating_add(decay_ms), Ordering::Release);
            warn!(
                host = %self.host,
                ejection_ms = dur.as_millis() as u64,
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
/// fail-open round-robin selection, and atomic host list replacement (for DNS discovery).
pub struct HostHealthPool {
    pub hosts: ArcSwap<Vec<Arc<HostSlot>>>,
    epoch: Instant,
    pub health_check: Option<HealthCheckConfig>,
    pub outlier_detection: Option<OutlierDetectionConfig>,
    rr_counter: AtomicUsize,
    cluster_sink: ArcSwapOption<ClusterSink>,
    max_remote_ejection_percent: AtomicU8,
    remote_eject_lock: Mutex<()>,
}

impl HostHealthPool {
    pub fn new(
        initial_slots: Vec<Arc<HostSlot>>,
        health_check: Option<HealthCheckConfig>,
        outlier_detection: Option<OutlierDetectionConfig>,
    ) -> Self {
        Self {
            hosts: ArcSwap::from_pointee(initial_slots),
            epoch: Instant::now(),
            health_check,
            outlier_detection,
            rr_counter: AtomicUsize::new(0),
            cluster_sink: ArcSwapOption::empty(),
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
        self.cluster_sink.store(Some(Arc::new(ClusterSink {
            id,
            target: SinkTarget::Bus(Arc::downgrade(bus)),
        })));
    }

    /// Detach this pool from any previously attached cluster event bus.
    pub fn detach_cluster(&self) {
        self.cluster_sink.store(None);
    }

    /// Returns `true` if a cluster event sink is currently attached to this pool.
    pub fn has_cluster_sink(&self) -> bool {
        self.cluster_sink.load().is_some()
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
        self.cluster_sink.store(Some(Arc::new(ClusterSink {
            id,
            target: SinkTarget::Test(Arc::new(sink)),
        })));
    }

    #[inline]
    fn emit_host_eject(&self, host: &str, dur: Duration) {
        let guard = self.cluster_sink.load();
        if let Some(sink) = guard.as_deref() {
            let for_ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX).max(1);
            sink.emit(ClusterEvent::HostEject {
                id: sink.id.clone(),
                host: host.to_string(),
                for_ms,
            });
        }
    }

    #[inline]
    fn emit_host_down(&self, host: &str, dur: Duration) {
        let guard = self.cluster_sink.load();
        if let Some(sink) = guard.as_deref() {
            let for_ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX).max(1);
            sink.emit(ClusterEvent::HostDown {
                id: sink.id.clone(),
                host: host.to_string(),
                for_ms,
            });
        }
    }

    #[inline]
    fn emit_host_up(&self, host: &str) {
        let guard = self.cluster_sink.load();
        if let Some(sink) = guard.as_deref() {
            sink.emit(ClusterEvent::HostUp {
                id: sink.id.clone(),
                host: host.to_string(),
            });
        }
    }

    /// Apply a remote ejection (`HostEject` or `HostDown`) for `host`.
    ///
    /// Caps `dur` at `outlier_detection.base_ejection_time` (or 30s when outlier detection is not
    /// configured). Returns `false` and ignores the event when `host` is unknown, `dur` is zero,
    /// or applying it would make `unavailable_hosts * 100 > total_hosts * max_remote_ejection_percent`
    /// (exceeding the maximum percentage of hosts that may remain ejected via remote signals).
    /// Never emits a cluster event.
    pub fn apply_remote_ejection(&self, host: &str, dur: Duration) -> bool {
        if dur.is_zero() {
            return false;
        }
        let cap = self
            .outlier_detection
            .as_ref()
            .map(|od| od.base_ejection_time)
            .unwrap_or(DEFAULT_REMOTE_EJECTION_CAP);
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
    /// - Skips unhealthy or currently ejected hosts.
    /// - If ALL hosts are unhealthy/ejected, fails open and returns the round-robin host anyway.
    /// - Returns `None` only when the host list is empty (e.g. unresolved DNS discovery).
    pub fn select_host(&self, start_cursor: usize, attempt: u32) -> Option<Arc<HostSlot>> {
        let list = self.hosts.load();
        let len = list.len();
        if len == 0 {
            return None;
        }
        let now_ms = self.now_ms();
        let base = (start_cursor.wrapping_add(attempt as usize)) % len;
        if len == 1 {
            return Some(Arc::clone(&list[0]));
        }
        for offset in 0..len {
            let idx = (base + offset) % len;
            let slot = &list[idx];
            if slot.is_available(now_ms) {
                return Some(Arc::clone(slot));
            }
        }
        // Fail open: all hosts are marked unhealthy/ejected, try them round-robin anyway
        Some(Arc::clone(&list[base]))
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

    /// Snapshot `(host, is_healthy)` pairs for `/__metrics`.
    pub fn metrics_snapshot(&self) -> Vec<(String, bool)> {
        let list = self.hosts.load();
        let now_ms = self.now_ms();
        list.iter()
            .map(|s| (s.host.clone(), s.is_available(now_ms)))
            .collect()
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
        let mut ticker = tokio::time::interval(hc.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            ticker.tick().await;
            let snapshot = pool.hosts.load_full();
            stream::iter(snapshot.iter().cloned())
                .map(|slot| {
                    let pool = Arc::clone(&pool);
                    let client = client.clone();
                    let hc = hc.clone();
                    let host_override = host_override.clone();
                    async move {
                        let probe_url = format!("{}{}", slot.host, hc.path);
                        let ok = probe_single_host(&client, &probe_url, &hc, &host_override).await;
                        match slot.record_active_result(ok, &hc) {
                            ActiveTransition::BecameUnhealthy
                            | ActiveTransition::StillUnhealthy => {
                                let dur = hc.interval.saturating_mul(hc.healthy_threshold.max(1));
                                pool.emit_host_down(&slot.host, dur);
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

async fn probe_single_host(
    client: &UpstreamClient,
    probe_url: &str,
    hc: &HealthCheckConfig,
    host_override: &HostOverride,
) -> bool {
    let mut builder = Request::builder().method(Method::GET).uri(probe_url);
    if let HostOverride::Fixed(hv) = host_override {
        builder = builder.header(HOST, hv.clone());
    }
    let Ok(req) = builder.body(UpstreamBody::empty()) else {
        return false;
    };

    match tokio::time::timeout(hc.timeout, client.request(req)).await {
        Ok(Ok(resp)) => {
            let status = resp.status().as_u16();
            let ok = status == hc.expected_status;
            if !ok {
                debug!(
                    url = probe_url,
                    status,
                    expected = hc.expected_status,
                    "active health probe returned unexpected status"
                );
            }
            ok
        }
        Ok(Err(err)) => {
            debug!(url = probe_url, error = %err, "active health probe request failed");
            false
        }
        Err(_) => {
            debug!(url = probe_url, "active health probe timed out");
            false
        }
    }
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
        let mut ticker = tokio::time::interval(cfg.refresh_interval);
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
}
