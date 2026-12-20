use crate::sharded_map::FastShardedMap;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Default latency histogram upper bounds in seconds (1ms .. 1s).
pub const DEFAULT_LATENCY_BUCKETS_SECS: [f64; 10] =
    [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0];

/// Number of cache-line-aligned shards to eliminate cross-core false sharing on hot counters.
const NUM_SHARDS: usize = 16;

static NEXT_SHARD_ID: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_SHARD: usize = NEXT_SHARD_ID.fetch_add(1, Ordering::Relaxed) % NUM_SHARDS;
}

#[inline]
fn current_shard() -> usize {
    THREAD_SHARD.with(|&id| id)
}

#[inline]
fn bucket_index_us(bounds_us: &[u64], elapsed_us: u64) -> usize {
    for (i, &bound) in bounds_us.iter().enumerate() {
        if elapsed_us <= bound {
            return i;
        }
    }
    bounds_us.len()
}

/// Escape a Prometheus text exposition 0.0.4 label value (`\`, `"`, `\n`); strips `\r`
/// because `\r` is not a valid escape sequence in the Prometheus 0.0.4 text format.
pub fn escape_prom_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn resolve_bucket_bounds(custom_secs: &[f64]) -> (Arc<[f64]>, Arc<[u64]>) {
    let secs: Vec<f64> = if custom_secs.is_empty() {
        DEFAULT_LATENCY_BUCKETS_SECS.to_vec()
    } else {
        custom_secs.to_vec()
    };
    let us: Vec<u64> = secs
        .iter()
        .map(|&s| (s * 1_000_000.0).ceil().clamp(1.0, u64::MAX as f64) as u64)
        .collect();
    (Arc::from(secs), Arc::from(us))
}

use crate::util::CachePadded;

/// Typed backend slot identifier shared across Prometheus latency histograms, operational gauges
/// (`axle_backend_host_healthy`, `axle_circuit_breaker_state`), and `SIGHUP` series pruning,
/// guaranteeing consistent `backend="..."` labels without duplicated sentinel `usize` arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackendSlot {
    Primary(usize),
    Fallback(usize),
    Mirror,
    ExtraMirror(usize),
}

impl BackendSlot {
    /// Canonical Prometheus `backend="..."` label value.
    pub fn prom_label(self) -> std::borrow::Cow<'static, str> {
        match self {
            Self::Primary(i) => std::borrow::Cow::Owned(i.to_string()),
            Self::Fallback(i) => std::borrow::Cow::Owned(format!("fallback-{i}")),
            Self::Mirror => std::borrow::Cow::Borrowed("mirror"),
            Self::ExtraMirror(i) => std::borrow::Cow::Owned(format!("mirror-{}", i + 1)),
        }
    }

    /// Stable numeric index preserved for fingerprinted reload carryover and cluster key hashing.
    #[inline]
    pub fn stable_index(self) -> usize {
        match self {
            Self::Primary(i) => i,
            Self::Fallback(i) => 1_000_000usize.saturating_add(i),
            Self::Mirror => usize::MAX,
            Self::ExtraMirror(i) => usize::MAX - 1 - i,
        }
    }
}

#[repr(align(64))]
struct BucketLine([AtomicU64; 8]);

impl BucketLine {
    fn zeroed() -> Self {
        Self(std::array::from_fn(|_| AtomicU64::new(0)))
    }
}

/// Cache-line-aligned dynamic bucket storage eliminating false sharing across shards.
struct AlignedBuckets {
    lines: Box<[BucketLine]>,
}

impl AlignedBuckets {
    fn new(num_buckets: usize) -> Self {
        let num_lines = num_buckets.div_ceil(8).max(1);
        let mut v = Vec::with_capacity(num_lines);
        for _ in 0..num_lines {
            v.push(BucketLine::zeroed());
        }
        Self {
            lines: v.into_boxed_slice(),
        }
    }

    #[inline]
    fn inc(&self, idx: usize) {
        self.lines[idx >> 3].0[idx & 7].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn load(&self, idx: usize) -> u64 {
        self.lines[idx >> 3].0[idx & 7].load(Ordering::Relaxed)
    }
}

#[repr(align(64))]
struct ShardedSum(AtomicU64);

/// Lock-free, cache-line sharded latency histogram for upstream backend calls.
/// Uses a single contiguous cache-line-aligned `Box<[BucketLine]>` across all `NUM_SHARDS`
/// (1 heap allocation instead of `NUM_SHARDS` separate allocations) while preserving full
/// 64-byte false-sharing isolation between shards.
pub struct BackendMetrics {
    bounds_us: Arc<[u64]>,
    lines_per_shard: usize,
    sums_us: [ShardedSum; NUM_SHARDS],
    bucket_lines: Box<[BucketLine]>,
}

impl BackendMetrics {
    fn new(bounds_us: Arc<[u64]>) -> Self {
        let num_buckets = bounds_us.len() + 1;
        let lines_per_shard = num_buckets.div_ceil(8).max(1);
        let total_lines = lines_per_shard * NUM_SHARDS;
        let mut v = Vec::with_capacity(total_lines);
        for _ in 0..total_lines {
            v.push(BucketLine::zeroed());
        }
        Self {
            bounds_us,
            lines_per_shard,
            sums_us: std::array::from_fn(|_| ShardedSum(AtomicU64::new(0))),
            bucket_lines: v.into_boxed_slice(),
        }
    }

    #[inline]
    pub fn record(&self, elapsed_us: u64) {
        let shard = current_shard();
        self.sums_us[shard]
            .0
            .fetch_add(elapsed_us, Ordering::Relaxed);
        let idx = bucket_index_us(&self.bounds_us, elapsed_us);
        let line_idx = shard * self.lines_per_shard + (idx >> 3);
        self.bucket_lines[line_idx].0[idx & 7].fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> (u64, Vec<u64>) {
        let num_buckets = self.bounds_us.len() + 1;
        let mut sum_us = 0u64;
        let mut counts = vec![0u64; num_buckets];
        for shard in 0..NUM_SHARDS {
            sum_us += self.sums_us[shard].0.load(Ordering::Relaxed);
            let base = shard * self.lines_per_shard;
            for (i, c) in counts.iter_mut().enumerate() {
                *c += self.bucket_lines[base + (i >> 3)].0[i & 7].load(Ordering::Relaxed);
            }
        }
        (sum_us, counts)
    }
}

struct StatusClassCounters {
    s1xx: AtomicU64,
    s2xx: AtomicU64,
    s3xx: AtomicU64,
    s4xx: AtomicU64,
    s5xx: AtomicU64,
}

impl StatusClassCounters {
    fn new() -> Self {
        Self {
            s1xx: AtomicU64::new(0),
            s2xx: AtomicU64::new(0),
            s3xx: AtomicU64::new(0),
            s4xx: AtomicU64::new(0),
            s5xx: AtomicU64::new(0),
        }
    }

    #[inline]
    fn record(&self, status: u16) {
        match status {
            100..=199 => {
                self.s1xx.fetch_add(1, Ordering::Relaxed);
            }
            200..=299 => {
                self.s2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.s3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.s4xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.s5xx.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn add_into(&self, acc: &mut [u64; 5]) {
        acc[0] += self.s1xx.load(Ordering::Relaxed);
        acc[1] += self.s2xx.load(Ordering::Relaxed);
        acc[2] += self.s3xx.load(Ordering::Relaxed);
        acc[3] += self.s4xx.load(Ordering::Relaxed);
        acc[4] += self.s5xx.load(Ordering::Relaxed);
    }
}

fn inc_labeled_counter(map: &FastShardedMap<&'static str, AtomicU64>, label: &'static str) {
    if let Some(counter) = map.get(label) {
        counter.fetch_add(1, Ordering::Relaxed);
        return;
    }
    map.or_insert_with_and(
        label,
        || AtomicU64::new(0),
        |c| {
            c.fetch_add(1, Ordering::Relaxed);
        },
    );
}

fn write_labeled_counters(
    out: &mut String,
    map: &FastShardedMap<&'static str, AtomicU64>,
    metric: &str,
    label_key: &str,
    help: &str,
) {
    if map.is_empty() {
        return;
    }
    let _ = writeln!(out, "# HELP {metric} {help}");
    let _ = writeln!(out, "# TYPE {metric} counter");
    let mut entries: Vec<(&'static str, u64)> = Vec::new();
    map.for_each(|k, v| entries.push((*k, v.load(Ordering::Relaxed))));
    entries.sort_by_key(|(k, _)| *k);
    for (label, count) in entries {
        let _ = writeln!(out, "{metric}{{{label_key}=\"{label}\"}} {count}");
    }
}

fn write_prometheus_histogram(
    out: &mut String,
    metric: &str,
    labels: Option<&str>,
    bounds_secs: &[f64],
    buckets: &[u64],
    sum_sec: f64,
) {
    let mut cum = 0u64;
    let num_bounds = bounds_secs.len();
    match labels {
        Some(lbl) => {
            for (i, &bound) in bounds_secs.iter().enumerate() {
                cum += buckets[i];
                let _ = writeln!(out, "{metric}_bucket{{{lbl},le=\"{bound}\"}} {cum}");
            }
            cum += buckets[num_bounds];
            let _ = writeln!(out, "{metric}_bucket{{{lbl},le=\"+Inf\"}} {cum}");
            let _ = writeln!(out, "{metric}_sum{{{lbl}}} {sum_sec:.6}");
            let _ = writeln!(out, "{metric}_count{{{lbl}}} {cum}");
        }
        None => {
            for (i, &bound) in bounds_secs.iter().enumerate() {
                cum += buckets[i];
                let _ = writeln!(out, "{metric}_bucket{{le=\"{bound}\"}} {cum}");
            }
            cum += buckets[num_bounds];
            let _ = writeln!(out, "{metric}_bucket{{le=\"+Inf\"}} {cum}");
            let _ = writeln!(out, "{metric}_sum {sum_sec:.6}");
            let _ = writeln!(out, "{metric}_count {cum}");
        }
    }
}

#[repr(align(64))]
struct EndpointShard {
    statuses: StatusClassCounters,
    latency_sum_us: AtomicU64,
}

impl EndpointShard {
    fn new() -> Self {
        Self {
            statuses: StatusClassCounters::new(),
            latency_sum_us: AtomicU64::new(0),
        }
    }
}

pub struct EndpointMetrics {
    num_buckets: usize,
    lines_per_shard: usize,
    shards: [EndpointShard; NUM_SHARDS],
    bucket_lines: Box<[BucketLine]>,
}

impl EndpointMetrics {
    pub fn new_with_buckets(num_bounds: usize) -> Self {
        let num_buckets = num_bounds + 1;
        let lines_per_shard = num_buckets.div_ceil(8).max(1);
        let total_lines = lines_per_shard * NUM_SHARDS;
        let mut v = Vec::with_capacity(total_lines);
        for _ in 0..total_lines {
            v.push(BucketLine::zeroed());
        }
        Self {
            num_buckets,
            lines_per_shard,
            shards: std::array::from_fn(|_| EndpointShard::new()),
            bucket_lines: v.into_boxed_slice(),
        }
    }

    pub fn new() -> Self {
        Self::new_with_buckets(DEFAULT_LATENCY_BUCKETS_SECS.len())
    }

    #[inline]
    pub fn record_with_bucket(
        &self,
        shard_idx: usize,
        status: u16,
        elapsed_us: u64,
        bucket: usize,
    ) {
        let s = &self.shards[shard_idx];
        s.statuses.record(status);
        s.latency_sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
        let line_idx = shard_idx * self.lines_per_shard + (bucket >> 3);
        self.bucket_lines[line_idx].0[bucket & 7].fetch_add(1, Ordering::Relaxed);
    }

    fn totals(&self) -> ([u64; 5], u64, Vec<u64>) {
        let mut status_totals = [0u64; 5];
        let mut lat = 0u64;
        let mut buckets = vec![0u64; self.num_buckets];
        for (shard_idx, s) in self.shards.iter().enumerate() {
            s.statuses.add_into(&mut status_totals);
            lat += s.latency_sum_us.load(Ordering::Relaxed);
            let base = shard_idx * self.lines_per_shard;
            for (i, b) in buckets.iter_mut().enumerate() {
                *b += self.bucket_lines[base + (i >> 3)].0[i & 7].load(Ordering::Relaxed);
            }
        }
        (status_totals, lat, buckets)
    }
}

impl Default for EndpointMetrics {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(align(64))]
struct HotMetricsShard {
    requests_total: AtomicU64,
    in_flight: AtomicI64,
    statuses: StatusClassCounters,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_stale: AtomicU64,
    cache_coalesced: AtomicU64,
    backend_requests: AtomicU64,
    latency_sum_us: AtomicU64,
    latency_buckets: AlignedBuckets,
}

impl HotMetricsShard {
    fn new(num_buckets: usize) -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            in_flight: AtomicI64::new(0),
            statuses: StatusClassCounters::new(),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_stale: AtomicU64::new(0),
            cache_coalesced: AtomicU64::new(0),
            backend_requests: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            latency_buckets: AlignedBuckets::new(num_buckets),
        }
    }
}

/// Lock-free, cache-line sharded Prometheus metrics collector (global, per-endpoint, and per-backend).
pub struct Metrics {
    started_at: Instant,
    bounds_secs: Arc<[f64]>,
    bounds_us: Arc<[u64]>,
    shards: [HotMetricsShard; NUM_SHARDS],
    pub rate_limited: AtomicU64,
    rate_limit_overflow: Arc<AtomicU64>,
    pub auth_rejected: AtomicU64,
    pub circuit_open_rejections: AtomicU64,
    pub backend_retries: AtomicU64,
    pub retry_budget_exhausted: AtomicU64,
    pub backend_errors: AtomicU64,
    pub config_reloads: AtomicU64,
    access_log_dropped: parking_lot::Mutex<Option<Arc<AtomicU64>>>,
    active_connections: CachePadded<AtomicUsize>,
    draining: AtomicBool,
    ready: AtomicBool,
    per_endpoint: FastShardedMap<String, Arc<EndpointMetrics>>,
    per_backend: FastShardedMap<(String, BackendSlot), Arc<BackendMetrics>>,
    cluster_redis_up: AtomicBool,
    cluster_redis_errors: FastShardedMap<&'static str, AtomicU64>,
    cluster_redis_latency: BackendMetrics,
    cluster_fallbacks: FastShardedMap<&'static str, AtomicU64>,
    cache_hits_l2: CachePadded<AtomicU64>,
    cluster_events_dropped: CachePadded<AtomicU64>,
    // L4 TCP/UDP, TLS/mTLS, and controller reconciliation observability counters/gauges
    // Isolated in cache-padded blocks so L4/TLS writes never false-share with read-mostly OnceLocks.
    l4_tcp_connections_total: CachePadded<AtomicU64>,
    l4_tcp_active_connections: CachePadded<AtomicUsize>,
    l4_udp_active_sessions: CachePadded<AtomicUsize>,
    l4_udp_sessions_seen: AtomicBool,
    l4_tcp_errors_total: AtomicU64,
    l4_udp_errors_total: AtomicU64,
    tls_handshakes_ok: CachePadded<AtomicU64>,
    tls_handshakes_err: AtomicU64,
    tls_policy_rejections: AtomicU64,
    controller_reconciles_ok: CachePadded<AtomicU64>,
    controller_reconciles_err: AtomicU64,
    controller_last_sync_unix: AtomicU64,
    controller_kind: CachePadded<std::sync::OnceLock<&'static str>>,
    #[cfg(feature = "pangolin")]
    traefik: CachePadded<std::sync::OnceLock<Arc<TraefikMetrics>>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::with_latency_buckets(&[])
    }

    pub fn with_latency_buckets(custom_buckets_secs: &[f64]) -> Self {
        let (bounds_secs, bounds_us) = resolve_bucket_bounds(custom_buckets_secs);
        let num_buckets = bounds_us.len() + 1;
        let cluster_redis_latency = BackendMetrics::new(Arc::clone(&bounds_us));
        Self {
            started_at: Instant::now(),
            bounds_secs,
            bounds_us,
            shards: std::array::from_fn(|_| HotMetricsShard::new(num_buckets)),
            rate_limited: AtomicU64::new(0),
            rate_limit_overflow: Arc::new(AtomicU64::new(0)),
            auth_rejected: AtomicU64::new(0),
            circuit_open_rejections: AtomicU64::new(0),
            backend_retries: AtomicU64::new(0),
            retry_budget_exhausted: AtomicU64::new(0),
            backend_errors: AtomicU64::new(0),
            config_reloads: AtomicU64::new(0),
            access_log_dropped: parking_lot::Mutex::new(None),
            active_connections: CachePadded(AtomicUsize::new(0)),
            draining: AtomicBool::new(false),
            ready: AtomicBool::new(true),
            per_endpoint: FastShardedMap::with_capacity(64),
            per_backend: FastShardedMap::with_capacity(64),
            cluster_redis_up: AtomicBool::new(false),
            cluster_redis_errors: FastShardedMap::new(),
            cluster_redis_latency,
            cluster_fallbacks: FastShardedMap::new(),
            cache_hits_l2: CachePadded(AtomicU64::new(0)),
            cluster_events_dropped: CachePadded(AtomicU64::new(0)),
            l4_tcp_connections_total: CachePadded(AtomicU64::new(0)),
            l4_tcp_active_connections: CachePadded(AtomicUsize::new(0)),
            l4_udp_active_sessions: CachePadded(AtomicUsize::new(0)),
            l4_udp_sessions_seen: AtomicBool::new(false),
            l4_tcp_errors_total: AtomicU64::new(0),
            l4_udp_errors_total: AtomicU64::new(0),
            tls_handshakes_ok: CachePadded(AtomicU64::new(0)),
            tls_handshakes_err: AtomicU64::new(0),
            tls_policy_rejections: AtomicU64::new(0),
            controller_reconciles_ok: CachePadded(AtomicU64::new(0)),
            controller_reconciles_err: AtomicU64::new(0),
            controller_last_sync_unix: AtomicU64::new(0),
            controller_kind: CachePadded(std::sync::OnceLock::new()),
            #[cfg(feature = "pangolin")]
            traefik: CachePadded(std::sync::OnceLock::new()),
        }
    }

    #[inline]
    pub fn record_l4_tcp_connect(&self) {
        self.l4_tcp_connections_total
            .0
            .fetch_add(1, Ordering::Relaxed);
        self.l4_tcp_active_connections
            .0
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_l4_tcp_disconnect(&self) {
        self.l4_tcp_active_connections
            .0
            .fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_l4_tcp_error(&self) {
        self.l4_tcp_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_l4_udp_session(&self) {
        if !self.l4_udp_sessions_seen.load(Ordering::Relaxed) {
            self.l4_udp_sessions_seen.store(true, Ordering::Relaxed);
        }
        self.l4_udp_active_sessions
            .0
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn dec_l4_udp_session(&self) {
        self.l4_udp_active_sessions
            .0
            .fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_l4_udp_error(&self) {
        self.l4_udp_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_tls_handshake(&self, ok: bool) {
        if ok {
            self.tls_handshakes_ok.0.fetch_add(1, Ordering::Relaxed);
        } else {
            self.tls_handshakes_err.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_tls_policy_rejection(&self) {
        self.tls_policy_rejections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_controller_kind(&self, kind: &'static str) {
        let _ = self.controller_kind.0.set(kind);
    }

    pub fn record_controller_reconcile(&self, kind: &'static str, ok: bool) {
        let _ = self.controller_kind.0.set(kind);
        if ok {
            self.controller_reconciles_ok
                .0
                .fetch_add(1, Ordering::Relaxed);
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.controller_last_sync_unix
                .store(now_secs, Ordering::Relaxed);
        } else {
            self.controller_reconciles_err
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn inc_request_start(&self) {
        let s = &self.shards[current_shard()];
        s.requests_total.fetch_add(1, Ordering::Relaxed);
        s.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn dec_in_flight(&self) {
        self.shards[current_shard()]
            .in_flight
            .fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_hit(&self) {
        self.shards[current_shard()]
            .cache_hits
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_miss(&self) {
        self.shards[current_shard()]
            .cache_misses
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_stale(&self) {
        self.shards[current_shard()]
            .cache_stale
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cache_coalesced(&self) {
        self.shards[current_shard()]
            .cache_coalesced
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_access_log_dropped_counter(&self, counter: Arc<AtomicU64>) {
        *self.access_log_dropped.lock() = Some(counter);
    }

    #[inline]
    pub fn inc_backend_request(&self) {
        self.shards[current_shard()]
            .backend_requests
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn in_flight_count(&self) -> i64 {
        self.shards
            .iter()
            .map(|s| s.in_flight.load(Ordering::Relaxed))
            .sum::<i64>()
            .max(0)
    }

    pub fn register_endpoint(&self, method: &str, path: &str) -> Arc<EndpointMetrics> {
        let key = format!("{method} {path}");
        self.register_endpoint_key(&key)
    }

    pub fn register_endpoint_key(&self, key: &str) -> Arc<EndpointMetrics> {
        let num_bounds = self.bounds_us.len();
        self.per_endpoint.or_insert_with_and(
            key.to_string(),
            || Arc::new(EndpointMetrics::new_with_buckets(num_bounds)),
            Arc::clone,
        )
    }

    pub fn register_backend(
        &self,
        method: &str,
        path: &str,
        backend_idx: usize,
    ) -> Arc<BackendMetrics> {
        let key = format!("{method} {path}");
        self.register_backend_slot(&key, BackendSlot::Primary(backend_idx))
    }

    pub fn register_backend_slot(&self, ep_key: &str, slot: BackendSlot) -> Arc<BackendMetrics> {
        let key = (ep_key.to_string(), slot);
        let bounds_us = Arc::clone(&self.bounds_us);
        self.per_backend.or_insert_with_and(
            key,
            || Arc::new(BackendMetrics::new(bounds_us)),
            Arc::clone,
        )
    }

    #[inline]
    pub fn record_response(
        &self,
        status: u16,
        elapsed_us: u64,
        endpoint_metrics: Option<&EndpointMetrics>,
    ) {
        let shard_idx = current_shard();
        let s = &self.shards[shard_idx];
        s.statuses.record(status);

        s.latency_sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
        let idx = bucket_index_us(&self.bounds_us, elapsed_us);
        s.latency_buckets.inc(idx);

        if let Some(em) = endpoint_metrics {
            em.record_with_bucket(shard_idx, status, elapsed_us, idx);
        }
    }

    #[inline]
    pub fn rate_limit_overflow_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.rate_limit_overflow)
    }

    #[inline]
    pub fn inc_active_connection(&self) {
        self.active_connections.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn dec_active_connection(&self) {
        self.active_connections.0.fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn active_connections(&self) -> usize {
        self.active_connections.0.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    #[inline]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Prune per-endpoint and per-backend metric series no longer present after SIGHUP reload.
    pub fn prune_unused(
        &self,
        active_endpoints: &HashSet<String>,
        active_backends: &HashSet<(String, BackendSlot)>,
    ) {
        self.per_endpoint
            .retain(|k, _| active_endpoints.contains(k));
        self.per_backend.retain(|k, _| active_backends.contains(k));
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    #[inline]
    pub fn set_cluster_redis_up(&self, up: bool) {
        self.cluster_redis_up.store(up, Ordering::Release);
    }

    #[inline]
    pub fn is_cluster_redis_up(&self) -> bool {
        self.cluster_redis_up.load(Ordering::Acquire)
    }

    #[inline]
    pub fn inc_cluster_redis_error(&self, op: &'static str) {
        inc_labeled_counter(&self.cluster_redis_errors, op);
    }

    #[inline]
    pub fn observe_cluster_redis_latency(&self, d: Duration) {
        let elapsed_us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        self.cluster_redis_latency.record(elapsed_us);
    }

    #[inline]
    pub fn inc_cluster_fallback(&self, component: &'static str) {
        inc_labeled_counter(&self.cluster_fallbacks, component);
    }

    #[inline]
    pub fn inc_cache_hit_l2(&self) {
        self.cache_hits_l2.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_cluster_event_dropped(&self) {
        self.cluster_events_dropped
            .0
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Append cluster-mode Prometheus series. Callers invoke this only when a `ClusterHandle` is active.
    pub fn append_cluster_prometheus(&self, out: &mut String) {
        let up = if self.is_cluster_redis_up() { 1 } else { 0 };
        out.push_str(
            "# HELP axle_cluster_redis_up Whether the cluster Redis store is currently available (1=up, 0=down).\n",
        );
        out.push_str("# TYPE axle_cluster_redis_up gauge\n");
        let _ = writeln!(out, "axle_cluster_redis_up {up}");

        write_labeled_counters(
            out,
            &self.cluster_redis_errors,
            "axle_cluster_redis_errors_total",
            "op",
            "Total Redis command errors and timeouts by operation.",
        );

        let (sum_us, buckets) = self.cluster_redis_latency.snapshot();
        let sum_sec = sum_us as f64 / 1_000_000.0;
        out.push_str(
            "# HELP axle_cluster_redis_latency_seconds Cluster Redis command latency histogram.\n",
        );
        out.push_str("# TYPE axle_cluster_redis_latency_seconds histogram\n");
        write_prometheus_histogram(
            out,
            "axle_cluster_redis_latency_seconds",
            None,
            &self.bounds_secs,
            &buckets,
            sum_sec,
        );

        write_labeled_counters(
            out,
            &self.cluster_fallbacks,
            "axle_cluster_fallback_total",
            "component",
            "Total cluster operations that fell back to local state by component.",
        );

        let l2_hits = self.cache_hits_l2.0.load(Ordering::Relaxed);
        out.push_str("# HELP axle_cache_l2_hits_total Total L2 shared response cache hits.\n");
        out.push_str("# TYPE axle_cache_l2_hits_total counter\n");
        let _ = writeln!(out, "axle_cache_l2_hits_total {l2_hits}");

        let dropped = self.cluster_events_dropped.0.load(Ordering::Relaxed);
        out.push_str(
            "# HELP axle_cluster_events_dropped_total Total cluster pub/sub events dropped.\n",
        );
        out.push_str("# TYPE axle_cluster_events_dropped_total counter\n");
        let _ = writeln!(out, "axle_cluster_events_dropped_total {dropped}");
    }

    /// Enable Traefik v3 compatible Prometheus metrics (called once at Pangolin startup when
    /// `--traefik-metrics` is active; zero hot-path overhead when not enabled).
    #[cfg(feature = "pangolin")]
    pub fn enable_traefik_metrics(&self, http_entrypoint: String, https_entrypoint: String) {
        let tm = Arc::new(TraefikMetrics::new(
            http_entrypoint,
            https_entrypoint,
            Arc::clone(&self.bounds_secs),
            Arc::clone(&self.bounds_us),
        ));
        let _ = self.traefik.0.set(tm);
    }

    #[cfg(feature = "pangolin")]
    #[inline]
    pub fn has_traefik_metrics(&self) -> bool {
        self.traefik.0.get().is_some()
    }

    #[cfg(feature = "pangolin")]
    #[inline]
    pub fn record_traefik_request(
        &self,
        is_tls: bool,
        status: u16,
        method: &http::Method,
        elapsed_us: u64,
        router: Option<&Arc<str>>,
        service: Option<&Arc<str>>,
    ) {
        if let Some(tm) = self.traefik.0.get() {
            tm.record_request(is_tls, status, method, elapsed_us, router, service);
        }
    }

    #[cfg(feature = "pangolin")]
    #[inline]
    pub fn inc_traefik_open_connection(&self, is_tls: bool, protocol: &'static str) {
        if let Some(tm) = self.traefik.0.get() {
            tm.inc_open_connection(is_tls, protocol);
        }
    }

    #[cfg(feature = "pangolin")]
    #[inline]
    pub fn dec_traefik_open_connection(&self, is_tls: bool, protocol: &'static str) {
        if let Some(tm) = self.traefik.0.get() {
            tm.dec_open_connection(is_tls, protocol);
        }
    }

    #[cfg(feature = "pangolin")]
    pub fn record_traefik_config_reload(&self) {
        if let Some(tm) = self.traefik.0.get() {
            tm.record_config_reload();
        }
    }

    #[cfg(feature = "pangolin")]
    pub fn prune_traefik_unused(
        &self,
        active_routers: &HashSet<String>,
        active_services: &HashSet<String>,
    ) {
        if let Some(tm) = self.traefik.0.get() {
            tm.prune_unused(active_routers, active_services);
        }
    }

    #[cfg(feature = "pangolin")]
    pub fn append_traefik_prometheus(
        &self,
        out: &mut String,
        certs: &[(String, Vec<String>, u64)],
    ) {
        if let Some(tm) = self.traefik.0.get() {
            tm.append_prometheus(out, certs);
        }
    }

    /// Render metrics in Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(8192);
        let num_bounds = self.bounds_secs.len();

        let mut total = 0u64;
        let mut in_flight = 0i64;
        let mut status_totals = [0u64; 5];
        let mut ch = 0u64;
        let mut cm = 0u64;
        let mut cs = 0u64;
        let mut cc = 0u64;
        let mut breq = 0u64;
        let mut lat_sum_us = 0u64;
        let mut buckets = vec![0u64; num_bounds + 1];

        for s in &self.shards {
            total += s.requests_total.load(Ordering::Relaxed);
            in_flight += s.in_flight.load(Ordering::Relaxed);
            s.statuses.add_into(&mut status_totals);
            ch += s.cache_hits.load(Ordering::Relaxed);
            cm += s.cache_misses.load(Ordering::Relaxed);
            cs += s.cache_stale.load(Ordering::Relaxed);
            cc += s.cache_coalesced.load(Ordering::Relaxed);
            breq += s.backend_requests.load(Ordering::Relaxed);
            lat_sum_us += s.latency_sum_us.load(Ordering::Relaxed);
            for (i, b) in buckets.iter_mut().enumerate() {
                *b += s.latency_buckets.load(i);
            }
        }
        let [s1, s2, s3, s4, s5] = status_totals;
        let in_flight = in_flight.max(0);

        let rl = self.rate_limited.load(Ordering::Relaxed);
        let rl_ov = self.rate_limit_overflow.load(Ordering::Relaxed);
        let auth = self.auth_rejected.load(Ordering::Relaxed);
        let cb = self.circuit_open_rejections.load(Ordering::Relaxed);
        let bretry = self.backend_retries.load(Ordering::Relaxed);
        let rbudget = self.retry_budget_exhausted.load(Ordering::Relaxed);
        let berr = self.backend_errors.load(Ordering::Relaxed);
        let reloads = self.config_reloads.load(Ordering::Relaxed);
        let access_log_dropped = self
            .access_log_dropped
            .lock()
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed));
        let active_conns = self.active_connections.0.load(Ordering::Relaxed);
        let sum_sec = lat_sum_us as f64 / 1_000_000.0;

        out.push_str("# HELP axle_uptime_seconds Gateway process uptime in seconds.\n");
        out.push_str("# TYPE axle_uptime_seconds gauge\n");
        let _ = writeln!(out, "axle_uptime_seconds {}", self.uptime_secs());

        out.push_str("# HELP axle_config_reloads_total Total successful hot config reloads.\n");
        out.push_str("# TYPE axle_config_reloads_total counter\n");
        let _ = writeln!(out, "axle_config_reloads_total {reloads}");

        if let Some(dropped) = access_log_dropped {
            out.push_str("# HELP axle_access_log_dropped_total Total access log lines dropped due to full channel or I/O errors.\n");
            out.push_str("# TYPE axle_access_log_dropped_total counter\n");
            let _ = writeln!(out, "axle_access_log_dropped_total {dropped}");
        }

        out.push_str("# HELP axle_http_requests_total Total HTTP requests processed.\n");
        out.push_str("# TYPE axle_http_requests_total counter\n");
        let _ = writeln!(out, "axle_http_requests_total {total}");

        out.push_str("# HELP axle_http_in_flight_requests Current in-flight HTTP requests.\n");
        out.push_str("# TYPE axle_http_in_flight_requests gauge\n");
        let _ = writeln!(out, "axle_http_in_flight_requests {in_flight}");

        out.push_str("# HELP axle_active_connections Current active client TCP connections.\n");
        out.push_str("# TYPE axle_active_connections gauge\n");
        let _ = writeln!(out, "axle_active_connections {active_conns}");

        out.push_str("# HELP axle_http_responses_total HTTP responses grouped by status class.\n");
        out.push_str("# TYPE axle_http_responses_total counter\n");
        let _ = writeln!(out, "axle_http_responses_total{{class=\"1xx\"}} {s1}");
        let _ = writeln!(out, "axle_http_responses_total{{class=\"2xx\"}} {s2}");
        let _ = writeln!(out, "axle_http_responses_total{{class=\"3xx\"}} {s3}");
        let _ = writeln!(out, "axle_http_responses_total{{class=\"4xx\"}} {s4}");
        let _ = writeln!(out, "axle_http_responses_total{{class=\"5xx\"}} {s5}");

        out.push_str("# HELP axle_rate_limited_total Requests rejected by rate limiter.\n");
        out.push_str("# TYPE axle_rate_limited_total counter\n");
        let _ = writeln!(out, "axle_rate_limited_total {rl}");

        out.push_str("# HELP axle_rate_limit_overflow_total Partitioned rate-limit requests routed to the shared overflow bucket due to table saturation.\n");
        out.push_str("# TYPE axle_rate_limit_overflow_total counter\n");
        let _ = writeln!(out, "axle_rate_limit_overflow_total {rl_ov}");

        out.push_str("# HELP axle_auth_rejected_total Requests rejected by auth middleware.\n");
        out.push_str("# TYPE axle_auth_rejected_total counter\n");
        let _ = writeln!(out, "axle_auth_rejected_total {auth}");

        out.push_str("# HELP axle_circuit_open_total Backend calls short-circuited by open circuit breaker.\n");
        out.push_str("# TYPE axle_circuit_open_total counter\n");
        let _ = writeln!(out, "axle_circuit_open_total {cb}");

        out.push_str("# HELP axle_cache_requests_total In-memory response cache lookups.\n");
        out.push_str("# TYPE axle_cache_requests_total counter\n");
        let _ = writeln!(out, "axle_cache_requests_total{{result=\"hit\"}} {ch}");
        let _ = writeln!(out, "axle_cache_requests_total{{result=\"miss\"}} {cm}");
        let _ = writeln!(out, "axle_cache_requests_total{{result=\"stale\"}} {cs}");

        out.push_str(
            "# HELP axle_cache_coalesced_total Cache miss requests coalesced and served from an in-flight leader.\n",
        );
        out.push_str("# TYPE axle_cache_coalesced_total counter\n");
        let _ = writeln!(out, "axle_cache_coalesced_total {cc}");

        out.push_str("# HELP axle_backend_requests_total Total upstream backend calls.\n");
        out.push_str("# TYPE axle_backend_requests_total counter\n");
        let _ = writeln!(out, "axle_backend_requests_total {breq}");

        out.push_str("# HELP axle_backend_retries_total Total upstream retry attempts.\n");
        out.push_str("# TYPE axle_backend_retries_total counter\n");
        let _ = writeln!(out, "axle_backend_retries_total {bretry}");

        out.push_str(
            "# HELP axle_retry_budget_exhausted_total Upstream retries skipped due to exhausted retry budget.\n",
        );
        out.push_str("# TYPE axle_retry_budget_exhausted_total counter\n");
        let _ = writeln!(out, "axle_retry_budget_exhausted_total {rbudget}");

        out.push_str("# HELP axle_backend_errors_total Total upstream backend errors.\n");
        out.push_str("# TYPE axle_backend_errors_total counter\n");
        let _ = writeln!(out, "axle_backend_errors_total {berr}");

        let l4_tcp_total = self.l4_tcp_connections_total.0.load(Ordering::Relaxed);
        let l4_tcp_active = self.l4_tcp_active_connections.0.load(Ordering::Relaxed);
        let l4_udp_active = self.l4_udp_active_sessions.0.load(Ordering::Relaxed);
        let l4_udp_seen = self.l4_udp_sessions_seen.load(Ordering::Relaxed);
        let l4_tcp_err = self.l4_tcp_errors_total.load(Ordering::Relaxed);
        let l4_udp_err = self.l4_udp_errors_total.load(Ordering::Relaxed);
        if l4_tcp_total > 0
            || l4_tcp_active > 0
            || l4_udp_active > 0
            || l4_udp_seen
            || l4_tcp_err > 0
            || l4_udp_err > 0
        {
            out.push_str("# HELP axle_l4_connections_total Total L4 proxy connections accepted.\n");
            out.push_str("# TYPE axle_l4_connections_total counter\n");
            let _ = writeln!(
                out,
                "axle_l4_connections_total{{protocol=\"tcp\"}} {l4_tcp_total}"
            );
            out.push_str(
                "# HELP axle_l4_active_connections Current active L4 proxy connections.\n",
            );
            out.push_str("# TYPE axle_l4_active_connections gauge\n");
            let _ = writeln!(
                out,
                "axle_l4_active_connections{{protocol=\"tcp\"}} {l4_tcp_active}"
            );
            out.push_str(
                "# HELP axle_l4_udp_sessions_active Current active L4 UDP proxy sessions.\n",
            );
            out.push_str("# TYPE axle_l4_udp_sessions_active gauge\n");
            let _ = writeln!(out, "axle_l4_udp_sessions_active {l4_udp_active}");
            out.push_str("# HELP axle_l4_errors_total Total L4 proxy connection, forwarding, or cap errors.\n");
            out.push_str("# TYPE axle_l4_errors_total counter\n");
            let _ = writeln!(out, "axle_l4_errors_total{{protocol=\"tcp\"}} {l4_tcp_err}");
            let _ = writeln!(out, "axle_l4_errors_total{{protocol=\"udp\"}} {l4_udp_err}");
        }

        let tls_ok = self.tls_handshakes_ok.0.load(Ordering::Relaxed);
        let tls_err = self.tls_handshakes_err.load(Ordering::Relaxed);
        let tls_rej = self.tls_policy_rejections.load(Ordering::Relaxed);
        if tls_ok > 0 || tls_err > 0 || tls_rej > 0 {
            out.push_str(
                "# HELP axle_tls_handshakes_total Completed and failed TLS/QUIC handshakes.\n",
            );
            out.push_str("# TYPE axle_tls_handshakes_total counter\n");
            let _ = writeln!(out, "axle_tls_handshakes_total{{result=\"ok\"}} {tls_ok}");
            let _ = writeln!(
                out,
                "axle_tls_handshakes_total{{result=\"error\"}} {tls_err}"
            );
            out.push_str("# HELP axle_tls_policy_rejections_total Requests rejected with 421 due to stale mTLS policy or SNI/Host mismatch.\n");
            out.push_str("# TYPE axle_tls_policy_rejections_total counter\n");
            let _ = writeln!(out, "axle_tls_policy_rejections_total {tls_rej}");
        }

        if let Some(ctrl_kind) = self.controller_kind.0.get().copied() {
            let rec_ok = self.controller_reconciles_ok.0.load(Ordering::Relaxed);
            let rec_err = self.controller_reconciles_err.load(Ordering::Relaxed);
            let last_sync = self.controller_last_sync_unix.load(Ordering::Relaxed);
            out.push_str("# HELP axle_controller_reconciles_total Control-plane reconciliation cycles by outcome.\n");
            out.push_str("# TYPE axle_controller_reconciles_total counter\n");
            let _ = writeln!(
                out,
                "axle_controller_reconciles_total{{controller=\"{ctrl_kind}\",result=\"ok\"}} {rec_ok}"
            );
            let _ = writeln!(
                out,
                "axle_controller_reconciles_total{{controller=\"{ctrl_kind}\",result=\"error\"}} {rec_err}"
            );
            out.push_str("# HELP axle_controller_last_sync_timestamp_seconds Unix timestamp of the last successful control-plane sync.\n");
            out.push_str("# TYPE axle_controller_last_sync_timestamp_seconds gauge\n");
            let _ = writeln!(
                out,
                "axle_controller_last_sync_timestamp_seconds{{controller=\"{ctrl_kind}\"}} {last_sync}"
            );
        }

        out.push_str(
            "# HELP axle_request_duration_seconds End-to-end request latency histogram.\n",
        );
        out.push_str("# TYPE axle_request_duration_seconds histogram\n");
        write_prometheus_histogram(
            &mut out,
            "axle_request_duration_seconds",
            None,
            &self.bounds_secs,
            &buckets,
            sum_sec,
        );

        // Per-endpoint counters, legacy cumulative sum, and proper per-endpoint histograms
        if !self.per_endpoint.is_empty() {
            out.push_str(
                "# HELP axle_endpoint_requests_total Per-endpoint HTTP requests by status class.\n",
            );
            out.push_str("# TYPE axle_endpoint_requests_total counter\n");
            let mut entries: Vec<(String, Arc<EndpointMetrics>)> =
                Vec::with_capacity(self.per_endpoint.len());
            self.per_endpoint
                .for_each(|k, v| entries.push((k.clone(), Arc::clone(v))));
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            let mut ep_snapshots = Vec::with_capacity(entries.len());
            const CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];

            for (ep_key, em) in &entries {
                let escaped = escape_prom_label(ep_key);
                let (ep_statuses, lat_us, ep_buckets) = em.totals();
                for (cls, count) in CLASSES.iter().zip(ep_statuses) {
                    if count > 0 {
                        let _ = writeln!(
                            out,
                            "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"{cls}\"}} {count}"
                        );
                    }
                }
                ep_snapshots.push((escaped, lat_us as f64 / 1_000_000.0, ep_buckets));
            }

            out.push_str("# HELP axle_endpoint_duration_seconds_sum Per-endpoint cumulative latency in seconds.\n");
            out.push_str("# TYPE axle_endpoint_duration_seconds_sum counter\n");
            for (escaped, sec, _) in &ep_snapshots {
                let _ = writeln!(
                    out,
                    "axle_endpoint_duration_seconds_sum{{endpoint=\"{escaped}\"}} {sec:.6}"
                );
            }

            out.push_str(
                "# HELP axle_endpoint_request_duration_seconds Per-endpoint gateway request latency histogram.\n",
            );
            out.push_str("# TYPE axle_endpoint_request_duration_seconds histogram\n");
            for (escaped, sec, ep_buckets) in &ep_snapshots {
                let lbl = format!("endpoint=\"{escaped}\"");
                write_prometheus_histogram(
                    &mut out,
                    "axle_endpoint_request_duration_seconds",
                    Some(&lbl),
                    &self.bounds_secs,
                    ep_buckets,
                    *sec,
                );
            }
        }

        // Per-endpoint+backend upstream call duration histograms
        if !self.per_backend.is_empty() {
            out.push_str(
                "# HELP axle_backend_request_duration_seconds Per-endpoint and per-backend upstream call latency histogram.\n",
            );
            out.push_str("# TYPE axle_backend_request_duration_seconds histogram\n");
            let mut entries: Vec<((String, BackendSlot), Arc<BackendMetrics>)> =
                Vec::with_capacity(self.per_backend.len());
            self.per_backend
                .for_each(|k, v| entries.push((k.clone(), Arc::clone(v))));
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            for ((ep_key, slot), bm) in &entries {
                let escaped = escape_prom_label(ep_key);
                let b_label = slot.prom_label();
                let (sum_us, b_buckets) = bm.snapshot();
                let sec = sum_us as f64 / 1_000_000.0;
                let lbl = format!("endpoint=\"{escaped}\",backend=\"{b_label}\"");
                write_prometheus_histogram(
                    &mut out,
                    "axle_backend_request_duration_seconds",
                    Some(&lbl),
                    &self.bounds_secs,
                    &b_buckets,
                    sec,
                );
            }
        }

        out
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "pangolin")]
const MAX_TRAEFIK_ENTRYPOINT_SERIES: usize = 512;
#[cfg(feature = "pangolin")]
const MAX_TRAEFIK_ROUTER_SERIES: usize = 4_096;
#[cfg(feature = "pangolin")]
const MAX_TRAEFIK_SERVICE_SERIES: usize = 2_048;
#[cfg(feature = "pangolin")]
const MAX_TRAEFIK_OPEN_CONN_SERIES: usize = 64;

#[cfg(feature = "pangolin")]
#[inline]
fn normalize_traefik_method(method: &http::Method) -> &'static str {
    match *method {
        http::Method::GET => "GET",
        http::Method::HEAD => "HEAD",
        http::Method::POST => "POST",
        http::Method::PUT => "PUT",
        http::Method::DELETE => "DELETE",
        http::Method::PATCH => "PATCH",
        http::Method::OPTIONS => "OPTIONS",
        http::Method::CONNECT => "CONNECT",
        http::Method::TRACE => "TRACE",
        _ => "OTHER",
    }
}

#[cfg(feature = "pangolin")]
#[derive(Clone, PartialEq, Eq, Hash)]
struct TraefikEntrypointKey {
    code: u16,
    is_tls: bool,
    method: &'static str,
    protocol: &'static str,
}

#[cfg(feature = "pangolin")]
#[derive(Clone, PartialEq, Eq, Hash)]
struct TraefikRouterKey {
    code: u16,
    method: &'static str,
    protocol: &'static str,
    router: Arc<str>,
    service: Arc<str>,
}

#[cfg(feature = "pangolin")]
#[derive(Clone, PartialEq, Eq, Hash)]
struct TraefikServiceKey {
    code: u16,
    method: &'static str,
    protocol: &'static str,
    service: Arc<str>,
}

/// Combined per-router request counter + latency histogram stored under a single `ShardedMap`
/// entry so each Pangolin request performs 1 shard lookup instead of 2 and keeps all updates
/// strictly cache-line-sharded (zero cross-core atomic contention).
#[cfg(feature = "pangolin")]
struct TraefikRouterStats {
    duration: BackendMetrics,
}

#[cfg(feature = "pangolin")]
impl TraefikRouterStats {
    fn new(bounds_us: Arc<[u64]>) -> Self {
        Self {
            duration: BackendMetrics::new(bounds_us),
        }
    }

    #[inline]
    fn record(&self, elapsed_us: u64) {
        self.duration.record(elapsed_us);
    }
}

/// Cardinality-bounded, lock-free Traefik v3 compatible Prometheus metrics collector.
#[cfg(feature = "pangolin")]
pub struct TraefikMetrics {
    http_entrypoint: String,
    https_entrypoint: String,
    bounds_secs: Arc<[f64]>,
    bounds_us: Arc<[u64]>,
    entrypoint_requests: FastShardedMap<TraefikEntrypointKey, AtomicU64>,
    router_stats: FastShardedMap<TraefikRouterKey, Arc<TraefikRouterStats>>,
    service_requests: FastShardedMap<TraefikServiceKey, AtomicU64>,
    open_connections: FastShardedMap<(bool, &'static str), AtomicI64>,
    config_reloads_total: AtomicU64,
    config_last_reload_success: AtomicU64,
    overflow_dropped: AtomicU64,
    overflow_warn: crate::util::LogThrottle,
}

#[cfg(feature = "pangolin")]
impl TraefikMetrics {
    pub fn new(
        http_entrypoint: String,
        https_entrypoint: String,
        bounds_secs: Arc<[f64]>,
        bounds_us: Arc<[u64]>,
    ) -> Self {
        let open_connections = FastShardedMap::with_capacity(8);
        open_connections.insert((false, "tcp"), AtomicI64::new(0));
        open_connections.insert((true, "tcp"), AtomicI64::new(0));
        Self {
            http_entrypoint,
            https_entrypoint,
            bounds_secs,
            bounds_us,
            entrypoint_requests: FastShardedMap::with_capacity(64),
            router_stats: FastShardedMap::with_capacity(128),
            service_requests: FastShardedMap::with_capacity(64),
            open_connections,
            config_reloads_total: AtomicU64::new(0),
            config_last_reload_success: AtomicU64::new(0),
            overflow_dropped: AtomicU64::new(0),
            overflow_warn: crate::util::LogThrottle::new(60),
        }
    }

    #[cold]
    #[inline(never)]
    fn record_series_overflow(&self, table: &'static str, cap: usize) {
        self.overflow_dropped.fetch_add(1, Ordering::Relaxed);
        if let Some(suppressed) = self.overflow_warn.should_log() {
            tracing::warn!(
                table,
                cap,
                suppressed,
                "Traefik metrics cardinality cap reached; dropping new label series"
            );
        }
    }

    #[inline]
    fn entrypoint_name(&self, is_tls: bool) -> &str {
        if is_tls {
            &self.https_entrypoint
        } else {
            &self.http_entrypoint
        }
    }

    #[inline]
    pub fn record_request(
        &self,
        is_tls: bool,
        status: u16,
        method: &http::Method,
        elapsed_us: u64,
        router: Option<&Arc<str>>,
        service: Option<&Arc<str>>,
    ) {
        let norm_method = normalize_traefik_method(method);
        let protocol = "http";

        let ep_key = TraefikEntrypointKey {
            code: status,
            is_tls,
            method: norm_method,
            protocol,
        };
        if let Some(c) = self.entrypoint_requests.get(&ep_key) {
            c.fetch_add(1, Ordering::Relaxed);
        } else if self.entrypoint_requests.len() < MAX_TRAEFIK_ENTRYPOINT_SERIES {
            self.entrypoint_requests.or_insert_with_and(
                ep_key,
                || AtomicU64::new(0),
                |c| {
                    c.fetch_add(1, Ordering::Relaxed);
                },
            );
        } else {
            self.record_series_overflow("entrypoint_requests", MAX_TRAEFIK_ENTRYPOINT_SERIES);
        }

        if let Some(r_lbl) = router.filter(|r| !r.is_empty()) {
            let s_lbl = service.cloned().unwrap_or_else(|| Arc::from(""));
            let r_key = TraefikRouterKey {
                code: status,
                method: norm_method,
                protocol,
                router: Arc::clone(r_lbl),
                service: Arc::clone(&s_lbl),
            };
            if let Some(stats) = self.router_stats.get(&r_key) {
                stats.record(elapsed_us);
            } else if self.router_stats.len() < MAX_TRAEFIK_ROUTER_SERIES {
                let bounds_us = Arc::clone(&self.bounds_us);
                self.router_stats.or_insert_with_and(
                    r_key,
                    || Arc::new(TraefikRouterStats::new(bounds_us)),
                    |stats| stats.record(elapsed_us),
                );
            } else {
                self.record_series_overflow("router_stats", MAX_TRAEFIK_ROUTER_SERIES);
            }

            if !s_lbl.is_empty() {
                let s_key = TraefikServiceKey {
                    code: status,
                    method: norm_method,
                    protocol,
                    service: s_lbl,
                };
                if let Some(c) = self.service_requests.get(&s_key) {
                    c.fetch_add(1, Ordering::Relaxed);
                } else if self.service_requests.len() < MAX_TRAEFIK_SERVICE_SERIES {
                    self.service_requests.or_insert_with_and(
                        s_key,
                        || AtomicU64::new(0),
                        |c| {
                            c.fetch_add(1, Ordering::Relaxed);
                        },
                    );
                } else {
                    self.record_series_overflow("service_requests", MAX_TRAEFIK_SERVICE_SERIES);
                }
            }
        }
    }

    #[inline]
    pub fn inc_open_connection(&self, is_tls: bool, protocol: &'static str) {
        let key = (is_tls, protocol);
        if let Some(g) = self.open_connections.get(&key) {
            g.fetch_add(1, Ordering::Relaxed);
        } else if self.open_connections.len() < MAX_TRAEFIK_OPEN_CONN_SERIES {
            self.open_connections.or_insert_with_and(
                key,
                || AtomicI64::new(0),
                |g| {
                    g.fetch_add(1, Ordering::Relaxed);
                },
            );
        } else {
            self.record_series_overflow("open_connections", MAX_TRAEFIK_OPEN_CONN_SERIES);
        }
    }

    #[inline]
    pub fn dec_open_connection(&self, is_tls: bool, protocol: &'static str) {
        let key = (is_tls, protocol);
        if let Some(g) = self.open_connections.get(&key) {
            g.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn record_config_reload(&self) {
        self.config_reloads_total.fetch_add(1, Ordering::Relaxed);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.config_last_reload_success
            .store(now_secs, Ordering::Relaxed);
    }

    /// Prune router and service series removed (or re-pointed to a different service) during a
    /// live Pangolin config reload.
    pub fn prune_unused(
        &self,
        active_routers: &HashSet<String>,
        active_services: &HashSet<String>,
    ) {
        let keep_router = |k: &TraefikRouterKey| {
            active_routers.contains(k.router.as_ref())
                && (k.service.is_empty() || active_services.contains(k.service.as_ref()))
        };
        self.router_stats.retain(|k, _| keep_router(k));
        self.service_requests
            .retain(|k, _| active_services.contains(k.service.as_ref()));
    }

    pub fn append_prometheus(&self, out: &mut String, certs: &[(String, Vec<String>, u64)]) {
        use std::collections::BTreeMap;

        // 1. traefik_entrypoint_requests_total
        let mut ep_agg: BTreeMap<(u16, String, &'static str, &'static str), u64> = BTreeMap::new();
        self.entrypoint_requests.for_each(|k, v| {
            let count = v.load(Ordering::Relaxed);
            if count > 0 {
                let ep_name = self.entrypoint_name(k.is_tls).to_string();
                *ep_agg
                    .entry((k.code, ep_name, k.method, k.protocol))
                    .or_insert(0) += count;
            }
        });
        if !ep_agg.is_empty() {
            out.push_str("# HELP traefik_entrypoint_requests_total How many HTTP requests processed on an entrypoint, partitioned by status code, protocol, and method.\n");
            out.push_str("# TYPE traefik_entrypoint_requests_total counter\n");
            for ((code, ep, method, proto), count) in ep_agg {
                let ep_esc = escape_prom_label(&ep);
                let _ = writeln!(
                    out,
                    "traefik_entrypoint_requests_total{{code=\"{code}\",entrypoint=\"{ep_esc}\",method=\"{method}\",protocol=\"{proto}\"}} {count}"
                );
            }
        }

        // 2. traefik_router_requests_total & single consistent snapshot for duration histogram
        struct RouterStatEntry {
            code: u16,
            method: &'static str,
            proto: &'static str,
            router: String,
            service: String,
            count: u64,
            sum_us: u64,
            buckets: Vec<u64>,
        }
        let mut router_entries: Vec<RouterStatEntry> = Vec::new();
        self.router_stats.for_each(|k, v| {
            let (sum_us, buckets) = v.duration.snapshot();
            let count: u64 = buckets.iter().sum();
            router_entries.push(RouterStatEntry {
                code: k.code,
                method: k.method,
                proto: k.protocol,
                router: k.router.to_string(),
                service: k.service.to_string(),
                count,
                sum_us,
                buckets,
            });
        });
        router_entries.sort_by(|a, b| {
            (&a.code, &a.method, &a.proto, &a.router, &a.service)
                .cmp(&(&b.code, &b.method, &b.proto, &b.router, &b.service))
        });
        if router_entries.iter().any(|e| e.count > 0) {
            out.push_str("# HELP traefik_router_requests_total How many HTTP requests are processed on a router, partitioned by service, status code, protocol, and method.\n");
            out.push_str("# TYPE traefik_router_requests_total counter\n");
            for entry in &router_entries {
                if entry.count == 0 {
                    continue;
                }
                let r_esc = escape_prom_label(&entry.router);
                let s_esc = escape_prom_label(&entry.service);
                let _ = writeln!(
                    out,
                    "traefik_router_requests_total{{code=\"{}\",method=\"{}\",protocol=\"{}\",router=\"{r_esc}\",service=\"{s_esc}\"}} {}",
                    entry.code, entry.method, entry.proto, entry.count
                );
            }
        }

        // 3. traefik_service_requests_total
        let mut svc_entries: Vec<(u16, &'static str, &'static str, String, u64)> = Vec::new();
        self.service_requests.for_each(|k, v| {
            let count = v.load(Ordering::Relaxed);
            if count > 0 {
                svc_entries.push((k.code, k.method, k.protocol, k.service.to_string(), count));
            }
        });
        if !svc_entries.is_empty() {
            svc_entries.sort();
            out.push_str("# HELP traefik_service_requests_total How many HTTP requests processed on a service, partitioned by status code, protocol, and method.\n");
            out.push_str("# TYPE traefik_service_requests_total counter\n");
            for (code, method, proto, service, count) in svc_entries {
                let s_esc = escape_prom_label(&service);
                let _ = writeln!(
                    out,
                    "traefik_service_requests_total{{code=\"{code}\",method=\"{method}\",protocol=\"{proto}\",service=\"{s_esc}\"}} {count}"
                );
            }
        }

        // 4. traefik_router_request_duration_seconds
        if !router_entries.is_empty() {
            out.push_str("# HELP traefik_router_request_duration_seconds How long it took to process the request on a router, partitioned by service, status code, protocol, and method.\n");
            out.push_str("# TYPE traefik_router_request_duration_seconds histogram\n");
            for entry in router_entries {
                let sum_sec = entry.sum_us as f64 / 1_000_000.0;
                let r_esc = escape_prom_label(&entry.router);
                let s_esc = escape_prom_label(&entry.service);
                let lbl = format!(
                    "code=\"{}\",method=\"{}\",protocol=\"{}\",router=\"{r_esc}\",service=\"{s_esc}\"",
                    entry.code, entry.method, entry.proto
                );
                write_prometheus_histogram(
                    out,
                    "traefik_router_request_duration_seconds",
                    Some(&lbl),
                    &self.bounds_secs,
                    &entry.buckets,
                    sum_sec,
                );
            }
        }

        // 5. traefik_open_connections
        let mut conn_agg: BTreeMap<(String, &'static str), i64> = BTreeMap::new();
        self.open_connections.for_each(|(is_tls, proto), v| {
            let ep_name = self.entrypoint_name(*is_tls).to_string();
            *conn_agg.entry((ep_name, *proto)).or_insert(0) += v.load(Ordering::Relaxed);
        });
        out.push_str("# HELP traefik_open_connections How many open connections exist, by entryPoint and protocol.\n");
        out.push_str("# TYPE traefik_open_connections gauge\n");
        for ((ep, proto), count) in conn_agg {
            let ep_esc = escape_prom_label(&ep);
            let clamped = count.max(0);
            let _ = writeln!(
                out,
                "traefik_open_connections{{entrypoint=\"{ep_esc}\",protocol=\"{proto}\"}} {clamped}"
            );
        }

        // 6. traefik_config_reloads_total
        let reloads = self.config_reloads_total.load(Ordering::Relaxed);
        out.push_str("# HELP traefik_config_reloads_total Config reloads.\n");
        out.push_str("# TYPE traefik_config_reloads_total counter\n");
        let _ = writeln!(out, "traefik_config_reloads_total {reloads}");

        // 7. traefik_config_last_reload_success
        let last_reload = self.config_last_reload_success.load(Ordering::Relaxed);
        out.push_str("# HELP traefik_config_last_reload_success Last config reload success.\n");
        out.push_str("# TYPE traefik_config_last_reload_success gauge\n");
        let _ = writeln!(out, "traefik_config_last_reload_success {last_reload}");

        // 8. traefik_tls_certs_not_after
        if !certs.is_empty() {
            out.push_str(
                "# HELP traefik_tls_certs_not_after Timestamp of expiration of a certificate.\n",
            );
            out.push_str("# TYPE traefik_tls_certs_not_after gauge\n");
            for (cn, sans, not_after) in certs {
                let cn_esc = escape_prom_label(cn);
                let sans_esc = escape_prom_label(&sans.join(","));
                let _ = writeln!(
                    out,
                    "traefik_tls_certs_not_after{{cn=\"{cn_esc}\",sans=\"{sans_esc}\"}} {not_after}"
                );
            }
        }

        // 9. axle_traefik_metrics_overflow_total
        let overflow = self.overflow_dropped.load(Ordering::Relaxed);
        out.push_str("# HELP axle_traefik_metrics_overflow_total Traefik metric updates dropped due to series cardinality caps.\n");
        out.push_str("# TYPE axle_traefik_metrics_overflow_total counter\n");
        let _ = writeln!(out, "axle_traefik_metrics_overflow_total {overflow}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_custom_bucket_endpoint_and_backend_histograms() {
        let m = Metrics::with_latency_buckets(&[0.01, 0.1]);
        let ep = m.register_endpoint("GET", "/v1/items");
        let b0 = m.register_backend("GET", "/v1/items", 0);

        // 5ms (<= 0.01) and 50ms (<= 0.1)
        m.record_response(200, 5_000, Some(&ep));
        m.record_response(200, 50_000, Some(&ep));
        // 150ms (> 0.1 -> +Inf only)
        b0.record(150_000);

        let prom = m.render_prometheus();
        assert!(prom.contains("axle_request_duration_seconds_bucket{le=\"0.01\"} 1\n"));
        assert!(prom.contains("axle_request_duration_seconds_bucket{le=\"0.1\"} 2\n"));
        assert!(prom.contains("axle_request_duration_seconds_bucket{le=\"+Inf\"} 2\n"));
        assert!(prom.contains(
            "axle_endpoint_request_duration_seconds_bucket{endpoint=\"GET /v1/items\",le=\"0.01\"} 1\n"
        ));
        assert!(prom.contains(
            "axle_endpoint_request_duration_seconds_bucket{endpoint=\"GET /v1/items\",le=\"0.1\"} 2\n"
        ));
        assert!(prom.contains(
            "axle_endpoint_request_duration_seconds_count{endpoint=\"GET /v1/items\"} 2\n"
        ));
        assert!(prom
            .contains("axle_endpoint_duration_seconds_sum{endpoint=\"GET /v1/items\"} 0.055000\n"));
        assert!(prom.contains(
            "axle_backend_request_duration_seconds_bucket{endpoint=\"GET /v1/items\",backend=\"0\",le=\"0.1\"} 0\n"
        ));
        assert!(prom.contains(
            "axle_backend_request_duration_seconds_bucket{endpoint=\"GET /v1/items\",backend=\"0\",le=\"+Inf\"} 1\n"
        ));
        assert!(prom.contains(
            "axle_backend_request_duration_seconds_count{endpoint=\"GET /v1/items\",backend=\"0\"} 1\n"
        ));
    }

    #[test]
    fn renders_cluster_metrics_only_when_appended() {
        let m = Metrics::with_latency_buckets(&[0.01, 0.1]);
        m.set_cluster_redis_up(true);
        m.inc_cluster_redis_error("get");
        m.observe_cluster_redis_latency(Duration::from_millis(5));
        m.inc_cluster_fallback("rate_limit");
        m.inc_cache_hit_l2();
        m.inc_cluster_event_dropped();

        let base = m.render_prometheus();
        assert!(!base.contains("axle_cluster_"));
        assert!(!base.contains("axle_cache_l2_hits_total"));

        let mut with_cluster = base;
        m.append_cluster_prometheus(&mut with_cluster);
        assert!(with_cluster.contains("axle_cluster_redis_up 1\n"));
        assert!(with_cluster.contains("axle_cluster_redis_errors_total{op=\"get\"} 1\n"));
        assert!(with_cluster.contains("axle_cluster_redis_latency_seconds_bucket{le=\"0.01\"} 1\n"));
        assert!(with_cluster.contains("axle_cluster_redis_latency_seconds_count 1\n"));
        assert!(with_cluster.contains("axle_cluster_fallback_total{component=\"rate_limit\"} 1\n"));
        assert!(with_cluster.contains("axle_cache_l2_hits_total 1\n"));
        assert!(with_cluster.contains("axle_cluster_events_dropped_total 1\n"));
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn renders_and_prunes_traefik_prometheus_metrics() {
        let m = Metrics::with_latency_buckets(&[0.01, 0.1]);
        assert!(!m.has_traefik_metrics());
        m.enable_traefik_metrics("web".to_string(), "websecure".to_string());
        assert!(m.has_traefik_metrics());

        let r1: Arc<str> = Arc::from("r1@http");
        let s1: Arc<str> = Arc::from("s1@http");
        let r2: Arc<str> = Arc::from("r2@http");
        let s2: Arc<str> = Arc::from("s2@http");

        m.inc_traefik_open_connection(false, "tcp");
        m.inc_traefik_open_connection(true, "tcp");
        m.record_traefik_request(false, 200, &http::Method::GET, 5_000, Some(&r1), Some(&s1));
        m.record_traefik_request(true, 404, &http::Method::POST, 50_000, Some(&r2), Some(&s2));
        m.record_traefik_config_reload();

        let certs = vec![(
            "app.example.com".to_string(),
            vec!["app.example.com".to_string(), "www.example.com".to_string()],
            1_900_000_000u64,
        )];
        let mut out = String::new();
        m.append_traefik_prometheus(&mut out, &certs);

        assert!(out.contains(
            "traefik_entrypoint_requests_total{code=\"200\",entrypoint=\"web\",method=\"GET\",protocol=\"http\"} 1\n"
        ));
        assert!(out.contains(
            "traefik_router_requests_total{code=\"200\",method=\"GET\",protocol=\"http\",router=\"r1@http\",service=\"s1@http\"} 1\n"
        ));
        assert!(out.contains(
            "traefik_service_requests_total{code=\"200\",method=\"GET\",protocol=\"http\",service=\"s1@http\"} 1\n"
        ));
        assert!(out.contains(
            "traefik_router_request_duration_seconds_bucket{code=\"200\",method=\"GET\",protocol=\"http\",router=\"r1@http\",service=\"s1@http\",le=\"0.01\"} 1\n"
        ));
        assert!(out.contains("traefik_open_connections{entrypoint=\"web\",protocol=\"tcp\"} 1\n"));
        assert!(out.contains("traefik_config_reloads_total 1\n"));
        assert!(out.contains("traefik_config_last_reload_success "));
        assert!(out.contains(
            "traefik_tls_certs_not_after{cn=\"app.example.com\",sans=\"app.example.com,www.example.com\"} 1900000000\n"
        ));

        // Prune removed router r2 / service s2
        let active_r: HashSet<String> = ["r1@http".to_string()].into_iter().collect();
        let active_s: HashSet<String> = ["s1@http".to_string()].into_iter().collect();
        m.prune_traefik_unused(&active_r, &active_s);
        m.dec_traefik_open_connection(false, "tcp");

        let mut after = String::new();
        m.append_traefik_prometheus(&mut after, &[]);
        assert!(after.contains("router=\"r1@http\""));
        assert!(!after.contains("router=\"r2@http\""));
        assert!(!after.contains("service=\"s2@http\""));
        assert!(after.contains("traefik_open_connections{entrypoint=\"web\",protocol=\"tcp\"} 0\n"));

        // Re-pointing r1@http from s1@http to s3@http must prune stale (r1@http, s1@http) series
        let active_s_repointed: HashSet<String> = ["s3@http".to_string()].into_iter().collect();
        m.prune_traefik_unused(&active_r, &active_s_repointed);
        let mut after_repoint = String::new();
        m.append_traefik_prometheus(&mut after_repoint, &[]);
        assert!(
            !after_repoint.contains("router=\"r1@http\",service=\"s1@http\""),
            "stale (router, old_service) series must be pruned: {after_repoint}"
        );
        assert!(after_repoint.contains("axle_traefik_metrics_overflow_total 0\n"));
    }

    #[test]
    fn renders_l4_tls_and_controller_observability_metrics() {
        let m = Metrics::new();
        // Clean by default when no L4/TLS/controller activity occurred
        let empty = m.render_prometheus();
        assert!(!empty.contains("axle_l4_connections_total"));
        assert!(!empty.contains("axle_tls_handshakes_total"));
        assert!(!empty.contains("axle_controller_reconciles_total"));

        m.record_l4_tcp_connect();
        m.record_l4_tcp_connect();
        m.record_l4_tcp_disconnect();
        m.record_l4_tcp_error();
        m.inc_l4_udp_session();
        m.record_l4_udp_error();
        m.record_tls_handshake(true);
        m.record_tls_handshake(false);
        m.record_tls_policy_rejection();
        m.record_controller_reconcile("k8s", true);
        m.record_controller_reconcile("k8s", false);

        let prom = m.render_prometheus();
        assert!(prom.contains("axle_l4_connections_total{protocol=\"tcp\"} 2\n"));
        assert!(prom.contains("axle_l4_active_connections{protocol=\"tcp\"} 1\n"));
        assert!(prom.contains("axle_l4_udp_sessions_active 1\n"));
        assert!(prom.contains("axle_l4_errors_total{protocol=\"tcp\"} 1\n"));
        assert!(prom.contains("axle_l4_errors_total{protocol=\"udp\"} 1\n"));
        assert!(prom.contains("axle_tls_handshakes_total{result=\"ok\"} 1\n"));
        assert!(prom.contains("axle_tls_handshakes_total{result=\"error\"} 1\n"));
        assert!(prom.contains("axle_tls_policy_rejections_total 1\n"));
        assert!(
            prom.contains("axle_controller_reconciles_total{controller=\"k8s\",result=\"ok\"} 1\n")
        );
        assert!(prom
            .contains("axle_controller_reconciles_total{controller=\"k8s\",result=\"error\"} 1\n"));
        assert!(prom.contains("axle_controller_last_sync_timestamp_seconds{controller=\"k8s\"} "));

        // UDP-only deployment: gauge must continue reporting `0` after the last session closes.
        let m_udp = Metrics::new();
        m_udp.inc_l4_udp_session();
        m_udp.dec_l4_udp_session();
        let udp_prom = m_udp.render_prometheus();
        assert!(udp_prom.contains("axle_l4_udp_sessions_active 0\n"));
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn traefik_metrics_counts_series_cardinality_overflow() {
        let tm = TraefikMetrics::new(
            "web".into(),
            "websecure".into(),
            Arc::from(vec![0.1]),
            Arc::from(vec![100_000]),
        );
        // Saturate open_connections cap (64) via distinct protocol labels
        for i in 0..=MAX_TRAEFIK_OPEN_CONN_SERIES {
            let proto: &'static str = Box::leak(format!("p{i}").into_boxed_str());
            tm.inc_open_connection(false, proto);
        }
        let mut out = String::new();
        tm.append_prometheus(&mut out, &[]);
        assert!(
            out.contains("axle_traefik_metrics_overflow_total 3\n"),
            "expected 3 overflow drops (2 pre-inserted + 65 attempts > 64 cap), got:\n{out}"
        );
    }

    #[test]
    fn backend_slot_labels_and_stable_indices_are_consistent() {
        assert_eq!(BackendSlot::Primary(0).prom_label(), "0");
        assert_eq!(BackendSlot::Primary(2).prom_label(), "2");
        assert_eq!(BackendSlot::Fallback(0).prom_label(), "fallback-0");
        assert_eq!(BackendSlot::Mirror.prom_label(), "mirror");
        assert_eq!(BackendSlot::ExtraMirror(0).prom_label(), "mirror-1");
        assert_eq!(BackendSlot::ExtraMirror(1).prom_label(), "mirror-2");

        let m = Metrics::new();
        m.register_backend_slot("GET /x", BackendSlot::Mirror)
            .record(100);
        m.register_backend_slot("GET /x", BackendSlot::ExtraMirror(0))
            .record(200);
        m.register_backend_slot("GET /x", BackendSlot::Fallback(0))
            .record(300);
        let prom = m.render_prometheus();
        assert!(prom.contains("endpoint=\"GET /x\",backend=\"mirror\""));
        assert!(prom.contains("endpoint=\"GET /x\",backend=\"mirror-1\""));
        assert!(prom.contains("endpoint=\"GET /x\",backend=\"fallback-0\""));
    }
}
