use crate::sharded_map::ShardedMap;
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

#[repr(align(64))]
struct CachePadded<T>(T);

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
struct HistogramShard {
    sum_us: AtomicU64,
    buckets: AlignedBuckets,
}

impl HistogramShard {
    fn new(num_buckets: usize) -> Self {
        Self {
            sum_us: AtomicU64::new(0),
            buckets: AlignedBuckets::new(num_buckets),
        }
    }
}

/// Lock-free, cache-line sharded latency histogram for upstream backend calls.
pub struct BackendMetrics {
    bounds_us: Arc<[u64]>,
    shards: [HistogramShard; NUM_SHARDS],
}

impl BackendMetrics {
    fn new(bounds_us: Arc<[u64]>) -> Self {
        let num_buckets = bounds_us.len() + 1;
        Self {
            bounds_us,
            shards: std::array::from_fn(|_| HistogramShard::new(num_buckets)),
        }
    }

    #[inline]
    pub fn record(&self, elapsed_us: u64) {
        let s = &self.shards[current_shard()];
        s.sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
        let idx = bucket_index_us(&self.bounds_us, elapsed_us);
        s.buckets.inc(idx);
    }

    fn snapshot(&self) -> (u64, Vec<u64>) {
        let num_buckets = self.bounds_us.len() + 1;
        let mut sum_us = 0u64;
        let mut counts = vec![0u64; num_buckets];
        for s in &self.shards {
            sum_us += s.sum_us.load(Ordering::Relaxed);
            for (i, c) in counts.iter_mut().enumerate() {
                *c += s.buckets.load(i);
            }
        }
        (sum_us, counts)
    }
}

#[repr(align(64))]
struct EndpointShard {
    status_1xx: AtomicU64,
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    latency_sum_us: AtomicU64,
    latency_buckets: AlignedBuckets,
}

impl EndpointShard {
    fn new(num_buckets: usize) -> Self {
        Self {
            status_1xx: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            latency_buckets: AlignedBuckets::new(num_buckets),
        }
    }
}

pub struct EndpointMetrics {
    num_buckets: usize,
    shards: [EndpointShard; NUM_SHARDS],
}

impl EndpointMetrics {
    pub fn new_with_buckets(num_bounds: usize) -> Self {
        let num_buckets = num_bounds + 1;
        Self {
            num_buckets,
            shards: std::array::from_fn(|_| EndpointShard::new(num_buckets)),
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
        match status {
            100..=199 => {
                s.status_1xx.fetch_add(1, Ordering::Relaxed);
            }
            200..=299 => {
                s.status_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                s.status_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                s.status_4xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                s.status_5xx.fetch_add(1, Ordering::Relaxed);
            }
        }
        s.latency_sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
        s.latency_buckets.inc(bucket);
    }

    fn totals(&self) -> (u64, u64, u64, u64, u64, u64, Vec<u64>) {
        let (mut s1, mut s2, mut s3, mut s4, mut s5, mut lat) = (0, 0, 0, 0, 0, 0);
        let mut buckets = vec![0u64; self.num_buckets];
        for s in &self.shards {
            s1 += s.status_1xx.load(Ordering::Relaxed);
            s2 += s.status_2xx.load(Ordering::Relaxed);
            s3 += s.status_3xx.load(Ordering::Relaxed);
            s4 += s.status_4xx.load(Ordering::Relaxed);
            s5 += s.status_5xx.load(Ordering::Relaxed);
            lat += s.latency_sum_us.load(Ordering::Relaxed);
            for (i, b) in buckets.iter_mut().enumerate() {
                *b += s.latency_buckets.load(i);
            }
        }
        (s1, s2, s3, s4, s5, lat, buckets)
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
    status_1xx: AtomicU64,
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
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
            status_1xx: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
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
    active_connections: CachePadded<AtomicUsize>,
    draining: AtomicBool,
    ready: AtomicBool,
    per_endpoint: ShardedMap<String, Arc<EndpointMetrics>>,
    per_backend: ShardedMap<(String, usize), Arc<BackendMetrics>>,
    cluster_redis_up: AtomicBool,
    cluster_redis_errors: ShardedMap<&'static str, AtomicU64>,
    cluster_redis_latency: BackendMetrics,
    cluster_fallbacks: ShardedMap<&'static str, AtomicU64>,
    cache_hits_l2: CachePadded<AtomicU64>,
    cluster_events_dropped: CachePadded<AtomicU64>,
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
            active_connections: CachePadded(AtomicUsize::new(0)),
            draining: AtomicBool::new(false),
            ready: AtomicBool::new(true),
            per_endpoint: ShardedMap::with_capacity(64),
            per_backend: ShardedMap::with_capacity(64),
            cluster_redis_up: AtomicBool::new(false),
            cluster_redis_errors: ShardedMap::new(),
            cluster_redis_latency,
            cluster_fallbacks: ShardedMap::new(),
            cache_hits_l2: CachePadded(AtomicU64::new(0)),
            cluster_events_dropped: CachePadded(AtomicU64::new(0)),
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
        self.register_backend_key(&key, backend_idx)
    }

    pub fn register_backend_key(&self, ep_key: &str, backend_idx: usize) -> Arc<BackendMetrics> {
        let key = (ep_key.to_string(), backend_idx);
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
        match status {
            100..=199 => {
                s.status_1xx.fetch_add(1, Ordering::Relaxed);
            }
            200..=299 => {
                s.status_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                s.status_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                s.status_4xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                s.status_5xx.fetch_add(1, Ordering::Relaxed);
            }
        }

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
        active_backends: &HashSet<(String, usize)>,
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
        if let Some(counter) = self.cluster_redis_errors.get(op) {
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.cluster_redis_errors.or_insert_with_and(
            op,
            || AtomicU64::new(0),
            |c| {
                c.fetch_add(1, Ordering::Relaxed);
            },
        );
    }

    #[inline]
    pub fn observe_cluster_redis_latency(&self, d: Duration) {
        let elapsed_us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        self.cluster_redis_latency.record(elapsed_us);
    }

    #[inline]
    pub fn inc_cluster_fallback(&self, component: &'static str) {
        if let Some(counter) = self.cluster_fallbacks.get(component) {
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.cluster_fallbacks.or_insert_with_and(
            component,
            || AtomicU64::new(0),
            |c| {
                c.fetch_add(1, Ordering::Relaxed);
            },
        );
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

        if !self.cluster_redis_errors.is_empty() {
            out.push_str(
                "# HELP axle_cluster_redis_errors_total Total Redis command errors and timeouts by operation.\n",
            );
            out.push_str("# TYPE axle_cluster_redis_errors_total counter\n");
            let mut entries: Vec<(&'static str, u64)> = Vec::new();
            self.cluster_redis_errors
                .for_each(|k, v| entries.push((*k, v.load(Ordering::Relaxed))));
            entries.sort_by_key(|(op, _)| *op);
            for (op, count) in entries {
                let _ = writeln!(
                    out,
                    "axle_cluster_redis_errors_total{{op=\"{op}\"}} {count}"
                );
            }
        }

        let (sum_us, buckets) = self.cluster_redis_latency.snapshot();
        let sum_sec = sum_us as f64 / 1_000_000.0;
        let num_bounds = self.bounds_secs.len();
        out.push_str(
            "# HELP axle_cluster_redis_latency_seconds Cluster Redis command latency histogram.\n",
        );
        out.push_str("# TYPE axle_cluster_redis_latency_seconds histogram\n");
        let mut cumulative = 0u64;
        for (i, &bound) in self.bounds_secs.iter().enumerate() {
            cumulative += buckets[i];
            let _ = writeln!(
                out,
                "axle_cluster_redis_latency_seconds_bucket{{le=\"{bound}\"}} {cumulative}"
            );
        }
        cumulative += buckets[num_bounds];
        let _ = writeln!(
            out,
            "axle_cluster_redis_latency_seconds_bucket{{le=\"+Inf\"}} {cumulative}"
        );
        let _ = writeln!(out, "axle_cluster_redis_latency_seconds_sum {sum_sec:.6}");
        let _ = writeln!(out, "axle_cluster_redis_latency_seconds_count {cumulative}");

        if !self.cluster_fallbacks.is_empty() {
            out.push_str(
                "# HELP axle_cluster_fallback_total Total cluster operations that fell back to local state by component.\n",
            );
            out.push_str("# TYPE axle_cluster_fallback_total counter\n");
            let mut entries: Vec<(&'static str, u64)> = Vec::new();
            self.cluster_fallbacks
                .for_each(|k, v| entries.push((*k, v.load(Ordering::Relaxed))));
            entries.sort_by_key(|(c, _)| *c);
            for (component, count) in entries {
                let _ = writeln!(
                    out,
                    "axle_cluster_fallback_total{{component=\"{component}\"}} {count}"
                );
            }
        }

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

    /// Render metrics in Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(8192);
        let num_bounds = self.bounds_secs.len();

        let mut total = 0u64;
        let mut in_flight = 0i64;
        let mut s1 = 0u64;
        let mut s2 = 0u64;
        let mut s3 = 0u64;
        let mut s4 = 0u64;
        let mut s5 = 0u64;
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
            s1 += s.status_1xx.load(Ordering::Relaxed);
            s2 += s.status_2xx.load(Ordering::Relaxed);
            s3 += s.status_3xx.load(Ordering::Relaxed);
            s4 += s.status_4xx.load(Ordering::Relaxed);
            s5 += s.status_5xx.load(Ordering::Relaxed);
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
        let in_flight = in_flight.max(0);

        let rl = self.rate_limited.load(Ordering::Relaxed);
        let rl_ov = self.rate_limit_overflow.load(Ordering::Relaxed);
        let auth = self.auth_rejected.load(Ordering::Relaxed);
        let cb = self.circuit_open_rejections.load(Ordering::Relaxed);
        let bretry = self.backend_retries.load(Ordering::Relaxed);
        let rbudget = self.retry_budget_exhausted.load(Ordering::Relaxed);
        let berr = self.backend_errors.load(Ordering::Relaxed);
        let reloads = self.config_reloads.load(Ordering::Relaxed);
        let active_conns = self.active_connections.0.load(Ordering::Relaxed);
        let sum_sec = lat_sum_us as f64 / 1_000_000.0;

        out.push_str("# HELP axle_uptime_seconds Gateway process uptime in seconds.\n");
        out.push_str("# TYPE axle_uptime_seconds gauge\n");
        let _ = writeln!(out, "axle_uptime_seconds {}", self.uptime_secs());

        out.push_str("# HELP axle_config_reloads_total Total successful hot config reloads.\n");
        out.push_str("# TYPE axle_config_reloads_total counter\n");
        let _ = writeln!(out, "axle_config_reloads_total {reloads}");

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

        out.push_str(
            "# HELP axle_request_duration_seconds End-to-end request latency histogram.\n",
        );
        out.push_str("# TYPE axle_request_duration_seconds histogram\n");
        let mut cumulative = 0u64;
        for (i, &sec) in self.bounds_secs.iter().enumerate() {
            cumulative += buckets[i];
            let _ = writeln!(
                out,
                "axle_request_duration_seconds_bucket{{le=\"{sec}\"}} {cumulative}"
            );
        }
        cumulative += buckets[num_bounds];
        let _ = writeln!(
            out,
            "axle_request_duration_seconds_bucket{{le=\"+Inf\"}} {cumulative}"
        );
        let _ = writeln!(out, "axle_request_duration_seconds_sum {sum_sec:.6}");
        let _ = writeln!(out, "axle_request_duration_seconds_count {cumulative}");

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

            for (ep_key, em) in &entries {
                let escaped = escape_prom_label(ep_key);
                let (e1, e2, e3, e4, e5, lat_us, ep_buckets) = em.totals();
                if e1 > 0 {
                    let _ = writeln!(
                        out,
                        "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"1xx\"}} {e1}"
                    );
                }
                if e2 > 0 {
                    let _ = writeln!(
                        out,
                        "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"2xx\"}} {e2}"
                    );
                }
                if e3 > 0 {
                    let _ = writeln!(
                        out,
                        "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"3xx\"}} {e3}"
                    );
                }
                if e4 > 0 {
                    let _ = writeln!(
                        out,
                        "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"4xx\"}} {e4}"
                    );
                }
                if e5 > 0 {
                    let _ = writeln!(
                        out,
                        "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"5xx\"}} {e5}"
                    );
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
                let mut cum = 0u64;
                for (i, &bound) in self.bounds_secs.iter().enumerate() {
                    cum += ep_buckets[i];
                    let _ = writeln!(
                        out,
                        "axle_endpoint_request_duration_seconds_bucket{{endpoint=\"{escaped}\",le=\"{bound}\"}} {cum}"
                    );
                }
                cum += ep_buckets[num_bounds];
                let _ = writeln!(
                    out,
                    "axle_endpoint_request_duration_seconds_bucket{{endpoint=\"{escaped}\",le=\"+Inf\"}} {cum}"
                );
                let _ = writeln!(
                    out,
                    "axle_endpoint_request_duration_seconds_sum{{endpoint=\"{escaped}\"}} {sec:.6}"
                );
                let _ = writeln!(
                    out,
                    "axle_endpoint_request_duration_seconds_count{{endpoint=\"{escaped}\"}} {cum}"
                );
            }
        }

        // Per-endpoint+backend upstream call duration histograms
        if !self.per_backend.is_empty() {
            out.push_str(
                "# HELP axle_backend_request_duration_seconds Per-endpoint and per-backend upstream call latency histogram.\n",
            );
            out.push_str("# TYPE axle_backend_request_duration_seconds histogram\n");
            let mut entries: Vec<((String, usize), Arc<BackendMetrics>)> =
                Vec::with_capacity(self.per_backend.len());
            self.per_backend
                .for_each(|k, v| entries.push((k.clone(), Arc::clone(v))));
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            for ((ep_key, b_idx), bm) in &entries {
                let escaped = escape_prom_label(ep_key);
                let b_label = if *b_idx == usize::MAX {
                    std::borrow::Cow::Borrowed("mirror")
                } else {
                    std::borrow::Cow::Owned(b_idx.to_string())
                };
                let (sum_us, b_buckets) = bm.snapshot();
                let sec = sum_us as f64 / 1_000_000.0;
                let mut cum = 0u64;
                for (i, &bound) in self.bounds_secs.iter().enumerate() {
                    cum += b_buckets[i];
                    let _ = writeln!(
                        out,
                        "axle_backend_request_duration_seconds_bucket{{endpoint=\"{escaped}\",backend=\"{b_label}\",le=\"{bound}\"}} {cum}"
                    );
                }
                cum += b_buckets[num_bounds];
                let _ = writeln!(
                    out,
                    "axle_backend_request_duration_seconds_bucket{{endpoint=\"{escaped}\",backend=\"{b_label}\",le=\"+Inf\"}} {cum}"
                );
                let _ = writeln!(
                    out,
                    "axle_backend_request_duration_seconds_sum{{endpoint=\"{escaped}\",backend=\"{b_label}\"}} {sec:.6}"
                );
                let _ = writeln!(
                    out,
                    "axle_backend_request_duration_seconds_count{{endpoint=\"{escaped}\",backend=\"{b_label}\"}} {cum}"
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
}
