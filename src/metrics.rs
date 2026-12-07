use dashmap::DashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Latency histogram upper bounds in milliseconds.
const LATENCY_BUCKETS_MS: [f64; 10] =
    [1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0];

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

#[repr(align(64))]
struct EndpointShard {
    requests: AtomicU64,
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    latency_sum_us: AtomicU64,
}

impl EndpointShard {
    fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
        }
    }
}

pub struct EndpointMetrics {
    shards: [EndpointShard; NUM_SHARDS],
}

impl EndpointMetrics {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| EndpointShard::new()),
        }
    }

    #[inline]
    pub fn record(&self, status: u16, elapsed_us: u64) {
        let s = &self.shards[current_shard()];
        s.requests.fetch_add(1, Ordering::Relaxed);
        match status {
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
    }

    fn totals(&self) -> (u64, u64, u64, u64, u64) {
        let (mut s2, mut s3, mut s4, mut s5, mut lat) = (0, 0, 0, 0, 0);
        for s in &self.shards {
            s2 += s.status_2xx.load(Ordering::Relaxed);
            s3 += s.status_3xx.load(Ordering::Relaxed);
            s4 += s.status_4xx.load(Ordering::Relaxed);
            s5 += s.status_5xx.load(Ordering::Relaxed);
            lat += s.latency_sum_us.load(Ordering::Relaxed);
        }
        (s2, s3, s4, s5, lat)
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
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    backend_requests: AtomicU64,
    latency_sum_us: AtomicU64,
    latency_buckets: [AtomicU64; 11],
}

impl HotMetricsShard {
    fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            in_flight: AtomicI64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            backend_requests: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

/// Lock-free, cache-line sharded Prometheus metrics collector (global + per-endpoint).
pub struct Metrics {
    started_at: Instant,
    shards: [HotMetricsShard; NUM_SHARDS],
    pub rate_limited: AtomicU64,
    pub auth_rejected: AtomicU64,
    pub circuit_open_rejections: AtomicU64,
    pub backend_retries: AtomicU64,
    pub backend_errors: AtomicU64,
    pub config_reloads: AtomicU64,
    per_endpoint: DashMap<String, Arc<EndpointMetrics>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            shards: std::array::from_fn(|_| HotMetricsShard::new()),
            rate_limited: AtomicU64::new(0),
            auth_rejected: AtomicU64::new(0),
            circuit_open_rejections: AtomicU64::new(0),
            backend_retries: AtomicU64::new(0),
            backend_errors: AtomicU64::new(0),
            config_reloads: AtomicU64::new(0),
            per_endpoint: DashMap::with_capacity(64),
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
    pub fn inc_backend_request(&self) {
        self.shards[current_shard()]
            .backend_requests
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn in_flight_count(&self) -> i64 {
        self.shards
            .iter()
            .map(|s| s.in_flight.load(Ordering::Relaxed))
            .sum()
    }

    pub fn register_endpoint(&self, method: &str, path: &str) -> Arc<EndpointMetrics> {
        let key = format!("{method} {path}");
        self.per_endpoint
            .entry(key)
            .or_insert_with(|| Arc::new(EndpointMetrics::new()))
            .clone()
    }

    #[inline]
    pub fn record_response(
        &self,
        status: u16,
        elapsed_us: u64,
        endpoint_metrics: Option<&EndpointMetrics>,
    ) {
        let s = &self.shards[current_shard()];
        match status {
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
        let ms = elapsed_us as f64 / 1000.0;
        let idx = LATENCY_BUCKETS_MS
            .iter()
            .position(|&bound| ms <= bound)
            .unwrap_or(LATENCY_BUCKETS_MS.len());
        s.latency_buckets[idx].fetch_add(1, Ordering::Relaxed);

        if let Some(em) = endpoint_metrics {
            em.record(status, elapsed_us);
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Render metrics in Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(4096);

        let mut total = 0u64;
        let mut in_flight = 0i64;
        let mut s2 = 0u64;
        let mut s3 = 0u64;
        let mut s4 = 0u64;
        let mut s5 = 0u64;
        let mut ch = 0u64;
        let mut cm = 0u64;
        let mut breq = 0u64;
        let mut lat_sum_us = 0u64;
        let mut buckets = [0u64; 11];

        for s in &self.shards {
            total += s.requests_total.load(Ordering::Relaxed);
            in_flight += s.in_flight.load(Ordering::Relaxed);
            s2 += s.status_2xx.load(Ordering::Relaxed);
            s3 += s.status_3xx.load(Ordering::Relaxed);
            s4 += s.status_4xx.load(Ordering::Relaxed);
            s5 += s.status_5xx.load(Ordering::Relaxed);
            ch += s.cache_hits.load(Ordering::Relaxed);
            cm += s.cache_misses.load(Ordering::Relaxed);
            breq += s.backend_requests.load(Ordering::Relaxed);
            lat_sum_us += s.latency_sum_us.load(Ordering::Relaxed);
            for (i, b) in buckets.iter_mut().enumerate() {
                *b += s.latency_buckets[i].load(Ordering::Relaxed);
            }
        }

        let rl = self.rate_limited.load(Ordering::Relaxed);
        let auth = self.auth_rejected.load(Ordering::Relaxed);
        let cb = self.circuit_open_rejections.load(Ordering::Relaxed);
        let bretry = self.backend_retries.load(Ordering::Relaxed);
        let berr = self.backend_errors.load(Ordering::Relaxed);
        let reloads = self.config_reloads.load(Ordering::Relaxed);
        let sum_sec = lat_sum_us as f64 / 1_000_000.0;

        out.push_str("# HELP axle_uptime_seconds Gateway process uptime in seconds.\n");
        out.push_str("# TYPE axle_uptime_seconds gauge\n");
        out.push_str(&format!("axle_uptime_seconds {}\n", self.uptime_secs()));

        out.push_str("# HELP axle_config_reloads_total Total successful hot config reloads.\n");
        out.push_str("# TYPE axle_config_reloads_total counter\n");
        out.push_str(&format!("axle_config_reloads_total {reloads}\n"));

        out.push_str("# HELP axle_http_requests_total Total HTTP requests processed.\n");
        out.push_str("# TYPE axle_http_requests_total counter\n");
        out.push_str(&format!("axle_http_requests_total {total}\n"));

        out.push_str("# HELP axle_http_in_flight_requests Current in-flight HTTP requests.\n");
        out.push_str("# TYPE axle_http_in_flight_requests gauge\n");
        out.push_str(&format!("axle_http_in_flight_requests {in_flight}\n"));

        out.push_str("# HELP axle_http_responses_total HTTP responses grouped by status class.\n");
        out.push_str("# TYPE axle_http_responses_total counter\n");
        out.push_str(&format!(
            "axle_http_responses_total{{class=\"2xx\"}} {s2}\n"
        ));
        out.push_str(&format!(
            "axle_http_responses_total{{class=\"3xx\"}} {s3}\n"
        ));
        out.push_str(&format!(
            "axle_http_responses_total{{class=\"4xx\"}} {s4}\n"
        ));
        out.push_str(&format!(
            "axle_http_responses_total{{class=\"5xx\"}} {s5}\n"
        ));

        out.push_str("# HELP axle_rate_limited_total Requests rejected by rate limiter.\n");
        out.push_str("# TYPE axle_rate_limited_total counter\n");
        out.push_str(&format!("axle_rate_limited_total {rl}\n"));

        out.push_str("# HELP axle_auth_rejected_total Requests rejected by auth middleware.\n");
        out.push_str("# TYPE axle_auth_rejected_total counter\n");
        out.push_str(&format!("axle_auth_rejected_total {auth}\n"));

        out.push_str("# HELP axle_circuit_open_total Backend calls short-circuited by open circuit breaker.\n");
        out.push_str("# TYPE axle_circuit_open_total counter\n");
        out.push_str(&format!("axle_circuit_open_total {cb}\n"));

        out.push_str("# HELP axle_cache_requests_total In-memory response cache lookups.\n");
        out.push_str("# TYPE axle_cache_requests_total counter\n");
        out.push_str(&format!(
            "axle_cache_requests_total{{result=\"hit\"}} {ch}\n"
        ));
        out.push_str(&format!(
            "axle_cache_requests_total{{result=\"miss\"}} {cm}\n"
        ));

        out.push_str("# HELP axle_backend_requests_total Total upstream backend calls.\n");
        out.push_str("# TYPE axle_backend_requests_total counter\n");
        out.push_str(&format!("axle_backend_requests_total {breq}\n"));

        out.push_str("# HELP axle_backend_retries_total Total upstream retry attempts.\n");
        out.push_str("# TYPE axle_backend_retries_total counter\n");
        out.push_str(&format!("axle_backend_retries_total {bretry}\n"));

        out.push_str("# HELP axle_backend_errors_total Total upstream backend errors.\n");
        out.push_str("# TYPE axle_backend_errors_total counter\n");
        out.push_str(&format!("axle_backend_errors_total {berr}\n"));

        out.push_str(
            "# HELP axle_request_duration_seconds End-to-end request latency histogram.\n",
        );
        out.push_str("# TYPE axle_request_duration_seconds histogram\n");
        let mut cumulative = 0u64;
        for (i, &ms) in LATENCY_BUCKETS_MS.iter().enumerate() {
            cumulative += buckets[i];
            out.push_str(&format!(
                "axle_request_duration_seconds_bucket{{le=\"{}\"}} {cumulative}\n",
                ms / 1000.0
            ));
        }
        cumulative += buckets[LATENCY_BUCKETS_MS.len()];
        out.push_str(&format!(
            "axle_request_duration_seconds_bucket{{le=\"+Inf\"}} {cumulative}\n"
        ));
        out.push_str(&format!("axle_request_duration_seconds_sum {sum_sec:.6}\n"));
        out.push_str(&format!(
            "axle_request_duration_seconds_count {cumulative}\n"
        ));

        // Per-endpoint metrics
        if !self.per_endpoint.is_empty() {
            out.push_str(
                "# HELP axle_endpoint_requests_total Per-endpoint HTTP requests by status class.\n",
            );
            out.push_str("# TYPE axle_endpoint_requests_total counter\n");
            let mut entries: Vec<(String, Arc<EndpointMetrics>)> = self
                .per_endpoint
                .iter()
                .map(|e| (e.key().clone(), Arc::clone(e.value())))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            let mut latency_lines = Vec::with_capacity(entries.len());

            for (ep_key, em) in &entries {
                let escaped = ep_key.replace('\\', "\\\\").replace('"', "\\\"");
                let (e2, e3, e4, e5, lat_us) = em.totals();
                if e2 > 0 {
                    out.push_str(&format!(
                        "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"2xx\"}} {e2}\n"
                    ));
                }
                if e3 > 0 {
                    out.push_str(&format!(
                        "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"3xx\"}} {e3}\n"
                    ));
                }
                if e4 > 0 {
                    out.push_str(&format!(
                        "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"4xx\"}} {e4}\n"
                    ));
                }
                if e5 > 0 {
                    out.push_str(&format!(
                        "axle_endpoint_requests_total{{endpoint=\"{escaped}\",class=\"5xx\"}} {e5}\n"
                    ));
                }
                latency_lines.push((escaped, lat_us as f64 / 1_000_000.0));
            }

            out.push_str("# HELP axle_endpoint_duration_seconds_sum Per-endpoint cumulative latency in seconds.\n");
            out.push_str("# TYPE axle_endpoint_duration_seconds_sum counter\n");
            for (escaped, sec) in latency_lines {
                out.push_str(&format!(
                    "axle_endpoint_duration_seconds_sum{{endpoint=\"{escaped}\"}} {sec:.6}\n"
                ));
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
