use dashmap::DashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Latency histogram upper bounds in milliseconds.
const LATENCY_BUCKETS_MS: [f64; 10] = [1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0];

pub struct EndpointMetrics {
    pub requests: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_3xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
    pub latency_sum_us: AtomicU64,
}

impl EndpointMetrics {
    pub fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record(&self, status: u16, elapsed_us: u64) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        match status {
            200..=299 => {
                self.status_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.status_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.status_4xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.status_5xx.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.latency_sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
    }
}

impl Default for EndpointMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Lock-free atomic Prometheus metrics collector (global + per-endpoint).
pub struct Metrics {
    started_at: Instant,
    pub requests_total: AtomicU64,
    pub in_flight: AtomicI64,
    pub status_2xx: AtomicU64,
    pub status_3xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
    pub rate_limited: AtomicU64,
    pub auth_rejected: AtomicU64,
    pub circuit_open_rejections: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub backend_requests: AtomicU64,
    pub backend_retries: AtomicU64,
    pub backend_errors: AtomicU64,
    pub config_reloads: AtomicU64,
    latency_buckets: [AtomicU64; 11], // 10 finite bounds + +Inf
    latency_sum_us: AtomicU64,
    per_endpoint: DashMap<String, Arc<EndpointMetrics>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            requests_total: AtomicU64::new(0),
            in_flight: AtomicI64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            auth_rejected: AtomicU64::new(0),
            circuit_open_rejections: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            backend_requests: AtomicU64::new(0),
            backend_retries: AtomicU64::new(0),
            backend_errors: AtomicU64::new(0),
            config_reloads: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum_us: AtomicU64::new(0),
            per_endpoint: DashMap::with_capacity(64),
        }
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
        match status {
            200..=299 => {
                self.status_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.status_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.status_4xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.status_5xx.fetch_add(1, Ordering::Relaxed);
            }
        }

        self.latency_sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
        let ms = elapsed_us as f64 / 1000.0;
        let idx = LATENCY_BUCKETS_MS
            .iter()
            .position(|&bound| ms <= bound)
            .unwrap_or(LATENCY_BUCKETS_MS.len());
        self.latency_buckets[idx].fetch_add(1, Ordering::Relaxed);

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

        let total = self.requests_total.load(Ordering::Relaxed);
        let in_flight = self.in_flight.load(Ordering::Relaxed);
        let s2 = self.status_2xx.load(Ordering::Relaxed);
        let s3 = self.status_3xx.load(Ordering::Relaxed);
        let s4 = self.status_4xx.load(Ordering::Relaxed);
        let s5 = self.status_5xx.load(Ordering::Relaxed);
        let rl = self.rate_limited.load(Ordering::Relaxed);
        let auth = self.auth_rejected.load(Ordering::Relaxed);
        let cb = self.circuit_open_rejections.load(Ordering::Relaxed);
        let ch = self.cache_hits.load(Ordering::Relaxed);
        let cm = self.cache_misses.load(Ordering::Relaxed);
        let breq = self.backend_requests.load(Ordering::Relaxed);
        let bretry = self.backend_retries.load(Ordering::Relaxed);
        let berr = self.backend_errors.load(Ordering::Relaxed);
        let reloads = self.config_reloads.load(Ordering::Relaxed);
        let sum_sec = self.latency_sum_us.load(Ordering::Relaxed) as f64 / 1_000_000.0;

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
        out.push_str(&format!("axle_http_responses_total{{class=\"2xx\"}} {s2}\n"));
        out.push_str(&format!("axle_http_responses_total{{class=\"3xx\"}} {s3}\n"));
        out.push_str(&format!("axle_http_responses_total{{class=\"4xx\"}} {s4}\n"));
        out.push_str(&format!("axle_http_responses_total{{class=\"5xx\"}} {s5}\n"));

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
        out.push_str(&format!("axle_cache_requests_total{{result=\"hit\"}} {ch}\n"));
        out.push_str(&format!("axle_cache_requests_total{{result=\"miss\"}} {cm}\n"));

        out.push_str("# HELP axle_backend_requests_total Total upstream backend calls.\n");
        out.push_str("# TYPE axle_backend_requests_total counter\n");
        out.push_str(&format!("axle_backend_requests_total {breq}\n"));

        out.push_str("# HELP axle_backend_retries_total Total upstream retry attempts.\n");
        out.push_str("# TYPE axle_backend_retries_total counter\n");
        out.push_str(&format!("axle_backend_retries_total {bretry}\n"));

        out.push_str("# HELP axle_backend_errors_total Total upstream backend errors.\n");
        out.push_str("# TYPE axle_backend_errors_total counter\n");
        out.push_str(&format!("axle_backend_errors_total {berr}\n"));

        out.push_str("# HELP axle_request_duration_seconds End-to-end request latency histogram.\n");
        out.push_str("# TYPE axle_request_duration_seconds histogram\n");
        let mut cumulative = 0u64;
        for (i, &ms) in LATENCY_BUCKETS_MS.iter().enumerate() {
            cumulative += self.latency_buckets[i].load(Ordering::Relaxed);
            out.push_str(&format!(
                "axle_request_duration_seconds_bucket{{le=\"{}\"}} {cumulative}\n",
                ms / 1000.0
            ));
        }
        cumulative += self.latency_buckets[LATENCY_BUCKETS_MS.len()].load(Ordering::Relaxed);
        out.push_str(&format!(
            "axle_request_duration_seconds_bucket{{le=\"+Inf\"}} {cumulative}\n"
        ));
        out.push_str(&format!("axle_request_duration_seconds_sum {sum_sec:.6}\n"));
        out.push_str(&format!(
            "axle_request_duration_seconds_count {cumulative}\n"
        ));

        // Per-endpoint metrics
        if !self.per_endpoint.is_empty() {
            out.push_str("# HELP axle_endpoint_requests_total Per-endpoint HTTP requests by status class.\n");
            out.push_str("# TYPE axle_endpoint_requests_total counter\n");
            let mut entries: Vec<(String, Arc<EndpointMetrics>)> = self
                .per_endpoint
                .iter()
                .map(|e| (e.key().clone(), Arc::clone(e.value())))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            for (ep_key, em) in &entries {
                let escaped = ep_key.replace('\\', "\\\\").replace('"', "\\\"");
                let e2 = em.status_2xx.load(Ordering::Relaxed);
                let e3 = em.status_3xx.load(Ordering::Relaxed);
                let e4 = em.status_4xx.load(Ordering::Relaxed);
                let e5 = em.status_5xx.load(Ordering::Relaxed);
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
            }

            out.push_str("# HELP axle_endpoint_duration_seconds_sum Per-endpoint cumulative latency in seconds.\n");
            out.push_str("# TYPE axle_endpoint_duration_seconds_sum counter\n");
            for (ep_key, em) in &entries {
                let escaped = ep_key.replace('\\', "\\\\").replace('"', "\\\"");
                let sec = em.latency_sum_us.load(Ordering::Relaxed) as f64 / 1_000_000.0;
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
