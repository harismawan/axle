use crate::cluster::connections::{ByteBudget, Dialer, Lane, Patience, ReservedBytes};
use crate::config::{redact_configured_url, ClusterRedisConfig, ConfigError};
use crate::metrics::Metrics;
use crate::net::trusted_roots::TrustedRoots;
use crate::util::is_loopback_host;
use bytes::Bytes;
use futures_util::stream::{BoxStream, StreamExt};
use parking_lot::Mutex;
use redis::{ConnectionAddr, IntoConnectionInfo};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

const FAILURE_THRESHOLD: u32 = 3;
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// What detached writes may have on the way to Redis together, for each [`Lane`]. Large ones would keep
/// the others waiting for longer than the timeout.
const MAX_WRITES_IN_FLIGHT: usize = 16 * 1024 * 1024;
/// The same for lookups, which count with the largest value that they accept.
const MAX_READS_IN_FLIGHT: usize = 128 * 1024 * 1024;
/// Each operation counts with this on top, for the command and the memory of its task.
const OPERATION_BYTES: usize = 4 * 1024;

/// The key holds the theoretical arrival time in microseconds, with nanoseconds as decimals if there are
/// any. Versions up to 0.2.0 write no decimals and round them when they read them, so that all can share a
/// key.
///
/// Every request with an exact limit runs this in the one thread of Redis, so what is slow is only done
/// where it makes a difference: as numbers of Lua, times since 1970 are exact to a quarter of a
/// microsecond (until 2041, then to half of one). That is enough for intervals of whole halves, such as
/// those of all limits that divide 2,000,000 per second. For others, the nanoseconds are added up apart, or
/// each request would round the limit.
const GCRA_LUA: &str = r#"
-- KEYS[1]=key ARGV: interval_ns, tolerance_ns, count, force(0|1), earliest_age_ns
local t = redis.call('TIME')
local now = t[1]*1000000 + t[2]
local stored = redis.call('GET', KEYS[1])
local known = tonumber(stored)
if ARGV[1] % 500 == 0 then
  local tat = now - ARGV[5]/1000
  if known and known > tat then tat = known end
  local new = tat + ARGV[1]*ARGV[3]/1000
  if ARGV[4] == '0' and new - now > ARGV[2]/1000 then
    if tat < now then tat = now end
    return {0, (tat - now)*1000}
  end
  local debt = new - now
  if debt < 0 then debt = 0 end
  redis.call('SET', KEYS[1], new, 'PX', math.ceil(debt/1000) + 1000)
  return {1, debt*1000}
end
-- From here on in nanoseconds since now.
local tat = -ARGV[5]
if known then
  local ns = 0
  if #stored > 17 then ns = string.sub(stored, 17)*1000 end
  local us = known - ns/1000 + 0.5
  known = (us - us%1 - now)*1000 + ns
  if known > tat then tat = known end
end
local new = tat + ARGV[1]*ARGV[3]
if ARGV[4] == '0' and new > tonumber(ARGV[2]) then
  if tat < 0 then tat = 0 end
  return {0, tat}
end
new = new + 0.5
new = new - new%1
local debt = new
if debt < 0 then debt = 0 end
local ns = new % 1000
local value = string.format('%.0f.%03d', now + (new - ns)/1000, ns)
redis.call('SET', KEYS[1], value, 'PX', math.ceil(debt/1000000) + 1000)
return {1, debt}
"#;

/// Returned when the cluster Redis store is unavailable (error, timeout, or circuit-tripped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cluster Redis store unavailable")
    }
}

impl std::error::Error for Unavailable {}

/// Input item for a pipelined GCRA evaluation.
#[derive(Debug, Clone)]
pub struct GcraRequest {
    pub key: String,
    pub interval: Duration,
    pub tolerance: Duration,
    pub count: u32,
    pub force: bool,
    /// Relative age since the earliest unreported local admission for this key.
    /// Anchors an idle Redis key at `now - earliest_age` (never earlier than its existing TAT).
    pub earliest_age: Duration,
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Result of an atomic Redis GCRA evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcraReply {
    pub allowed: bool,
    /// Shared TAT minus Redis `TIME` after the call, saturating at zero.
    pub debt: Duration,
}

type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

struct TrackerState {
    consecutive_failures: u32,
    tripped: bool,
    backoff: Duration,
    next_probe_at: Option<Instant>,
    probe_in_flight: bool,
    logged_down: bool,
}

/// Connection-health circuit tracker for Redis calls.
///
/// Trips after 3 consecutive failures, then allows a single probe after an exponential
/// backoff starting at 1s and doubling up to 30s. Any successful operation resets the
/// failure count and backoff.
pub(crate) struct AvailabilityTracker {
    tripped: AtomicBool,
    dirty: AtomicBool,
    state: Mutex<TrackerState>,
    /// Shown by `axle_cluster_redis_up`, unless it is only about the response cache.
    metrics: Option<Arc<Metrics>>,
    used_for: &'static str,
    clock: Clock,
}

pub(crate) struct CallGuard<'a> {
    tracker: &'a AvailabilityTracker,
    is_probe: bool,
    completed: bool,
}

impl CallGuard<'_> {
    /// Whether this call finds out if Redis is back.
    pub(super) fn is_probe(&self) -> bool {
        self.is_probe
    }

    pub(super) fn record_success(mut self) -> bool {
        self.completed = true;
        self.tracker.record_success()
    }

    pub(super) fn record_failure(mut self) -> bool {
        self.completed = true;
        self.tracker.record_failure_inner(self.is_probe)
    }
}

impl Drop for CallGuard<'_> {
    fn drop(&mut self) {
        if !self.completed && self.is_probe {
            let mut state = self.tracker.state.lock();
            state.probe_in_flight = false;
        }
    }
}

impl AvailabilityTracker {
    fn new(used_for: &'static str, metrics: Option<Arc<Metrics>>) -> Self {
        Self::with_clock(used_for, metrics, Instant::now)
    }

    fn with_clock(
        used_for: &'static str,
        metrics: Option<Arc<Metrics>>,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        Self {
            tripped: AtomicBool::new(false),
            dirty: AtomicBool::new(true),
            state: Mutex::new(TrackerState {
                consecutive_failures: 0,
                tripped: false,
                backoff: INITIAL_BACKOFF,
                next_probe_at: None,
                probe_in_flight: false,
                logged_down: false,
            }),
            metrics,
            used_for,
            clock: Arc::new(clock),
        }
    }

    pub(super) fn used_for(&self) -> &'static str {
        self.used_for
    }

    fn show_up(&self, is_up: bool) {
        if let Some(metrics) = &self.metrics {
            metrics.set_cluster_redis_up(is_up);
        }
    }

    #[inline]
    pub(crate) fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    #[inline]
    pub(crate) fn is_available(&self) -> bool {
        !self.tripped.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn begin_call(&self) -> Option<CallGuard<'_>> {
        if !self.tripped.load(Ordering::Acquire) {
            return Some(CallGuard {
                tracker: self,
                is_probe: false,
                completed: false,
            });
        }
        self.begin_call_slow()
    }

    #[cold]
    fn begin_call_slow(&self) -> Option<CallGuard<'_>> {
        let mut state = self.state.lock();
        if !state.tripped {
            return Some(CallGuard {
                tracker: self,
                is_probe: false,
                completed: false,
            });
        }
        let now = (self.clock)();
        if !state.probe_in_flight && state.next_probe_at.is_none_or(|due| now >= due) {
            state.probe_in_flight = true;
            return Some(CallGuard {
                tracker: self,
                is_probe: true,
                completed: false,
            });
        }
        None
    }

    #[inline]
    pub(crate) fn record_success(&self) -> bool {
        if !self.dirty.load(Ordering::Acquire) && !self.tripped.load(Ordering::Acquire) {
            return false;
        }
        self.record_success_slow()
    }

    #[cold]
    fn record_success_slow(&self) -> bool {
        let (was_tripped, should_log) = {
            let mut state = self.state.lock();
            let was_tripped = std::mem::replace(&mut state.tripped, false);
            let was_logged_down = std::mem::replace(&mut state.logged_down, false);
            state.consecutive_failures = 0;
            state.backoff = INITIAL_BACKOFF;
            state.next_probe_at = None;
            state.probe_in_flight = false;
            self.tripped.store(false, Ordering::Release);
            self.dirty.store(false, Ordering::Release);
            self.show_up(true);
            (was_tripped, was_tripped || was_logged_down)
        };
        if should_log {
            let used_for = self.used_for;
            info!(
                used_for,
                "cluster Redis connection recovered; resuming shared state"
            );
        }
        was_tripped
    }

    /// Count a failure of something that was not a call. Returns whether it was one too many.
    pub(super) fn record_failure(&self) -> bool {
        self.record_failure_inner(false)
    }

    fn record_failure_inner(&self, is_probe: bool) -> bool {
        let now = (self.clock)();
        let (just_tripped, should_log) = {
            let mut state = self.state.lock();
            self.dirty.store(true, Ordering::Release);
            if state.tripped {
                if is_probe {
                    state.probe_in_flight = false;
                    state.backoff = state.backoff.saturating_mul(2).min(MAX_BACKOFF);
                    state.next_probe_at = Some(now + state.backoff);
                    self.show_up(false);
                    (false, false)
                } else {
                    (false, false)
                }
            } else {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
                if state.consecutive_failures >= FAILURE_THRESHOLD {
                    state.tripped = true;
                    self.tripped.store(true, Ordering::Release);
                    state.backoff = INITIAL_BACKOFF;
                    state.next_probe_at = Some(now + state.backoff);
                    state.probe_in_flight = false;
                    self.show_up(false);
                    let log = !state.logged_down;
                    state.logged_down = true;
                    (true, log)
                } else {
                    (false, false)
                }
            }
        };
        if should_log {
            warn!(
                used_for = self.used_for,
                failures = FAILURE_THRESHOLD,
                backoff_secs = INITIAL_BACKOFF.as_secs(),
                "cluster Redis unavailable; falling back to local mode"
            );
        }
        just_tripped
    }

    pub(crate) fn next_probe_delay(&self) -> Option<Duration> {
        if !self.tripped.load(Ordering::Acquire) {
            return None;
        }
        let state = self.state.lock();
        if !state.tripped {
            return None;
        }
        let now = (self.clock)();
        Some(
            state
                .next_probe_at
                .map_or(Duration::ZERO, |due| due.saturating_duration_since(now)),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StartupWarning {
    PlaintextNonLoopback(String),
    InsecureTls(String),
}

/// A cache whose entries are shared through Redis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum L2 {
    Responses,
    Introspection,
}

impl L2 {
    fn component(self) -> &'static str {
        match self {
            Self::Responses => "cache",
            Self::Introspection => "introspection",
        }
    }
}

/// Timeout-bounded, fallback-aware Redis client wrapper for cluster mode.
pub struct RedisStore {
    /// For small values that something depends on: rate limits, introspection results and events.
    main: Lane,
    /// For cached responses, which can be large and as many as clients ask for.
    responses: Lane,
    dialer: Arc<Dialer>,
    key_prefix: String,
    events_channel: String,
    timeout: Duration,
    gcra_script: redis::Script,
    metrics: Arc<Metrics>,
    startup_warning: Option<StartupWarning>,
    ca: Option<TrustedRoots>,
}

impl RedisStore {
    /// Parse and configure a `RedisStore` without touching live metrics or emitting startup logs.
    /// Call `activate()` once the surrounding configuration is committed.
    pub(crate) fn prepare(
        cfg: &ClusterRedisConfig,
        metrics: Arc<Metrics>,
    ) -> Result<Arc<Self>, ConfigError> {
        // Install the rustls aws-lc-rs CryptoProvider once before any Redis TLS use (e.g. rediss://.../#insecure).
        crate::tls::ensure_crypto_provider();

        let conn_info = cfg.url.as_str().into_connection_info().map_err(|_| {
            ConfigError::Compile(format!(
                "invalid cluster.redis.url '{}'",
                redact_configured_url(&cfg.url)
            ))
        })?;

        let mut redis_settings = conn_info.redis_settings().clone();
        if let Some(username) = &cfg.username {
            redis_settings = redis_settings.set_username(username);
        }
        if let Some(password) = &cfg.password {
            redis_settings = redis_settings.set_password(password);
        }
        let conn_info = conn_info.set_redis_settings(redis_settings);

        let startup_warning = match conn_info.addr() {
            ConnectionAddr::Tcp(host, _) if !is_loopback_host(host) => Some(
                StartupWarning::PlaintextNonLoopback(redact_configured_url(&cfg.url)),
            ),
            ConnectionAddr::TcpTls { insecure: true, .. } => {
                Some(StartupWarning::InsecureTls(redact_configured_url(&cfg.url)))
            }
            _ => None,
        };

        let is_tls = matches!(conn_info.addr(), ConnectionAddr::TcpTls { .. });
        let ca = read_ca(cfg)?;
        let client = match &ca {
            Some((_, pem)) => redis::Client::build_with_tls(
                conn_info,
                redis::TlsCertificates {
                    client_tls: None,
                    root_cert: Some(pem.clone()),
                },
            ),
            None => redis::Client::open(conn_info),
        };
        let client = client.map_err(|_| {
            ConfigError::Compile(format!(
                "failed to configure Redis client for '{}'",
                redact_configured_url(&cfg.url)
            ))
        })?;

        // Give cold TCP/TLS handshakes enough budget even when per-command timeout is tight (50ms).
        let connect_timeout = if is_tls {
            cfg.timeout.max(Duration::from_secs(2))
        } else {
            cfg.timeout.max(Duration::from_millis(500))
        };
        let dialer = Arc::new(Dialer::new(client, connect_timeout, cfg.timeout));
        let lane = |connections, tracker| {
            Lane::new(
                connections,
                Arc::clone(&dialer),
                tracker,
                cfg.timeout,
                Arc::clone(&metrics),
                [MAX_READS_IN_FLIGHT, MAX_WRITES_IN_FLIGHT].map(ByteBudget::new),
            )
        };
        let gauge = Some(Arc::clone(&metrics));
        let of_main = AvailabilityTracker::new("rate limits, introspection and events", gauge);
        let of_responses = AvailabilityTracker::new("response cache", None);

        Ok(Arc::new(Self {
            main: lane(cfg.pool_size, of_main),
            responses: lane(cfg.pool_size.div_ceil(2), of_responses),
            dialer,
            key_prefix: cfg.key_prefix.clone(),
            events_channel: format!("{}events", cfg.key_prefix),
            timeout: cfg.timeout,
            gcra_script: redis::Script::new(GCRA_LUA),
            metrics,
            startup_warning,
            ca: ca.map(|(roots, _)| roots),
        }))
    }

    /// Whether the certificate authorities that this store trusts are still those in the file.
    pub(crate) fn has_current_ca(&self, cfg: &ClusterRedisConfig) -> Result<bool, ConfigError> {
        let current = read_ca(cfg)?;
        Ok(current.map(|(roots, _)| roots) == self.ca)
    }

    /// Commit a prepared `RedisStore`: reset `axle_cluster_redis_up` to `0` until the first
    /// successful Redis command and emit any security warnings for the configured URI.
    pub(crate) fn activate(&self) {
        self.main.tracker().mark_dirty();
        self.metrics.set_cluster_redis_up(false);
        match &self.startup_warning {
            Some(StartupWarning::PlaintextNonLoopback(url)) => {
                warn!(
                    url = %url,
                    "cluster.redis.url uses plaintext redis:// to a non-loopback host; consider rediss:// in production"
                );
            }
            Some(StartupWarning::InsecureTls(url)) => {
                warn!(
                    url = %url,
                    "cluster.redis.url disables TLS certificate verification (#insecure); use cluster.redis.ca_file to trust a private CA"
                );
            }
            None => {}
        }
    }

    /// Parse and configure a `RedisStore` without blocking startup on network I/O.
    pub fn new(cfg: &ClusterRedisConfig, metrics: Arc<Metrics>) -> Result<Arc<Self>, ConfigError> {
        let store = Self::prepare(cfg, metrics)?;
        store.activate();
        Ok(store)
    }

    /// Build a Redis key with a cluster-safe hash tag around `id`:
    /// `"{prefix}{kind}:{{{id}}}{suffix}"`.
    pub fn key(&self, kind: &str, id: &str, suffix: &str) -> String {
        format!("{}{kind}:{{{id}}}{suffix}", self.key_prefix)
    }

    /// Return the pub/sub channel name for cluster events: `"{prefix}events"`.
    pub fn channel(&self) -> String {
        self.events_channel.clone()
    }

    /// Return `true` when the availability tracker has not tripped to fallback mode. That of the
    /// response cache is separate.
    pub fn is_available(&self) -> bool {
        self.main.tracker().is_available()
    }

    pub(crate) fn next_probe_delay(&self) -> Option<Duration> {
        self.main.tracker().next_probe_delay()
    }

    fn lane(&self, cache: L2) -> &Lane {
        match cache {
            L2::Responses => &self.responses,
            L2::Introspection => &self.main,
        }
    }

    async fn run_op<T, F, Fut>(&self, op: &'static str, f: F) -> Result<T, Unavailable>
    where
        F: FnOnce(redis::aio::MultiplexedConnection) -> Fut,
        Fut: std::future::Future<Output = redis::RedisResult<T>>,
    {
        self.main.run(Patience::Background, op, f).await
    }

    pub(crate) async fn ping(&self) -> Result<(), Unavailable> {
        ping(&self.main).await
    }

    pub(crate) async fn keep_alive(&self) {
        futures_util::future::join(self.main.keep_alive(), self.responses.keep_alive()).await;
    }

    /// Find out when Redis is back for the response cache, whose requests do not wait for it. Returns
    /// when to call this again.
    pub(crate) async fn recover_responses(&self) -> Duration {
        const WHILE_AVAILABLE: Duration = Duration::from_secs(1);
        let tracker = self.responses.tracker();
        if tracker.next_probe_delay().is_some_and(|d| d.is_zero()) {
            let _ = ping(&self.responses).await;
        }
        tracker.next_probe_delay().unwrap_or(WHILE_AVAILABLE)
    }

    /// Execute the atomic Lua GCRA script using Redis `TIME`. Meant for a request that waits for it, so
    /// it takes no longer than one timeout.
    pub async fn gcra(
        &self,
        key: &str,
        interval: Duration,
        tolerance: Duration,
        count: u32,
        force: bool,
    ) -> Result<GcraReply, Unavailable> {
        self.gcra_until(key, interval, tolerance, count, force, None)
            .await
    }

    /// The same, but it ends at `until` if that is earlier.
    pub(crate) async fn gcra_until(
        &self,
        key: &str,
        interval: Duration,
        tolerance: Duration,
        count: u32,
        force: bool,
        until: Option<tokio::time::Instant>,
    ) -> Result<GcraReply, Unavailable> {
        let force_arg = if force { "1" } else { "0" };
        let script = &self.gcra_script;
        let patience = Patience::Request { until };

        let (allowed, debt_ns): (i64, i64) = self
            .main
            .run(patience, "gcra", |mut conn| async move {
                script
                    .key(key)
                    .arg(nanos(interval))
                    .arg(nanos(tolerance))
                    .arg(count)
                    .arg(force_arg)
                    .arg(0)
                    .invoke_async(&mut conn)
                    .await
            })
            .await?;

        Ok(GcraReply {
            allowed: allowed != 0,
            debt: Duration::from_nanos(debt_ns.max(0) as u64),
        })
    }

    /// The same, anchoring an idle Redis key at `now - earliest_age` (never earlier than its existing TAT).
    pub async fn gcra_with_age(
        &self,
        key: &str,
        interval: Duration,
        tolerance: Duration,
        count: u32,
        force: bool,
        earliest_age: Duration,
    ) -> Result<GcraReply, Unavailable> {
        let request = GcraRequest {
            key: key.to_string(),
            interval,
            tolerance,
            count,
            force,
            earliest_age,
        };
        let mut replies = self.gcra_batch(&[request]).await?;
        replies.pop().ok_or(Unavailable)
    }

    /// Execute multiple Lua GCRA evaluations in a single Redis pipeline round-trip.
    pub async fn gcra_batch(
        &self,
        requests: &[GcraRequest],
    ) -> Result<Vec<GcraReply>, Unavailable> {
        self.gcra_batch_inner(requests, None)
            .await
            .map(|(replies, _)| replies)
    }

    /// Execute multiple Lua GCRA evaluations in a single Redis pipeline round-trip, adding
    /// elapsed time since `age_base` right before each `EVALSHA` dispatch (after connection
    /// establishment and after any `NOSCRIPT` reload). Returns `(replies, send_time)` so
    /// callers can apply shared debts relative to the actual dispatch time without cold-connect
    /// or script-load latency shifting idle Redis TATs forward.
    pub(crate) async fn gcra_batch_anchored(
        &self,
        requests: &[GcraRequest],
        age_base: Instant,
    ) -> Result<(Vec<GcraReply>, Instant), Unavailable> {
        self.gcra_batch_inner(requests, Some(age_base)).await
    }

    async fn gcra_batch_inner(
        &self,
        requests: &[GcraRequest],
        age_base: Option<Instant>,
    ) -> Result<(Vec<GcraReply>, Instant), Unavailable> {
        if requests.is_empty() {
            return Ok((Vec::new(), Instant::now()));
        }
        let script = self.gcra_script.clone();
        let hash = script.get_hash().to_string();
        let build_pipe = |send_time: Instant| {
            let extra_age = age_base
                .map(|base| send_time.saturating_duration_since(base))
                .unwrap_or(Duration::ZERO);
            let mut pipe = redis::pipe();
            for req in requests {
                let force_arg = if req.force { "1" } else { "0" };
                pipe.cmd("EVALSHA")
                    .arg(&hash)
                    .arg(1)
                    .arg(&req.key)
                    .arg(nanos(req.interval))
                    .arg(nanos(req.tolerance))
                    .arg(req.count)
                    .arg(force_arg)
                    .arg(nanos(req.earliest_age.saturating_add(extra_age)));
            }
            pipe
        };

        let (raw, send_time): (Vec<(i64, i64)>, Instant) = self
            .run_op("gcra", |mut conn| async move {
                let send_time = Instant::now();
                let pipe = build_pipe(send_time);
                match pipe.query_async(&mut conn).await {
                    Ok(vals) => Ok((vals, send_time)),
                    Err(err)
                        if err.kind()
                            == redis::ErrorKind::Server(redis::ServerErrorKind::NoScript) =>
                    {
                        script.load_async(&mut conn).await?;
                        let retry_send_time = Instant::now();
                        let retry_pipe = build_pipe(retry_send_time);
                        let vals = retry_pipe.query_async(&mut conn).await?;
                        Ok((vals, retry_send_time))
                    }
                    Err(err) => Err(err),
                }
            })
            .await?;

        let replies = raw
            .into_iter()
            .map(|(allowed, debt_ns)| GcraReply {
                allowed: allowed != 0,
                debt: Duration::from_nanos(debt_ns.max(0) as u64),
            })
            .collect();
        Ok((replies, send_time))
    }

    /// Fetch raw bytes for `key`, returning `Ok(None)` if the key does not exist, is empty, or has more
    /// than 1 MiB.
    pub async fn get(&self, key: &str) -> Result<Option<Bytes>, Unavailable> {
        const MAX_BYTES: usize = 1024 * 1024;
        let command = get_up_to(key, MAX_BYTES);
        let raw: Vec<u8> = self
            .run_op("get", |mut conn| async move {
                command.query_async(&mut conn).await
            })
            .await?;
        Ok(complete(raw, MAX_BYTES))
    }

    /// Fetch a value of up to `max_bytes` and the remaining TTL of its key in a single round-trip, as part
    /// of a request. Returns `Ok(None)` if the key does not exist, has no positive expiry, or if there is
    /// more: Redis then only sends one byte too many.
    async fn get_with_pttl(
        &self,
        lane: &Lane,
        key: &str,
        max_bytes: usize,
    ) -> Result<Option<(Bytes, Duration)>, Unavailable> {
        let mut pipe = redis::pipe();
        pipe.add_command(get_up_to(key, max_bytes));
        pipe.cmd("PTTL").arg(key);
        let (raw, pttl_ms): (Vec<u8>, i64) = lane
            .run(
                Patience::Request { until: None },
                "get",
                |mut conn| async move { pipe.query_async(&mut conn).await },
            )
            .await?;
        let ttl = u64::try_from(pttl_ms).ok().filter(|ms| *ms > 0);
        let ttl = ttl.map(Duration::from_millis);
        Ok(complete(raw, max_bytes).zip(ttl))
    }

    /// Store `value` at `key` with millisecond expiration `ttl`.
    pub async fn set_px(&self, key: &str, value: Bytes, ttl: Duration) -> Result<(), Unavailable> {
        self.set_px_on(&self.main, key, value, ttl).await
    }

    async fn set_px_on(
        &self,
        lane: &Lane,
        key: &str,
        value: Bytes,
        ttl: Duration,
    ) -> Result<(), Unavailable> {
        let px_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1);
        let mut command = redis::cmd("SET");
        command.arg(key).arg(value.as_ref()).arg("PX").arg(px_ms);
        lane.run(Patience::Background, "set_px", |mut conn| async move {
            command.query_async::<()>(&mut conn).await
        })
        .await
    }

    /// Fetch an L2 cache entry of up to `max_bytes` and its remaining PTTL, evaluating `make_key` only
    /// when Redis is available and recording fallback metrics when Redis is unavailable or errors out.
    pub(crate) async fn get_l2_with_fallback(
        &self,
        cache: L2,
        make_key: impl FnOnce() -> String,
        max_bytes: usize,
    ) -> Option<(Bytes, Duration)> {
        let lane = self.lane(cache);
        let found = async {
            if !lane.tracker().is_available() {
                return Err(Unavailable);
            }
            let _reserved = ByteBudget::reserve(&lane.reads, max_bytes + OPERATION_BYTES);
            _reserved.as_ref().ok_or(Unavailable)?;
            self.get_with_pttl(lane, &make_key(), max_bytes).await
        };
        found.await.unwrap_or_else(|Unavailable| {
            self.metrics.inc_cluster_fallback(cache.component());
            None
        })
    }

    /// Fire-and-forget L2 cache write of about `size` bytes, with availability gating, a bound for what
    /// is on the way, lazy key construction and value encoding, and fallback metric recording.
    pub(crate) fn put_l2_detached(
        self: &Arc<Self>,
        cache: L2,
        make_key: impl FnOnce() -> String,
        encode: impl FnOnce() -> Option<Bytes>,
        size: usize,
        ttl: Duration,
    ) {
        if ttl.is_zero() {
            return;
        }
        let reserved = match self.lane(cache).tracker().is_available() {
            true => self.reserve_write(cache, size),
            false => None,
        };
        let Some(reserved) = reserved else {
            self.metrics.inc_cluster_fallback(cache.component());
            return;
        };
        let Some(encoded) = encode() else {
            return;
        };
        let key = make_key();
        let store = Arc::clone(self);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _reserved = reserved;
                let lane = store.lane(cache);
                if store.set_px_on(lane, &key, encoded, ttl).await.is_err() {
                    store.metrics.inc_cluster_fallback(cache.component());
                }
            });
        }
    }

    fn reserve_write(self: &Arc<Self>, cache: L2, size: usize) -> Option<ReservedBytes<Writes>> {
        let writes = Writes(Arc::clone(self), cache);
        ByteBudget::reserve(writes, size + OPERATION_BYTES)
    }

    /// Delete `key` from Redis (best-effort; succeeds whether or not the key existed).
    pub async fn del(&self, key: &str) -> Result<(), Unavailable> {
        let key = key.to_string();
        self.run_op("del", |mut conn| async move {
            redis::cmd("DEL")
                .arg(key)
                .query_async::<()>(&mut conn)
                .await
        })
        .await
    }

    /// Return the remaining TTL of `key`, or `Ok(None)` if the key does not exist or has no expiry.
    pub async fn pttl(&self, key: &str) -> Result<Option<Duration>, Unavailable> {
        let key = key.to_string();
        let ms: i64 = self
            .run_op("pttl", |mut conn| async move {
                redis::cmd("PTTL").arg(key).query_async(&mut conn).await
            })
            .await?;
        if ms < 0 {
            Ok(None)
        } else {
            Ok(Some(Duration::from_millis(ms as u64)))
        }
    }

    /// Publish an event payload to the cluster events channel.
    pub async fn publish(&self, payload: Bytes) -> Result<(), Unavailable> {
        let channel = self.events_channel.clone();
        self.run_op("publish", |mut conn| async move {
            redis::cmd("PUBLISH")
                .arg(channel)
                .arg(payload.as_ref())
                .query_async::<()>(&mut conn)
                .await
        })
        .await
    }

    /// Subscribe to the cluster events channel and return an owned stream of message payloads.
    pub async fn subscribe(&self) -> Result<BoxStream<'static, Bytes>, Unavailable> {
        let (_sink, stream) = self.subscribe_with_sink().await?;
        Ok(stream)
    }

    /// Subscribe to the cluster events channel, retaining the `PubSubSink` for periodic PING
    /// keepalive heartbeats to detect silently dropped / half-open TCP connections.
    pub(crate) async fn subscribe_with_sink(
        &self,
    ) -> Result<(redis::aio::PubSubSink, BoxStream<'static, Bytes>), Unavailable> {
        let Some(guard) = self.main.tracker().begin_call() else {
            return Err(Unavailable);
        };
        let start = Instant::now();
        let channel = self.events_channel.clone();
        let res = tokio::time::timeout(self.dialer.timeout(), async {
            let mut pubsub = self.dialer.client().get_async_pubsub().await?;
            pubsub.subscribe(&channel).await?;
            Ok::<_, redis::RedisError>(pubsub)
        })
        .await;
        self.metrics.observe_cluster_redis_latency(start.elapsed());

        match res {
            Ok(Ok(pubsub)) => {
                guard.record_success();
                let (sink, stream) = pubsub.split();
                let mapped = stream
                    .map(|msg| Bytes::copy_from_slice(msg.get_payload_bytes()))
                    .boxed();
                Ok((sink, mapped))
            }
            Ok(Err(re)) => {
                self.main
                    .log_error("subscribe", &format!("pubsub error: {:?}", re.kind()));
                self.metrics.inc_cluster_redis_error("subscribe");
                if guard.record_failure() {
                    self.main.clear();
                }
                Err(Unavailable)
            }
            Err(_) => {
                self.main.log_error("subscribe", "pubsub connect timed out");
                self.metrics.inc_cluster_redis_error("subscribe");
                if guard.record_failure() {
                    self.main.clear();
                }
                Err(Unavailable)
            }
        }
    }

    #[inline]
    pub(crate) fn command_timeout(&self) -> Duration {
        self.timeout
    }
}

/// The budget for writes of the lane that this cache uses.
struct Writes(Arc<RedisStore>, L2);

impl AsRef<ByteBudget> for Writes {
    fn as_ref(&self) -> &ByteBudget {
        &self.0.lane(self.1).writes
    }
}

async fn ping(lane: &Lane) -> Result<(), Unavailable> {
    lane.run(Patience::Background, "ping", |mut conn| async move {
        let _: String = redis::cmd("PING").query_async(&mut conn).await?;
        Ok(())
    })
    .await
}

/// Asks for one byte more than allowed, which tells that there is more.
fn get_up_to(key: &str, max_bytes: usize) -> redis::Cmd {
    let mut command = redis::cmd("GETRANGE");
    command.arg(key).arg(0).arg(max_bytes);
    command
}

/// The answer to [`get_up_to`], unless there is no value or a larger one.
fn complete(raw: Vec<u8>, max_bytes: usize) -> Option<Bytes> {
    (1..=max_bytes)
        .contains(&raw.len())
        .then(|| Bytes::from(raw))
}

/// The certificate authorities to trust instead of the public ones, also as the file has them.
fn read_ca(cfg: &ClusterRedisConfig) -> Result<Option<(TrustedRoots, Vec<u8>)>, ConfigError> {
    let Some(path) = &cfg.ca_file else {
        return Ok(None);
    };
    let label = "cluster.redis.ca_file";
    let max_bytes = crate::tls::MAX_TLS_FILE_BYTES as u64;
    let pem = crate::util::read_bounded_regular_file(path.as_ref(), label, max_bytes, true);
    let pem = pem.map_err(|e| ConfigError::Compile(e.to_string()))?;
    let roots = TrustedRoots::from_pem(&pem)
        .map_err(|reason| ConfigError::Compile(format!("{label} '{path}' {reason}")))?;
    Ok(Some((roots, pem)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::ids::id_hash;

    #[test]
    fn id_hash_is_stable_and_length_prefixed() {
        let h1 = id_hash(&[b"ab", b"c"]);
        let h2 = id_hash(&[b"a", b"bc"]);
        assert_ne!(h1, h2);
        assert_eq!(h1.len(), 32);
        assert_eq!(h2.len(), 32);
        assert!(h1
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(h1, id_hash(&[b"ab", b"c"]));
    }

    #[test]
    fn key_layout_uses_hash_tag() {
        let cfg = ClusterRedisConfig {
            url: "redis://127.0.0.1:6379".to_string(),
            key_prefix: "p:".to_string(),
            ..Default::default()
        };
        let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).unwrap();
        assert_eq!(store.key("rl", "abc", ":1.2.3.4"), "p:rl:{abc}:1.2.3.4");
        assert_eq!(store.channel(), "p:events");
    }

    #[test]
    fn tracker_trips_after_three_failures_and_backs_off() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let now_clone = Arc::clone(&now);
        let metrics = Arc::new(Metrics::new());
        let tracker = AvailabilityTracker::with_clock("", Some(Arc::clone(&metrics)), move || {
            *now_clone.lock()
        });

        assert!(tracker.is_available());

        // 2 failures do not trip; 1 success resets consecutive failure count
        tracker.record_failure();
        assert!(tracker.is_available());
        tracker.record_failure();
        assert!(tracker.is_available());
        tracker.record_success();
        assert!(tracker.is_available());

        // After reset, 2 more failures still do not trip; 3rd trips
        tracker.record_failure();
        tracker.record_failure();
        assert!(tracker.is_available());
        tracker.record_failure();
        assert!(!tracker.is_available());

        // Before 1s backoff expires, calls are skipped immediately
        assert!(tracker.begin_call().is_none());
        *now.lock() += Duration::from_millis(999);
        assert!(tracker.begin_call().is_none());

        // At 1s, a single probe is allowed; failing it doubles backoff to 2s
        *now.lock() += Duration::from_millis(1);
        let probe = tracker.begin_call().expect("1s probe allowed");
        assert!(tracker.begin_call().is_none(), "concurrent probe blocked");
        probe.record_failure();
        assert!(!tracker.is_available());

        // Verify exponential backoff: 2s -> 4s -> 8s -> 16s -> 30s -> 30s (cap)
        for expected_secs in [2u64, 4, 8, 16, 30, 30] {
            *now.lock() += Duration::from_secs(expected_secs) - Duration::from_millis(1);
            assert!(
                tracker.begin_call().is_none(),
                "probe should not fire before {expected_secs}s"
            );
            *now.lock() += Duration::from_millis(1);
            let p = tracker
                .begin_call()
                .unwrap_or_else(|| panic!("probe should fire at {expected_secs}s"));
            p.record_failure();
            assert!(!tracker.is_available());
        }

        // After backoff expires, a successful probe restores availability and resets backoff
        *now.lock() += Duration::from_secs(30);
        let probe = tracker.begin_call().expect("recovery probe allowed");
        probe.record_success();
        assert!(tracker.is_available());

        // Subsequent trip starts back at 1s backoff
        for _ in 0..3 {
            tracker.record_failure();
        }
        assert!(!tracker.is_available());
        *now.lock() += Duration::from_secs(1);
        let probe = tracker.begin_call().expect("reset 1s probe allowed");
        probe.record_success();
        assert!(tracker.is_available());
    }

    #[test]
    fn tracker_non_probe_failures_after_trip_keep_backoff_and_preserve_probe() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let now_clone = Arc::clone(&now);
        let metrics = Arc::new(Metrics::new());
        let tracker = AvailabilityTracker::with_clock("", Some(Arc::clone(&metrics)), move || {
            *now_clone.lock()
        });

        // Simulate 7 concurrent regular (non-probe) calls started before Redis goes down
        let g1 = tracker.begin_call().expect("g1");
        let g2 = tracker.begin_call().expect("g2");
        let g3 = tracker.begin_call().expect("g3");
        let g4 = tracker.begin_call().expect("g4");
        let g5 = tracker.begin_call().expect("g5");
        let g6 = tracker.begin_call().expect("g6");
        let g_late = tracker.begin_call().expect("g_late");

        // First 3 failures trip the circuit with 1s backoff
        g1.record_failure();
        g2.record_failure();
        assert!(tracker.is_available());
        g3.record_failure();
        assert!(!tracker.is_available());
        assert_eq!(tracker.next_probe_delay(), Some(Duration::from_secs(1)));

        // Remaining in-flight non-probe failures must NOT escalate backoff past 1s
        g4.record_failure();
        g5.record_failure();
        g6.record_failure();
        assert!(!tracker.is_available());
        assert_eq!(
            tracker.next_probe_delay(),
            Some(Duration::from_secs(1)),
            "non-probe failures after trip must keep backoff at 1s"
        );

        // At 1s, exactly one probe is allowed
        *now.lock() += Duration::from_secs(1);
        let probe = tracker
            .begin_call()
            .expect("1s probe must be allowed despite concurrent non-probe failures");
        assert!(
            tracker.begin_call().is_none(),
            "concurrent probe must be blocked"
        );

        // A lagging non-probe failure while the probe is in flight must NOT clear probe_in_flight
        // and must NOT escalate backoff
        g_late.record_failure();
        assert!(
            tracker.begin_call().is_none(),
            "lagging non-probe failure must not clear active probe_in_flight"
        );

        // Failing the actual probe doubles backoff from 1s to 2s and clears probe_in_flight
        probe.record_failure();
        assert_eq!(tracker.next_probe_delay(), Some(Duration::from_secs(2)));

        *now.lock() += Duration::from_secs(2);
        let probe2 = tracker
            .begin_call()
            .expect("2s probe must be allowed after 1s probe failed");
        probe2.record_success();
        assert!(tracker.is_available());
    }

    #[test]
    fn startup_warning_detects_plaintext_non_loopback_and_insecure_tls() {
        let metrics = Arc::new(Metrics::new());

        let loopback = RedisStore::prepare(
            &ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".into(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .unwrap();
        assert_eq!(loopback.startup_warning, None);

        let verified_tls = RedisStore::prepare(
            &ClusterRedisConfig {
                url: "rediss://redis.internal:6379".into(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .unwrap();
        assert_eq!(verified_tls.startup_warning, None);

        let plaintext = RedisStore::prepare(
            &ClusterRedisConfig {
                url: "redis://user:s3cret@redis.internal:6379".into(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .unwrap();
        assert_eq!(
            plaintext.startup_warning,
            Some(StartupWarning::PlaintextNonLoopback(
                "redis://[REDACTED]@redis.internal:6379".into()
            ))
        );

        let insecure = RedisStore::prepare(
            &ClusterRedisConfig {
                url: "rediss://user:s3cret@redis.internal:6379/#insecure".into(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .unwrap();
        assert_eq!(
            insecure.startup_warning,
            Some(StartupWarning::InsecureTls(
                "rediss://[REDACTED]@redis.internal:6379/#insecure".into()
            ))
        );
    }

    #[test]
    fn tracker_redis_up_metric_stays_consistent_with_tripped_state() {
        use std::sync::Barrier;

        let metrics = Arc::new(Metrics::new());
        let tracker = Arc::new(AvailabilityTracker::new("", Some(Arc::clone(&metrics))));
        tracker.record_success();
        assert!(metrics.is_cluster_redis_up());

        // Hammer concurrent record_success and 3x record_failure across threads.
        // Because set_cluster_redis_up runs inside the tracker mutex, once all threads
        // complete a round the gauge must always agree with tracker.is_available().
        for _ in 0..200 {
            let barrier = Arc::new(Barrier::new(4));
            let mut handles = Vec::new();
            for i in 0..4 {
                let t = Arc::clone(&tracker);
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    if i == 0 {
                        t.record_success();
                    } else {
                        t.record_failure();
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            assert_eq!(
                metrics.is_cluster_redis_up(),
                tracker.is_available(),
                "axle_cluster_redis_up must never disagree with tracker tripped state"
            );
            // Reset to known-good for next round
            tracker.record_success();
            assert!(metrics.is_cluster_redis_up());
            assert!(tracker.is_available());
        }
    }

    #[test]
    fn writes_on_the_way_are_bounded_by_their_size() {
        let cfg = ClusterRedisConfig {
            url: "redis://127.0.0.1:6379".into(),
            ..Default::default()
        };
        let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).unwrap();
        const MIB: usize = 1024 * 1024;
        let fill = |cache, size| -> Vec<_> {
            std::iter::from_fn(|| store.reserve_write(cache, size)).collect()
        };
        let large = fill(L2::Responses, MIB);
        assert_eq!(large.len(), 15);
        // Introspection results are not affected.
        assert_eq!(fill(L2::Introspection, 64 * 1024).len(), 240);
        drop(large);
        assert_eq!(fill(L2::Responses, 0).len(), 4096);
        assert!(store.reserve_write(L2::Responses, 100 * MIB).is_some());
    }

    #[tokio::test]
    async fn gcra_batch_anchored_adds_elapsed_time_since_age_base_and_across_noscript() {
        let Ok(url) = std::env::var("AXLE_TEST_REDIS_URL") else {
            return;
        };
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let store = RedisStore::new(
            &ClusterRedisConfig {
                url: url.clone(),
                key_prefix: format!("axleunit:{unique}:"),
                timeout: Duration::from_secs(1),
                pool_size: 2,
                ..Default::default()
            },
            Arc::new(Metrics::new()),
        )
        .expect("redis store");

        // Flush Redis script cache to exercise the NOSCRIPT reload + refreshed send_time path.
        let raw_client = redis::Client::open(url.as_str()).expect("raw redis client");
        let mut conn = raw_client
            .get_multiplexed_async_connection()
            .await
            .expect("raw redis conn");
        let _: () = redis::cmd("SCRIPT")
            .arg("FLUSH")
            .query_async(&mut conn)
            .await
            .expect("SCRIPT FLUSH");

        // Prepare age_base 60ms before dispatch with earliest_age = 20ms (~80ms total age).
        let interval = Duration::from_millis(200);
        let age_base = Instant::now();
        tokio::time::sleep(Duration::from_millis(60)).await;
        let before_call = Instant::now();
        let reqs = vec![GcraRequest {
            key: store.key("rl", "anchored-noscript", ""),
            interval,
            tolerance: interval,
            count: 1,
            force: true,
            earliest_age: Duration::from_millis(20),
        }];

        let (replies, send_time) = store
            .gcra_batch_anchored(&reqs, age_base)
            .await
            .expect("gcra_batch_anchored across NOSCRIPT");
        assert_eq!(replies.len(), 1);
        assert!(replies[0].allowed);
        assert!(
            send_time >= before_call,
            "send_time must reflect dispatch after elapsed delay"
        );
        let elapsed = send_time.saturating_duration_since(age_base);
        assert!(
            elapsed >= Duration::from_millis(55),
            "expected >= 55ms elapsed before dispatch, got {elapsed:?}"
        );
        // Expected debt ~200ms - 80ms = ~120ms (well below the ~180ms unadjusted debt).
        assert!(
            replies[0].debt <= Duration::from_millis(145),
            "expected anchored debt <= 145ms (~120ms), got {:?}",
            replies[0].debt
        );
        if elapsed < Duration::from_millis(150) {
            assert!(
                replies[0].debt > Duration::ZERO,
                "expected non-zero anchored debt for elapsed={elapsed:?}"
            );
        }

        // Warm path (no NOSCRIPT): repeat with a fresh idle key and 60ms elapsed delay.
        let age_base2 = Instant::now();
        tokio::time::sleep(Duration::from_millis(60)).await;
        let before_call2 = Instant::now();
        let reqs2 = vec![GcraRequest {
            key: store.key("rl", "anchored-warm", ""),
            interval,
            tolerance: interval,
            count: 1,
            force: true,
            earliest_age: Duration::from_millis(20),
        }];
        let (replies2, send_time2) = store
            .gcra_batch_anchored(&reqs2, age_base2)
            .await
            .expect("gcra_batch_anchored warm");
        assert_eq!(replies2.len(), 1);
        assert!(replies2[0].allowed);
        assert!(send_time2 >= before_call2);
        let elapsed2 = send_time2.saturating_duration_since(age_base2);
        assert!(
            elapsed2 >= Duration::from_millis(55),
            "expected >= 55ms elapsed before warm dispatch, got {elapsed2:?}"
        );
        assert!(
            replies2[0].debt <= Duration::from_millis(145),
            "expected warm anchored debt <= 145ms (~120ms), got {:?}",
            replies2[0].debt
        );
        if elapsed2 < Duration::from_millis(150) {
            assert!(
                replies2[0].debt > Duration::ZERO,
                "expected non-zero warm anchored debt for elapsed={elapsed2:?}"
            );
        }
    }

    #[test]
    fn availability_tracker_lock_free_transitions() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let now_ref = Arc::clone(&now);
        let tracker = AvailabilityTracker::with_clock("", None, move || *now_ref.lock());

        assert!(tracker.is_available());
        // Initial dirty=true clears on first success; subsequent successes stay on lock-free fast path
        assert!(!tracker.record_success());
        assert!(!tracker.dirty.load(Ordering::Acquire));
        assert!(!tracker.record_success());

        // Trip after FAILURE_THRESHOLD consecutive failures
        for _ in 0..FAILURE_THRESHOLD {
            let g = tracker.begin_call().expect("call allowed before trip");
            g.record_failure();
        }
        assert!(!tracker.is_available());
        assert!(
            tracker.begin_call().is_none(),
            "calls must be short-circuited while backoff has not elapsed"
        );

        // Advance clock past INITIAL_BACKOFF -> single half-open probe allowed
        *now.lock() += INITIAL_BACKOFF + Duration::from_millis(10);
        let probe = tracker
            .begin_call()
            .expect("single half-open probe allowed after backoff");
        assert!(
            tracker.begin_call().is_none(),
            "second concurrent probe must be blocked while probe is in flight"
        );

        // Dropping an unfinished probe re-arms probe_in_flight
        drop(probe);
        let probe2 = tracker
            .begin_call()
            .expect("probe re-armed after previous probe dropped");
        assert!(probe2.record_success(), "probe success reports recovery");
        assert!(tracker.is_available());
        assert!(!tracker.dirty.load(Ordering::Acquire));

        // mark_dirty re-enables slow-path reset on next success
        tracker.mark_dirty();
        assert!(tracker.dirty.load(Ordering::Acquire));
        assert!(!tracker.record_success());
        assert!(!tracker.dirty.load(Ordering::Acquire));
    }
}
