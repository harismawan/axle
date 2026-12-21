use crate::config::{redact_url_userinfo, ClusterRedisConfig, ConfigError};
use crate::metrics::Metrics;
use crate::util::{is_loopback_host, LogThrottle};
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use futures_util::stream::{BoxStream, StreamExt};
use parking_lot::Mutex;
use redis::aio::MultiplexedConnection;
use redis::{AsyncConnectionConfig, ConnectionAddr, IntoConnectionInfo};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{info, warn};

const FAILURE_THRESHOLD: u32 = 3;
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
pub(crate) const MAX_IN_FLIGHT_DETACHED_WRITES: usize = 128;

const GCRA_LUA: &str = r#"
-- KEYS[1]=key ARGV: interval_us, tolerance_us, count, force(0|1), earliest_age_us(optional)
local t = redis.call('TIME'); local now = t[1]*1000000 + t[2]
local age = tonumber(ARGV[5] or 0)
if age < 0 then age = 0 elseif age > now then age = now end
local anchor = now - age
local tat = tonumber(redis.call('GET', KEYS[1]))
if not tat or tat < anchor then tat = anchor end
local new = tat + tonumber(ARGV[1])*tonumber(ARGV[3])
local allowed = 1
if ARGV[4] == '0' and new - now > tonumber(ARGV[2]) then allowed = 0; new = tat end
local debt = new - now
if debt < 0 then debt = 0 end
if allowed == 1 then
  redis.call('SET', KEYS[1], new, 'PX', math.ceil(debt/1000) + 1000)
end
return {allowed, debt}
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

#[inline]
fn duration_to_us_ceil(d: Duration) -> u64 {
    let micros = d.as_nanos().saturating_add(999) / 1_000;
    u64::try_from(micros).unwrap_or(u64::MAX)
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
    metrics: Arc<Metrics>,
    clock: Clock,
}

pub(crate) struct CallGuard<'a> {
    tracker: &'a AvailabilityTracker,
    is_probe: bool,
    completed: bool,
}

impl CallGuard<'_> {
    fn record_success(mut self) -> bool {
        self.completed = true;
        self.tracker.record_success()
    }

    fn record_failure(mut self) -> bool {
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
    pub(crate) fn new(metrics: Arc<Metrics>) -> Self {
        Self::with_clock(metrics, Instant::now)
    }

    pub(crate) fn with_clock(
        metrics: Arc<Metrics>,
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
            clock: Arc::new(clock),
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
            self.metrics.set_cluster_redis_up(true);
            (was_tripped, was_tripped || was_logged_down)
        };
        if should_log {
            info!("cluster Redis connection recovered; resuming shared state");
        }
        was_tripped
    }

    #[cfg(test)]
    pub(crate) fn record_failure(&self) {
        self.record_failure_inner(false);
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
                    self.metrics.set_cluster_redis_up(false);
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
                    self.metrics.set_cluster_redis_up(false);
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

/// Consecutive command timeouts on a single pooled slot before evicting it (detects half-open
/// blackholed TCP sockets in multi-slot pools without tearing down healthy sockets on a single
/// transient spike).
const SLOT_CONSECUTIVE_TIMEOUT_EVICT_THRESHOLD: u32 = 3;

struct SlotConn {
    conn: MultiplexedConnection,
    consecutive_timeouts: AtomicU32,
}

enum SlotConnectErr {
    LockWaitTimeout,
    ConnectTimeout,
    Redis(redis::RedisError),
}

struct PoolSlot {
    conn: ArcSwapOption<SlotConn>,
    connect_lock: AsyncMutex<()>,
}

impl PoolSlot {
    fn new() -> Self {
        Self {
            conn: ArcSwapOption::empty(),
            connect_lock: AsyncMutex::new(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StartupWarning {
    PlaintextNonLoopback(String),
    InsecureTls(String),
}

pub(crate) struct DetachedWriteGuard {
    store: Arc<RedisStore>,
}

impl Drop for DetachedWriteGuard {
    fn drop(&mut self) {
        self.store.in_flight_writes.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Timeout-bounded, fallback-aware Redis client wrapper for cluster mode.
pub struct RedisStore {
    client: redis::Client,
    conn_config: AsyncConnectionConfig,
    pool: Box<[PoolSlot]>,
    pool_epoch: AtomicU64,
    next_conn: AtomicUsize,
    in_flight_writes: AtomicUsize,
    key_prefix: String,
    events_channel: String,
    timeout: Duration,
    connect_timeout: Duration,
    gcra_script: redis::Script,
    tracker: AvailabilityTracker,
    metrics: Arc<Metrics>,
    startup_warning: Option<StartupWarning>,
    err_log_throttle: LogThrottle,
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
                redact_url_userinfo(&cfg.url)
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
                StartupWarning::PlaintextNonLoopback(redact_url_userinfo(&cfg.url).into_owned()),
            ),
            ConnectionAddr::TcpTls { insecure: true, .. } => Some(StartupWarning::InsecureTls(
                redact_url_userinfo(&cfg.url).into_owned(),
            )),
            _ => None,
        };

        let is_tls = matches!(conn_info.addr(), ConnectionAddr::TcpTls { .. });
        let client = redis::Client::open(conn_info).map_err(|_| {
            ConfigError::Compile(format!(
                "failed to configure Redis client for '{}'",
                redact_url_userinfo(&cfg.url)
            ))
        })?;

        let pool_size = cfg.pool_size.max(1);
        let pool = (0..pool_size)
            .map(|_| PoolSlot::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();

        // Give cold TCP/TLS handshakes enough budget even when per-command timeout is tight (50ms).
        let connect_timeout = if is_tls {
            cfg.timeout.max(Duration::from_secs(2))
        } else {
            cfg.timeout.max(Duration::from_millis(500))
        };
        let conn_config = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(connect_timeout))
            .set_response_timeout(Some(cfg.timeout));

        let events_channel = format!("{}events", cfg.key_prefix);
        let tracker = AvailabilityTracker::new(Arc::clone(&metrics));

        Ok(Arc::new(Self {
            client,
            conn_config,
            pool,
            pool_epoch: AtomicU64::new(0),
            next_conn: AtomicUsize::new(0),
            in_flight_writes: AtomicUsize::new(0),
            key_prefix: cfg.key_prefix.clone(),
            events_channel,
            timeout: cfg.timeout,
            connect_timeout,
            gcra_script: redis::Script::new(GCRA_LUA),
            tracker,
            metrics,
            startup_warning,
            err_log_throttle: LogThrottle::new(10),
        }))
    }

    /// Commit a prepared `RedisStore`: reset `axle_cluster_redis_up` to `0` until the first
    /// successful Redis command and emit any security warnings for the configured URI.
    pub(crate) fn activate(&self) {
        self.tracker.mark_dirty();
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
                    "cluster.redis.url disables TLS certificate verification (#insecure); do not use in production"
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

    /// Reserve one bounded in-flight detached L2 write slot, returning `None` when saturated.
    pub(crate) fn try_acquire_detached_write(self: &Arc<Self>) -> Option<DetachedWriteGuard> {
        let mut cur = self.in_flight_writes.load(Ordering::Acquire);
        loop {
            if cur >= MAX_IN_FLIGHT_DETACHED_WRITES {
                return None;
            }
            match self.in_flight_writes.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(DetachedWriteGuard {
                        store: Arc::clone(self),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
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

    /// Return `true` when the availability tracker has not tripped to fallback mode.
    pub fn is_available(&self) -> bool {
        self.tracker.is_available()
    }

    pub(crate) fn next_probe_delay(&self) -> Option<Duration> {
        self.tracker.next_probe_delay()
    }

    async fn get_or_connect(
        &self,
        idx: usize,
        force_fresh: bool,
    ) -> Result<Arc<SlotConn>, SlotConnectErr> {
        let slot = &self.pool[idx];
        if !force_fresh {
            if let Some(entry) = slot.conn.load_full() {
                return Ok(entry);
            }
        }
        let deadline = tokio::time::Instant::now() + self.connect_timeout;
        let _connect_guard = tokio::time::timeout_at(deadline, slot.connect_lock.lock())
            .await
            .map_err(|_| SlotConnectErr::LockWaitTimeout)?;
        if force_fresh {
            slot.conn.store(None);
        } else {
            if let Some(entry) = slot.conn.load_full() {
                return Ok(entry);
            }
            if !self.tracker.is_available() {
                // Circuit tripped while queued on `connect_lock`; bail without dialing dead Redis
                // or double-counting another failure.
                return Err(SlotConnectErr::LockWaitTimeout);
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let min_dial_budget = (self.connect_timeout / 4).min(Duration::from_millis(50));
        if remaining.is_zero() || remaining < min_dial_budget {
            // Nearly all of `connect_timeout` was consumed waiting behind another dialer; do not
            // launch a doomed short-timeout dial that would double-count failures.
            return Err(SlotConnectErr::LockWaitTimeout);
        }
        let epoch = self.pool_epoch.load(Ordering::Acquire);
        let conn = tokio::time::timeout(
            remaining,
            self.client
                .get_multiplexed_async_connection_with_config(&self.conn_config),
        )
        .await
        .map_err(|_| SlotConnectErr::ConnectTimeout)?
        .map_err(SlotConnectErr::Redis)?;
        let entry = Arc::new(SlotConn {
            conn,
            consecutive_timeouts: AtomicU32::new(0),
        });
        if self.pool_epoch.load(Ordering::Acquire) == epoch {
            slot.conn.store(Some(Arc::clone(&entry)));
        }
        Ok(entry)
    }

    fn evict_slot(&self, idx: usize, failed: &Arc<SlotConn>) {
        self.pool[idx].conn.compare_and_swap(failed, None);
    }

    fn clear_pool(&self) {
        self.pool_epoch.fetch_add(1, Ordering::AcqRel);
        for slot in &self.pool {
            slot.conn.store(None);
        }
    }

    fn clear_pool_except(&self, keep_idx: usize, keep: &Arc<SlotConn>) {
        self.pool_epoch.fetch_add(1, Ordering::AcqRel);
        for (i, slot) in self.pool.iter().enumerate() {
            if i == keep_idx {
                slot.conn.store(Some(Arc::clone(keep)));
            } else {
                slot.conn.store(None);
            }
        }
    }

    #[inline]
    fn log_redis_error_rate_limited(&self, op: &'static str, detail: &str) {
        if let Some(suppressed) = self.err_log_throttle.should_log() {
            tracing::warn!(op, error = %detail, suppressed, "cluster Redis operation failed");
        }
    }

    async fn run_op<T, F, Fut>(&self, op: &'static str, f: F) -> Result<T, Unavailable>
    where
        F: FnOnce(MultiplexedConnection) -> Fut,
        Fut: Future<Output = redis::RedisResult<T>>,
    {
        let Some(guard) = self.tracker.begin_call() else {
            return Err(Unavailable);
        };
        let is_probe = guard.is_probe;
        let idx = self.next_conn.fetch_add(1, Ordering::Relaxed) % self.pool.len();
        let start = Instant::now();
        let mut used_entry: Option<Arc<SlotConn>> = None;
        enum OpErr {
            ConnectLockWaitTimeout,
            ConnectTimeout,
            ConnectErr(redis::RedisError),
            CmdTimeout,
            CmdErr(redis::RedisError),
        }
        let res = async {
            let entry = self
                .get_or_connect(idx, is_probe)
                .await
                .map_err(|e| match e {
                    SlotConnectErr::LockWaitTimeout => OpErr::ConnectLockWaitTimeout,
                    SlotConnectErr::ConnectTimeout => OpErr::ConnectTimeout,
                    SlotConnectErr::Redis(re) => OpErr::ConnectErr(re),
                })?;
            let conn = entry.conn.clone();
            used_entry = Some(entry);
            tokio::time::timeout(self.timeout, f(conn))
                .await
                .map_err(|_| OpErr::CmdTimeout)?
                .map_err(OpErr::CmdErr)
        }
        .await;
        self.metrics.observe_cluster_redis_latency(start.elapsed());

        match res {
            Ok(val) => {
                if let Some(ref entry) = used_entry {
                    entry.consecutive_timeouts.store(0, Ordering::Relaxed);
                }
                if guard.record_success() {
                    if let Some(entry) = used_entry {
                        self.clear_pool_except(idx, &entry);
                    } else {
                        self.clear_pool();
                    }
                }
                Ok(val)
            }
            Err(OpErr::ConnectLockWaitTimeout) => {
                // Timed out waiting behind another task's in-flight dial on this slot: do not
                // double-count the same slow connect toward `FAILURE_THRESHOLD`.
                self.log_redis_error_rate_limited(op, "connect lock wait timed out");
                self.metrics.inc_cluster_redis_error(op);
                drop(guard);
                Err(Unavailable)
            }
            Err(err) => {
                // Evict immediately on broken transport or failover/role-change errors (`LOADING`,
                // `READONLY`, `MASTERDOWN`, `CLUSTERDOWN`, etc.). For timeouts (both our outer
                // `tokio::time::timeout` and `redis`'s internal response timeout), tolerate
                // isolated spikes on multiplexed sockets but evict once a slot hits consecutive
                // timeouts so half-open/blackholed TCP sockets never stay pinned in multi-slot pools.
                let is_cmd_timeout = matches!(&err, OpErr::CmdTimeout)
                    || matches!(&err, OpErr::CmdErr(re) if re.is_timeout());
                let should_evict = if is_cmd_timeout {
                    used_entry.as_ref().is_some_and(|e| {
                        e.consecutive_timeouts.fetch_add(1, Ordering::Relaxed) + 1
                            >= SLOT_CONSECUTIVE_TIMEOUT_EVICT_THRESHOLD
                    })
                } else {
                    match &err {
                        OpErr::ConnectTimeout | OpErr::ConnectErr(_) => true,
                        OpErr::ConnectLockWaitTimeout | OpErr::CmdTimeout => false,
                        OpErr::CmdErr(re) => {
                            re.is_io_error()
                                || re.is_connection_dropped()
                                || re.is_connection_refusal()
                                || re.is_unrecoverable_error()
                                || re.is_cluster_error()
                                || matches!(
                                    re.code(),
                                    Some(
                                        "LOADING"
                                            | "READONLY"
                                            | "MASTERDOWN"
                                            | "TRYAGAIN"
                                            | "CLUSTERDOWN"
                                            | "MOVED"
                                            | "ASK"
                                            | "NOAUTH"
                                            | "WRONGPASS"
                                    )
                                )
                        }
                    }
                };
                match &err {
                    OpErr::ConnectLockWaitTimeout => {}
                    OpErr::ConnectTimeout => {
                        self.log_redis_error_rate_limited(op, "connect timed out")
                    }
                    OpErr::ConnectErr(re) => self.log_redis_error_rate_limited(
                        op,
                        &format!("connect error: {:?}", re.kind()),
                    ),
                    OpErr::CmdTimeout => self.log_redis_error_rate_limited(op, "command timed out"),
                    OpErr::CmdErr(re) => self.log_redis_error_rate_limited(
                        op,
                        &format!("command error: {:?}", re.kind()),
                    ),
                }
                if should_evict {
                    if let Some(entry) = used_entry {
                        self.evict_slot(idx, &entry);
                    }
                }
                self.metrics.inc_cluster_redis_error(op);
                if guard.record_failure() {
                    self.clear_pool();
                }
                Err(Unavailable)
            }
        }
    }

    pub(crate) async fn ping(&self) -> Result<(), Unavailable> {
        self.run_op("ping", |mut conn| async move {
            let _: String = redis::cmd("PING").query_async(&mut conn).await?;
            Ok(())
        })
        .await
    }

    /// Execute the atomic Lua GCRA script using Redis `TIME` (microsecond resolution).
    pub async fn gcra(
        &self,
        key: &str,
        interval: Duration,
        tolerance: Duration,
        count: u32,
        force: bool,
    ) -> Result<GcraReply, Unavailable> {
        self.gcra_with_age(key, interval, tolerance, count, force, Duration::ZERO)
            .await
    }

    /// Execute the atomic Lua GCRA script, anchoring an idle Redis key at `now - earliest_age`
    /// (never earlier than its existing TAT).
    pub async fn gcra_with_age(
        &self,
        key: &str,
        interval: Duration,
        tolerance: Duration,
        count: u32,
        force: bool,
        earliest_age: Duration,
    ) -> Result<GcraReply, Unavailable> {
        let interval_us = u64::try_from(interval.as_micros()).unwrap_or(u64::MAX);
        let tolerance_us = u64::try_from(tolerance.as_micros()).unwrap_or(u64::MAX);
        let force_arg = if force { "1" } else { "0" };
        let age_us = duration_to_us_ceil(earliest_age);
        let key = key.to_string();
        let script = self.gcra_script.clone();

        let (allowed, debt_us): (i64, i64) = self
            .run_op("gcra", |mut conn| async move {
                script
                    .key(key)
                    .arg(interval_us)
                    .arg(tolerance_us)
                    .arg(count)
                    .arg(force_arg)
                    .arg(age_us)
                    .invoke_async(&mut conn)
                    .await
            })
            .await?;

        Ok(GcraReply {
            allowed: allowed != 0,
            debt: Duration::from_micros(debt_us.max(0) as u64),
        })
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
                let interval_us = u64::try_from(req.interval.as_micros()).unwrap_or(u64::MAX);
                let tolerance_us = u64::try_from(req.tolerance.as_micros()).unwrap_or(u64::MAX);
                let force_arg = if req.force { "1" } else { "0" };
                let age_us = duration_to_us_ceil(req.earliest_age.saturating_add(extra_age));
                pipe.cmd("EVALSHA")
                    .arg(&hash)
                    .arg(1)
                    .arg(&req.key)
                    .arg(interval_us)
                    .arg(tolerance_us)
                    .arg(req.count)
                    .arg(force_arg)
                    .arg(age_us);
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
            .map(|(allowed, debt_us)| GcraReply {
                allowed: allowed != 0,
                debt: Duration::from_micros(debt_us.max(0) as u64),
            })
            .collect();
        Ok((replies, send_time))
    }

    /// Fetch raw bytes for `key`, returning `Ok(None)` if the key does not exist.
    pub async fn get(&self, key: &str) -> Result<Option<Bytes>, Unavailable> {
        let key = key.to_string();
        let raw: Option<Vec<u8>> = self
            .run_op("get", |mut conn| async move {
                redis::cmd("GET").arg(key).query_async(&mut conn).await
            })
            .await?;
        Ok(raw.map(Bytes::from))
    }

    /// Fetch raw bytes and remaining TTL for `key` in a single Redis pipeline round-trip.
    /// Returns `Ok(None)` if the key does not exist or has no positive expiry.
    pub async fn get_with_pttl(&self, key: &str) -> Result<Option<(Bytes, Duration)>, Unavailable> {
        let mut pipe = redis::pipe();
        pipe.cmd("GET").arg(key).cmd("PTTL").arg(key);
        let (raw, pttl_ms): (Option<Vec<u8>>, i64) = self
            .run_op("get", |mut conn| async move {
                pipe.query_async(&mut conn).await
            })
            .await?;
        match raw {
            Some(bytes) if pttl_ms > 0 => Ok(Some((
                Bytes::from(bytes),
                Duration::from_millis(pttl_ms as u64),
            ))),
            _ => Ok(None),
        }
    }

    /// Store `value` at `key` with millisecond expiration `ttl`.
    pub async fn set_px(&self, key: &str, value: Bytes, ttl: Duration) -> Result<(), Unavailable> {
        let key = key.to_string();
        let px_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1);
        self.run_op("set_px", |mut conn| async move {
            redis::cmd("SET")
                .arg(key)
                .arg(value.as_ref())
                .arg("PX")
                .arg(px_ms)
                .query_async::<()>(&mut conn)
                .await
        })
        .await
    }

    /// Fetch an L2 cache entry and its remaining PTTL, evaluating `make_key` only when Redis is
    /// available and recording `component` fallback metrics when Redis is unavailable or errors out.
    pub(crate) async fn get_l2_with_fallback(
        &self,
        make_key: impl FnOnce() -> String,
        component: &'static str,
    ) -> Option<(Bytes, Duration)> {
        if !self.is_available() {
            self.metrics.inc_cluster_fallback(component);
            return None;
        }
        let key = make_key();
        match self.get_with_pttl(&key).await {
            Ok(Some(pair)) => Some(pair),
            Ok(None) => None,
            Err(_) => {
                self.metrics.inc_cluster_fallback(component);
                None
            }
        }
    }

    /// Fire-and-forget L2 cache write with availability gating, concurrency backpressure,
    /// lazy key construction and value encoding, and fallback metric recording.
    pub(crate) fn put_l2_detached(
        self: &Arc<Self>,
        make_key: impl FnOnce() -> String,
        encode: impl FnOnce() -> Option<Bytes>,
        ttl: Duration,
        component: &'static str,
    ) {
        if ttl.is_zero() {
            return;
        }
        if !self.is_available() {
            self.metrics.inc_cluster_fallback(component);
            return;
        }
        let Some(write_guard) = self.try_acquire_detached_write() else {
            self.metrics.inc_cluster_fallback(component);
            return;
        };
        let Some(encoded) = encode() else {
            return;
        };
        let key = make_key();
        let store = Arc::clone(self);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _write_guard = write_guard;
                if store.set_px(&key, encoded, ttl).await.is_err() {
                    store.metrics.inc_cluster_fallback(component);
                }
            });
        }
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
        let Some(guard) = self.tracker.begin_call() else {
            return Err(Unavailable);
        };
        let start = Instant::now();
        let channel = self.events_channel.clone();
        let res = tokio::time::timeout(self.connect_timeout, async {
            let mut pubsub = self.client.get_async_pubsub().await?;
            pubsub.subscribe(&channel).await?;
            Ok::<_, redis::RedisError>(pubsub)
        })
        .await;
        self.metrics.observe_cluster_redis_latency(start.elapsed());

        match res {
            Ok(Ok(pubsub)) => {
                if guard.record_success() {
                    self.clear_pool();
                }
                let (sink, stream) = pubsub.split();
                let mapped = stream
                    .map(|msg| Bytes::copy_from_slice(msg.get_payload_bytes()))
                    .boxed();
                Ok((sink, mapped))
            }
            Ok(Err(re)) => {
                self.log_redis_error_rate_limited(
                    "subscribe",
                    &format!("pubsub error: {:?}", re.kind()),
                );
                self.metrics.inc_cluster_redis_error("subscribe");
                if guard.record_failure() {
                    self.clear_pool();
                }
                Err(Unavailable)
            }
            Err(_) => {
                self.log_redis_error_rate_limited("subscribe", "pubsub connect timed out");
                self.metrics.inc_cluster_redis_error("subscribe");
                if guard.record_failure() {
                    self.clear_pool();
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
        let tracker =
            AvailabilityTracker::with_clock(Arc::clone(&metrics), move || *now_clone.lock());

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
        let tracker =
            AvailabilityTracker::with_clock(Arc::clone(&metrics), move || *now_clone.lock());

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
        let tracker = Arc::new(AvailabilityTracker::new(Arc::clone(&metrics)));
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
    fn detached_write_cap_bounds_concurrent_tasks() {
        let store = RedisStore::new(
            &ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".into(),
                ..Default::default()
            },
            Arc::new(Metrics::new()),
        )
        .unwrap();

        let mut guards = Vec::with_capacity(MAX_IN_FLIGHT_DETACHED_WRITES);
        for i in 0..MAX_IN_FLIGHT_DETACHED_WRITES {
            guards.push(
                store
                    .try_acquire_detached_write()
                    .unwrap_or_else(|| panic!("slot {i} should be acquired")),
            );
        }
        assert!(
            store.try_acquire_detached_write().is_none(),
            "acquiring past MAX_IN_FLIGHT_DETACHED_WRITES must fail"
        );

        // Dropping one guard releases a slot cleanly.
        guards.pop();
        let reused = store
            .try_acquire_detached_write()
            .expect("slot must reopen after guard drop");
        assert!(store.try_acquire_detached_write().is_none());

        drop(reused);
        drop(guards);
        assert_eq!(store.in_flight_writes.load(Ordering::Acquire), 0);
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
        let tracker =
            AvailabilityTracker::with_clock(Arc::new(Metrics::new()), move || *now_ref.lock());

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
