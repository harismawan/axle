use crate::cluster::store::{AvailabilityTracker, Unavailable};
use crate::metrics::Metrics;
use crate::util::LogThrottle;
use arc_swap::ArcSwapOption;
use parking_lot::Mutex;
use redis::aio::MultiplexedConnection;
use redis::{AsyncConnectionConfig, ErrorKind, ServerErrorKind};
use std::future::Future;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::warn;

/// Consecutive command timeouts on a single pooled slot before evicting it (detects half-open
/// blackholed TCP sockets in multi-slot pools without tearing down healthy sockets on a single
/// transient spike).
const SLOT_CONSECUTIVE_TIMEOUT_EVICT_THRESHOLD: u32 = 3;

/// A connection on which Redis answers with an error is only replaced once it is older than this. A new
/// one can lead to another server after a failover, but if it does not, the next will not either.
const MIN_RECONNECT_AGE: Duration = match cfg!(test) {
    true => Duration::from_millis(300),
    false => Duration::from_secs(10),
};

/// How long to leave a slot alone that could not be connected, while others are.
const SPARE_SLOT_RETRY: Duration = Duration::from_secs(5);

/// Who waits for the answer of Redis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Patience {
    /// A request, which goes on without Redis after one timeout, whatever takes that long. It is never
    /// the first to find out whether Redis is back.
    Request {
        /// When it has to end at the latest, if that is earlier. This says nothing about Redis.
        until: Option<tokio::time::Instant>,
    },
    /// A background task, which also waits for a connection.
    Background,
}

impl Patience {
    fn is_request(self) -> bool {
        matches!(self, Self::Request { .. })
    }
}

pub(super) struct SlotConn {
    conn: MultiplexedConnection,
    connected_at: Instant,
    consecutive_timeouts: AtomicU32,
}

#[derive(Clone)]
pub(super) enum DialError {
    TimedOut,
    Redis(redis::RedisError),
    ReadOnlyReplica,
}

impl DialError {
    pub(super) fn describe(&self) -> String {
        match self {
            Self::TimedOut => "connect timed out".into(),
            Self::Redis(err) => format!("connect error: {:?}", err.kind()),
            Self::ReadOnlyReplica => {
                "the server is a read-only replica; cluster.redis.url has to lead to the primary"
                    .into()
            }
        }
    }
}

/// Opens connections and checks where they lead.
pub(super) struct Dialer {
    client: redis::Client,
    config: AsyncConnectionConfig,
    timeout: Duration,
    response_timeout: Duration,
    cluster_warning: LogThrottle,
}

impl Dialer {
    pub(super) fn new(
        client: redis::Client,
        connect_timeout: Duration,
        response_timeout: Duration,
    ) -> Self {
        let config = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(connect_timeout))
            .set_response_timeout(Some(response_timeout));
        Self {
            client,
            config,
            timeout: connect_timeout,
            response_timeout,
            cluster_warning: LogThrottle::new(3600),
        }
    }

    pub(super) fn client(&self) -> &redis::Client {
        &self.client
    }

    pub(super) fn timeout(&self) -> Duration {
        self.timeout
    }

    async fn dial(&self) -> Result<MultiplexedConnection, DialError> {
        let connect = async {
            let mut conn = self.connect().await?;
            // It may take as long as the rest of connecting.
            conn.set_response_timeout(self.timeout);
            match redis::cmd("HELLO").query_async(&mut conn).await {
                Ok(answer) => self.check_role(&answer)?,
                // As some proxies do when they get a command that they do not know.
                Err(err) if err.is_connection_dropped() => conn = self.connect().await?,
                Err(err) if err.is_io_error() => return Err(DialError::Redis(err)),
                // Not allowed, or before Redis 6.2.
                Err(_) => {}
            }
            conn.set_response_timeout(self.response_timeout);
            Ok(conn)
        };
        let connected = tokio::time::timeout(self.timeout, connect).await;
        connected.map_err(|_| DialError::TimedOut)?
    }

    async fn connect(&self) -> Result<MultiplexedConnection, DialError> {
        let connect = self
            .client
            .get_multiplexed_async_connection_with_config(&self.config);
        connect.await.map_err(DialError::Redis)
    }

    fn check_role(&self, answer: &redis::Value) -> Result<(), DialError> {
        if hello_field(answer, "mode").as_deref() == Some("cluster") {
            if let Some(suppressed) = self.cluster_warning.should_log() {
                warn!(
                    suppressed,
                    "cluster.redis.url leads to a node of a Redis Cluster, which is not supported unless this node has all slots: the state of other keys is not shared between the nodes of Axle; use a single primary"
                );
            }
        }
        match hello_field(answer, "role").as_deref() {
            Some("replica" | "slave") => Err(DialError::ReadOnlyReplica),
            _ => Ok(()),
        }
    }
}

/// A text from the answer to `HELLO`, a map that is a list of names and values before RESP3.
fn hello_field(answer: &redis::Value, name: &str) -> Option<String> {
    let text = |value: &redis::Value| redis::from_redis_value_ref::<String>(value).ok();
    let is_name = |value: &redis::Value| text(value).as_deref() == Some(name);
    match answer {
        redis::Value::Array(items) => {
            let mut fields = items.as_chunks::<2>().0.iter();
            fields.find(|[k, _]| is_name(k)).and_then(|[_, v]| text(v))
        }
        redis::Value::Map(fields) => {
            let mut fields = fields.iter();
            fields.find(|(k, _)| is_name(k)).and_then(|(_, v)| text(v))
        }
        _ => None,
    }
}

type DialResult = Result<Arc<SlotConn>, DialError>;

struct Dial {
    since: Instant,
    result: watch::Receiver<Option<DialResult>>,
}

#[derive(Default)]
struct DialState {
    running: Option<Dial>,
    failed_at: Option<Instant>,
}

#[derive(Default)]
struct PoolSlot {
    conn: ArcSwapOption<SlotConn>,
    /// Only locked while there is no connection.
    dial: Mutex<DialState>,
}

struct Pool {
    slots: Box<[PoolSlot]>,
    /// Counts how often all connections were given up, so that none opened before that comes back.
    epoch: AtomicU64,
    next: AtomicUsize,
    dialer: Arc<Dialer>,
    tracker: Arc<AvailabilityTracker>,
}

impl Pool {
    fn is_connected(&self) -> bool {
        self.slots.iter().any(|slot| slot.conn.load().is_some())
    }

    fn clear(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        for slot in &self.slots {
            slot.conn.store(None);
        }
    }

    /// The attempt to connect a slot, which is started if there is none and it is time to.
    fn dial(self: &Arc<Self>, idx: usize, is_spare: bool) -> Option<Dial> {
        let mut state = self.slots[idx].dial.lock();
        if let Some(running) = &state.running {
            return Some(Dial {
                since: running.since,
                result: running.result.clone(),
            });
        }
        let is_too_early = state
            .failed_at
            .is_some_and(|failed_at| failed_at.elapsed() < SPARE_SLOT_RETRY);
        if is_spare && is_too_early {
            return None;
        }
        let (done, result) = watch::channel(None);
        let since = Instant::now();
        state.running = Some(Dial {
            since,
            result: result.clone(),
        });
        let pool = Arc::clone(self);
        // On its own, so that it goes on when nobody waits for it any more.
        tokio::spawn(async move {
            let epoch = pool.epoch.load(Ordering::Acquire);
            let dialed = pool.dialer.dial().await.map(|conn| {
                Arc::new(SlotConn {
                    conn,
                    connected_at: Instant::now(),
                    consecutive_timeouts: AtomicU32::new(0),
                })
            });
            let slot = &pool.slots[idx];
            {
                let mut state = slot.dial.lock();
                state.running = None;
                state.failed_at = dialed.is_err().then(Instant::now);
                if let Ok(conn) = &dialed {
                    if pool.epoch.load(Ordering::Acquire) == epoch {
                        slot.conn.store(Some(Arc::clone(conn)));
                    }
                }
            }
            // While others are connected, their commands tell whether Redis is available. Whoever finds
            // out whether it is back counts the failure himself.
            if dialed.is_err() && !pool.is_connected() && pool.tracker.record_failure() {
                pool.clear();
            }
            let _ = done.send(Some(dialed));
        });
        Some(Dial { since, result })
    }
}

struct Found {
    slot: usize,
    entry: Arc<SlotConn>,
    /// Whether nobody had to wait for it.
    was_ready: bool,
}

impl Found {
    fn ready(slot: usize, entry: Arc<SlotConn>) -> Self {
        Self {
            slot,
            entry,
            was_ready: true,
        }
    }
}

/// Why there is no connection to send a command on.
enum NotConnected {
    /// Told by the attempt to connect.
    Failed(DialError),
    /// Nobody knows yet.
    Pending,
}

/// Connections to Redis for one purpose, with what is known about whether they work.
pub(super) struct Lane {
    pool: Arc<Pool>,
    tracker: Arc<AvailabilityTracker>,
    timeout: Duration,
    metrics: Arc<Metrics>,
    err_log_throttle: LogThrottle,
    pub(super) reads: ByteBudget,
    pub(super) writes: ByteBudget,
}

impl Lane {
    pub(super) fn new(
        connections: usize,
        dialer: Arc<Dialer>,
        tracker: AvailabilityTracker,
        timeout: Duration,
        metrics: Arc<Metrics>,
        [reads, writes]: [ByteBudget; 2],
    ) -> Self {
        let tracker = Arc::new(tracker);
        let slots = (0..connections.max(1)).map(|_| PoolSlot::default());
        Self {
            pool: Arc::new(Pool {
                slots: slots.collect(),
                epoch: AtomicU64::new(0),
                next: AtomicUsize::new(0),
                dialer,
                tracker: Arc::clone(&tracker),
            }),
            tracker,
            timeout,
            metrics,
            err_log_throttle: LogThrottle::new(10),
            reads,
            writes,
        }
    }

    pub(super) fn tracker(&self) -> &AvailabilityTracker {
        &self.tracker
    }

    pub(super) fn clear(&self) {
        self.pool.clear();
    }

    pub(super) fn log_error(&self, op: &'static str, detail: &str) {
        if let Some(suppressed) = self.err_log_throttle.should_log() {
            let used_for = self.tracker.used_for();
            warn!(op, used_for, error = %detail, suppressed, "cluster Redis operation failed");
        }
    }

    /// A connection, and the slot it is from. Prefers any that is there to waiting for another one, which
    /// ends at `deadline` for a request.
    async fn connection(
        &self,
        patience: Patience,
        deadline: tokio::time::Instant,
    ) -> Result<Found, NotConnected> {
        let slots = &self.pool.slots;
        let first = self.pool.next.fetch_add(1, Ordering::Relaxed) % slots.len();
        if let Some(conn) = slots[first].conn.load_full() {
            return Ok(Found::ready(first, conn));
        }
        for idx in (first + 1..slots.len()).chain(0..first) {
            if let Some(conn) = slots[idx].conn.load_full() {
                self.pool.dial(first, true);
                return Ok(Found::ready(idx, conn));
            }
        }
        let Some(mut dial) = self.pool.dial(first, false) else {
            return Err(NotConnected::Pending);
        };
        // Others have waited for it long enough to know that it takes longer.
        if patience.is_request() && dial.since.elapsed() >= self.timeout {
            return Err(NotConnected::Pending);
        }
        let done = async {
            let result = dial.result.wait_for(Option::is_some).await;
            result.ok().and_then(|result| result.clone())
        };
        let done = match patience {
            Patience::Request { .. } => tokio::time::timeout_at(deadline, done).await.ok(),
            Patience::Background => Some(done.await),
        };
        match done.flatten() {
            Some(Ok(entry)) => Ok(Found {
                slot: first,
                entry,
                was_ready: false,
            }),
            Some(Err(err)) => Err(NotConnected::Failed(err)),
            None => Err(NotConnected::Pending),
        }
    }

    /// Use each connection, so that nobody closes it for being idle. One that does not work any more is
    /// given up before a request needs it.
    pub(super) async fn keep_alive(&self) {
        let pings = self
            .pool
            .slots
            .iter()
            .enumerate()
            .map(|(idx, slot)| async move {
                let Some(entry) = slot.conn.load_full() else {
                    return;
                };
                let mut conn = entry.conn.clone();
                let ping = redis::cmd("PING");
                let ping = ping.query_async::<redis::Value>(&mut conn);
                let result = tokio::time::timeout(self.timeout, ping).await;
                if Outcome::of(&entry, &result).evicts(&entry) {
                    self.pool.slots[idx].conn.compare_and_swap(&entry, None);
                }
            });
        futures_util::future::join_all(pings).await;
    }

    pub(super) async fn run<T, F, Fut>(
        &self,
        patience: Patience,
        op: &'static str,
        f: F,
    ) -> Result<T, Unavailable>
    where
        F: FnOnce(MultiplexedConnection) -> Fut,
        Fut: Future<Output = redis::RedisResult<T>>,
    {
        let guard = match patience {
            Patience::Request { .. } if !self.tracker.is_available() => None,
            _ => self.tracker.begin_call(),
        };
        let guard = guard.ok_or(Unavailable)?;
        let started = tokio::time::Instant::now();
        let own_deadline = started + self.timeout;
        let deadline = match patience {
            Patience::Request { until: Some(until) } => until.min(own_deadline),
            _ => own_deadline,
        };
        let found = match self.connection(patience, deadline).await {
            Ok(found) => found,
            Err(not_connected) => {
                self.metrics.inc_cluster_redis_error(op);
                match not_connected {
                    NotConnected::Failed(err) => {
                        self.log_error(op, &err.describe());
                        if guard.is_probe() {
                            guard.record_failure();
                        }
                    }
                    NotConnected::Pending => self.log_error(op, "not connected yet"),
                }
                return Err(Unavailable);
            }
        };
        let Found {
            slot: idx,
            entry,
            was_ready,
        } = found;
        let (started, deadline) = match (was_ready, patience) {
            (true, _) => (started, deadline),
            (false, Patience::Request { .. }) => (tokio::time::Instant::now(), deadline),
            (false, Patience::Background) => {
                let now = tokio::time::Instant::now();
                (now, now + self.timeout)
            }
        };
        let result = tokio::time::timeout_at(deadline, f(entry.conn.clone())).await;
        self.metrics
            .observe_cluster_redis_latency(started.elapsed());
        if result.is_err() && patience.is_request() && deadline < own_deadline {
            return Err(Unavailable);
        }

        let outcome = Outcome::of(&entry, &result);
        // The time was up because of the connection otherwise.
        let is_late = was_ready || patience == Patience::Background;
        let is_failure = match outcome {
            Outcome::Answered => {
                guard.record_success();
                return result.map_err(|_| Unavailable)?.map_err(|_| Unavailable);
            }
            Outcome::TimedOut { .. } => {
                self.log_error(op, "command timed out");
                is_late
            }
            Outcome::Failed(error) => {
                if let Ok(Err(err)) = &result {
                    self.log_error(op, &format!("command error: {:?}", err.kind()));
                }
                error != CommandError::OtherNode
            }
        };
        self.metrics.inc_cluster_redis_error(op);
        if outcome.evicts(&entry) || guard.is_probe() {
            self.pool.slots[idx].conn.compare_and_swap(&entry, None);
        }
        if (is_failure || guard.is_probe()) && guard.record_failure() {
            self.pool.clear();
        }
        Err(Unavailable)
    }
}

/// How a command on a connection ended.
#[derive(Clone, Copy)]
enum Outcome {
    Answered,
    TimedOut { in_a_row: u32 },
    Failed(CommandError),
}

impl Outcome {
    fn of<T>(
        entry: &SlotConn,
        result: &Result<redis::RedisResult<T>, tokio::time::error::Elapsed>,
    ) -> Self {
        let timeouts = &entry.consecutive_timeouts;
        match result {
            Ok(Ok(_)) => {
                timeouts.store(0, Ordering::Relaxed);
                Self::Answered
            }
            Ok(Err(err)) if !err.is_timeout() => Self::Failed(CommandError::of(err)),
            _ => Self::TimedOut {
                in_a_row: timeouts.fetch_add(1, Ordering::Relaxed) + 1,
            },
        }
    }

    /// Whether to replace the connection.
    fn evicts(self, entry: &SlotConn) -> bool {
        match self {
            Self::Answered => false,
            Self::TimedOut { in_a_row } => in_a_row >= SLOT_CONSECUTIVE_TIMEOUT_EVICT_THRESHOLD,
            Self::Failed(CommandError::Broken) => true,
            Self::Failed(CommandError::Refused | CommandError::OtherNode) => entry.is_old(),
        }
    }
}

impl SlotConn {
    fn is_old(&self) -> bool {
        self.connected_at.elapsed() >= MIN_RECONNECT_AGE
    }
}

/// What an error says about the connection it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandError {
    /// It is of no use any more.
    Broken,
    /// The server does not do what it is asked, for example because it became a replica.
    Refused,
    /// Only this key belongs to another node of a Redis Cluster.
    OtherNode,
}

impl CommandError {
    fn of(err: &redis::RedisError) -> Self {
        use ServerErrorKind::{Ask, CrossSlot, Moved};
        match err.kind() {
            ErrorKind::Server(Moved | Ask | CrossSlot) => Self::OtherNode,
            _ if err.is_io_error()
                || err.is_connection_dropped()
                || err.is_connection_refusal()
                || err.is_unrecoverable_error() =>
            {
                Self::Broken
            }
            _ => Self::Refused,
        }
    }
}

/// Bounds what operations that run at the same time may transfer together.
pub(super) struct ByteBudget {
    max: usize,
    used: AtomicUsize,
}

pub(super) struct ReservedBytes<L: AsRef<ByteBudget>> {
    budget: L,
    bytes: usize,
}

impl<L: AsRef<ByteBudget>> Drop for ReservedBytes<L> {
    fn drop(&mut self) {
        let budget = self.budget.as_ref();
        budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

impl AsRef<Self> for ByteBudget {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl ByteBudget {
    pub(super) fn new(max: usize) -> Self {
        Self {
            max,
            used: AtomicUsize::new(0),
        }
    }

    /// Take room for `bytes`, if there is enough. Something larger than all of it fits alone.
    pub(super) fn reserve<L: AsRef<Self>>(budget: L, bytes: usize) -> Option<ReservedBytes<L>> {
        let this = budget.as_ref();
        let take = |used: usize| {
            let total = used.saturating_add(bytes);
            (used == 0 || total <= this.max).then_some(total)
        };
        let taken = this
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, take);
        taken.is_ok().then(|| ReservedBytes { budget, bytes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::RedisStore;
    use crate::config::{ClusterHealthConfig, ClusterRedisConfig, ClusterToggle};
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;

    /// A server that answers each command with what `answer` returns for its name and the number of the
    /// connection, or closes the connection if that is empty. Returns how many connections there were.
    async fn fake_redis(
        answer: impl Fn(&str, usize) -> &'static str + Send + Sync + 'static,
    ) -> (Arc<RedisStore>, Arc<AtomicUsize>) {
        let (cfg, connections) = fake_server(Duration::from_secs(60), answer).await;
        let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).unwrap();
        (store, connections)
    }

    /// An answer that never comes.
    const NEVER: &str = "never";

    /// The same with a limit for how long a connection may be idle, without a store.
    async fn fake_server(
        idle_limit: Duration,
        answer: impl Fn(&str, usize) -> &'static str + Send + Sync + 'static,
    ) -> (ClusterRedisConfig, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let connections = Arc::clone(&count);
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let number = count.fetch_add(1, Ordering::SeqCst) + 1;
                let answer = Arc::clone(&answer);
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    loop {
                        let read = tokio::time::timeout(idle_limit, stream.read_line(&mut line));
                        if !matches!(read.await, Ok(Ok(1..))) {
                            return;
                        }
                        let args: usize = line.trim()[1..].parse().unwrap();
                        let mut name = None;
                        for _ in 0..args {
                            line.clear();
                            stream.read_line(&mut line).await.unwrap();
                            let len: usize = line.trim()[1..].parse().unwrap();
                            let mut arg = vec![0; len + 2];
                            stream.read_exact(&mut arg).await.unwrap();
                            let arg = String::from_utf8_lossy(&arg[..len]).to_uppercase();
                            name.get_or_insert(arg);
                        }
                        line.clear();
                        let answer = answer(&name.unwrap(), number);
                        if answer == NEVER {
                            std::future::pending::<()>().await;
                        }
                        let sent = stream.get_mut().write_all(answer.as_bytes()).await;
                        if answer.is_empty() || sent.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let cfg = ClusterRedisConfig {
            url: format!("redis://{addr}"),
            pool_size: 1,
            timeout: Duration::from_millis(500),
            ..Default::default()
        };
        (cfg, connections)
    }

    const READ_ONLY: &str = "-READONLY You can't write against a read only replica.\r\n";

    #[tokio::test]
    async fn an_error_leads_to_a_new_connection_only_now_and_then() {
        let (store, connections) = fake_redis(|command, connection| match (command, connection) {
            ("SET", 1) => READ_ONLY,
            _ => "+OK\r\n",
        })
        .await;
        let write = || store.set_px("k", "v".into(), Duration::from_secs(1));
        // Other commands work, so that Redis counts as available all the time.
        for _ in 0..5 {
            assert!(write().await.is_err());
            store.ping().await.unwrap();
        }
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        // A failover can have moved the name to another server by then.
        tokio::time::sleep(MIN_RECONNECT_AGE).await;
        assert!(write().await.is_err());
        assert!(write().await.is_ok());
        assert_eq!(connections.load(Ordering::SeqCst), 2);
        assert!(store.is_available());
    }

    #[tokio::test]
    async fn the_key_of_another_node_says_nothing_about_this_one() {
        let (store, connections) = fake_redis(|command, _| match command {
            "HELLO" => "*4\r\n$4\r\nmode\r\n$7\r\ncluster\r\n$4\r\nrole\r\n$6\r\nmaster\r\n",
            "SET" => "-MOVED 3999 127.0.0.1:6381\r\n",
            _ => "+OK\r\n",
        })
        .await;
        for _ in 0..10 {
            let write = store.set_px("k", "v".into(), Duration::from_secs(1));
            assert!(write.await.is_err());
        }
        assert!(store.is_available());
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    const REPLICA: &str =
        "*4\r\n$4\r\nrole\r\n$7\r\nreplica\r\n$4\r\nmode\r\n$10\r\nstandalone\r\n";

    #[tokio::test]
    async fn a_slow_answer_does_not_turn_the_check_for_replicas_off() {
        let (store, connections) = fake_redis(|command, connection| match (command, connection) {
            ("HELLO", 1) => NEVER,
            ("HELLO", _) => REPLICA,
            _ => "+OK\r\n",
        })
        .await;
        for _ in 0..3 {
            assert!(store.ping().await.is_err());
        }
        assert_eq!(connections.load(Ordering::SeqCst), 3);
        assert!(!store.is_available());
    }

    #[tokio::test]
    async fn idle_connections_are_kept_alive() {
        const IDLE_LIMIT: Duration = Duration::from_millis(600);
        let answer = |command: &str, _: usize| match command {
            "GETRANGE" => "$0\r\n\r\n",
            "PTTL" => ":-2\r\n",
            _ => "+OK\r\n",
        };
        let (redis, connections) = fake_server(IDLE_LIMIT, answer).await;
        let cfg = crate::config::ClusterConfig {
            enabled: true,
            redis: ClusterRedisConfig {
                pool_size: 6,
                ..redis
            },
            // Without the connection for events, which has pings of its own.
            circuit_breaker: ClusterToggle { enabled: false },
            health: ClusterHealthConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let metrics = Arc::new(Metrics::new());
        let handle = crate::cluster::ClusterHandle::start(&cfg, Arc::clone(&metrics)).unwrap();
        let cache = crate::cluster::ClusterCache::new(&handle, "endpoint", 1000);
        let lookups = async || {
            for _ in 0..12 {
                assert!(cache.get("key").await.is_none());
            }
        };
        lookups().await;
        // Until the slots that are still empty are connected.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let before = connections.load(Ordering::SeqCst);
        tokio::time::sleep(3 * IDLE_LIMIT).await;
        lookups().await;
        assert_eq!(connections.load(Ordering::SeqCst), before);
        let mut text = String::new();
        metrics.append_cluster_prometheus(&mut text);
        assert!(!text.contains("axle_cluster_fallback_total"), "{text}");
    }

    #[tokio::test]
    async fn a_replica_is_not_used() {
        let (store, _) = fake_redis(|command, connection| match (command, connection) {
            ("HELLO", 1..=3) => REPLICA,
            _ => "+OK\r\n",
        })
        .await;
        for _ in 0..3 {
            assert!(store.ping().await.is_err(), "although it would answer");
        }
        assert!(!store.is_available());
        // It is the primary by now.
        tokio::time::sleep(Duration::from_millis(1050)).await;
        store.ping().await.unwrap();
        assert!(store.is_available());
        assert_eq!(
            DialError::ReadOnlyReplica.describe(),
            "the server is a read-only replica; cluster.redis.url has to lead to the primary"
        );
    }

    #[tokio::test]
    async fn servers_that_do_not_tell_their_role_are_used() {
        for hello in ["-ERR unknown command\r\n", "-NOPERM no\r\n", "*0\r\n", ""] {
            let (store, connections) = fake_redis(move |command, _| match command {
                "HELLO" => hello,
                _ => "+OK\r\n",
            })
            .await;
            store.ping().await.unwrap();
            store.ping().await.unwrap();
            let expected = if hello.is_empty() { 2 } else { 1 };
            assert_eq!(connections.load(Ordering::SeqCst), expected, "{hello}");
        }
    }

    #[test]
    fn a_budget_is_shared_and_returned() {
        let budget = ByteBudget::new(100);
        let first = ByteBudget::reserve(&budget, 60).unwrap();
        assert!(ByteBudget::reserve(&budget, 41).is_none());
        let second = ByteBudget::reserve(&budget, 40).unwrap();
        assert!(ByteBudget::reserve(&budget, 1).is_none());
        drop(first);
        assert!(ByteBudget::reserve(&budget, 60).is_some());
        drop(second);
        // Larger than all of it, but alone.
        let large = ByteBudget::reserve(&budget, 1000).unwrap();
        assert!(ByteBudget::reserve(&budget, 0).is_none());
        drop(large);
        assert_eq!(budget.used.load(Ordering::SeqCst), 0);
    }
}
