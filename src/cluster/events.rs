use crate::cluster::RedisStore;
use crate::metrics::Metrics;
use crate::middleware::circuit_breaker::CircuitBreaker;
use crate::middleware::health::HostHealthPool;
use crate::util::LogThrottle;
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use futures_util::StreamExt;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info};

enum ClusterSinkTarget {
    Bus(Weak<EventBus>),
    #[cfg(test)]
    Test(Arc<dyn Fn(ClusterEvent) + Send + Sync>),
}

struct ClusterSinkInner {
    id: String,
    target: ClusterSinkTarget,
}

/// Lock-free optional cluster event sink shared by `CircuitBreaker` and `HostHealthPool`.
/// Uses a `Weak<EventBus>` so carried-over middleware never pins an old `ClusterHandle` across reloads.
pub(crate) struct ClusterEventSink(ArcSwapOption<ClusterSinkInner>);

impl ClusterEventSink {
    #[inline]
    pub(crate) fn empty() -> Self {
        Self(ArcSwapOption::empty())
    }

    pub(crate) fn attach(&self, id: String, bus: &Arc<EventBus>) {
        self.0.store(Some(Arc::new(ClusterSinkInner {
            id,
            target: ClusterSinkTarget::Bus(Arc::downgrade(bus)),
        })));
    }

    #[cfg(test)]
    pub(crate) fn attach_test(
        &self,
        id: String,
        sink: impl Fn(ClusterEvent) + Send + Sync + 'static,
    ) {
        self.0.store(Some(Arc::new(ClusterSinkInner {
            id,
            target: ClusterSinkTarget::Test(Arc::new(sink)),
        })));
    }

    pub(crate) fn detach(&self) {
        self.0.store(None);
    }

    #[inline]
    pub(crate) fn is_attached(&self) -> bool {
        self.0.load().is_some()
    }

    #[inline]
    pub(crate) fn emit_with(&self, build: impl FnOnce(String) -> ClusterEvent) {
        let guard = self.0.load();
        let Some(sink) = guard.as_deref() else {
            return;
        };
        match &sink.target {
            ClusterSinkTarget::Bus(weak) => {
                if let Some(bus) = weak.upgrade() {
                    bus.emit(build(sink.id.clone()));
                }
            }
            #[cfg(test)]
            ClusterSinkTarget::Test(f) => f(build(sink.id.clone())),
        }
    }
}

struct WeakRegistry<T> {
    inner: Mutex<HashMap<String, Weak<T>>>,
}

impl<T> WeakRegistry<T> {
    fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Insert `weak` under `id`, pruning dead entries; returns `true` if the exact same
    /// pointer was already registered under `id`.
    fn insert(&self, id: String, weak: Weak<T>) -> bool {
        let mut map = self.inner.lock();
        map.retain(|_, w| w.strong_count() > 0);
        let same = map.get(&id).is_some_and(|prev| prev.ptr_eq(&weak));
        map.insert(id, weak);
        same
    }

    fn live_count(&self) -> usize {
        self.inner
            .lock()
            .values()
            .filter(|w| w.strong_count() > 0)
            .count()
    }

    fn lookup(&self, id: &str) -> Option<Arc<T>> {
        let mut map = self.inner.lock();
        match map.get(id) {
            Some(w) => match w.upgrade() {
                Some(v) => Some(v),
                None => {
                    map.remove(id);
                    None
                }
            },
            None => None,
        }
    }

    fn snapshot_live(&self) -> Vec<(String, Weak<T>)> {
        let mut map = self.inner.lock();
        map.retain(|_, w| w.strong_count() > 0);
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}

const EVENT_CHANNEL_CAPACITY: usize = 1024;
const DECODE_LOG_INTERVAL: Duration = Duration::from_secs(10);
const SUBSCRIBER_INITIAL_RETRY_DELAY: Duration = Duration::from_millis(50);
const MIN_BACKOFF_SLEEP: Duration = Duration::from_millis(10);

/// Cluster-wide state propagation event broadcast over Redis pub/sub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClusterEvent {
    CbOpen {
        id: String,
        timeout_ms: u64,
    },
    CbClose {
        id: String,
    },
    HostEject {
        id: String,
        host: String,
        for_ms: u64,
    },
    HostDown {
        id: String,
        host: String,
        for_ms: u64,
    },
    HostUp {
        id: String,
        host: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EventEnvelope {
    o: u64,
    e: ClusterEvent,
}

enum DecodeOutcome {
    Event(ClusterEvent),
    OwnOrigin,
    Malformed(serde_json::Error),
}

fn decode_envelope(payload: &[u8], own_instance_id: u64) -> DecodeOutcome {
    match serde_json::from_slice::<EventEnvelope>(payload) {
        Ok(env) if env.o == own_instance_id => DecodeOutcome::OwnOrigin,
        Ok(env) => DecodeOutcome::Event(env.e),
        Err(err) => DecodeOutcome::Malformed(err),
    }
}

/// Non-blocking cluster event bus for propagating circuit breaker and host health state.
pub struct EventBus {
    tx: mpsc::Sender<ClusterEvent>,
    store: Arc<RedisStore>,
    metrics: Arc<Metrics>,
    breakers: WeakRegistry<CircuitBreaker>,
    pools: WeakRegistry<HostHealthPool>,
    ignored_open_throttle: LogThrottle,
}

impl EventBus {
    pub(crate) fn new(
        store: Arc<RedisStore>,
        metrics: Arc<Metrics>,
    ) -> (Arc<Self>, mpsc::Receiver<ClusterEvent>) {
        let (tx, rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let bus = Arc::new(Self {
            tx,
            store,
            metrics,
            breakers: WeakRegistry::new(),
            pools: WeakRegistry::new(),
            ignored_open_throttle: LogThrottle::new(60),
        });
        (bus, rx)
    }

    /// Queue an event for asynchronous publication without ever blocking the caller.
    /// Drops the event and increments `axle_cluster_events_dropped_total` if the queue is full.
    pub fn emit(&self, ev: ClusterEvent) {
        match self.tx.try_send(ev) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics.inc_cluster_event_dropped();
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    /// Register a circuit breaker under `id` using a `Weak` reference (replacing any prior entry
    /// on reload) and spawn a one-shot task to inherit any currently open marker from Redis.
    pub fn register_breaker(&self, id: String, cb: &Arc<CircuitBreaker>) {
        let weak = Arc::downgrade(cb);
        let already_registered = self.breakers.insert(id.clone(), weak.clone());
        if !already_registered {
            cb.start_observing();
        }

        if !already_registered && tokio::runtime::Handle::try_current().is_ok() {
            let store = Arc::clone(&self.store);
            let key = store.key("cb", &id, "");
            tokio::spawn(async move {
                if let Ok(Some(remaining)) = store.pttl(&key).await {
                    if !remaining.is_zero() {
                        if let Some(breaker) = weak.upgrade() {
                            breaker.open_as_told(remaining);
                        }
                    }
                }
            });
        }
    }

    /// Note which backends the requests of this node reach.
    pub(crate) fn observe_breakers(&self) {
        for (_, weak) in self.breakers.snapshot_live() {
            if let Some(breaker) = weak.upgrade() {
                breaker.observe();
            }
        }
    }

    /// Register a host health pool under `id` using a `Weak` reference (replacing any prior entry
    /// on reload).
    pub fn register_pool(&self, id: String, pool: &Arc<HostHealthPool>) {
        self.pools.insert(id, Arc::downgrade(pool));
    }

    /// Re-sync PTTL open markers for all currently live registered circuit breakers
    /// (invoked after every Pub/Sub reconnect so missed `CbOpen` events are recovered).
    pub(crate) async fn resync_breakers(&self) {
        let snapshot = self.breakers.snapshot_live();
        for (id, weak) in snapshot {
            let Some(breaker) = weak.upgrade() else {
                continue;
            };
            let key = self.store.key("cb", &id, "");
            if let Ok(Some(remaining)) = self.store.pttl(&key).await {
                if !remaining.is_zero() {
                    breaker.open_as_told(remaining);
                }
            }
        }
    }

    /// Number of currently live circuit breakers registered on this bus.
    pub fn registered_breaker_count(&self) -> usize {
        self.breakers.live_count()
    }

    /// Number of currently live host health pools registered on this bus.
    pub fn registered_pool_count(&self) -> usize {
        self.pools.live_count()
    }

    pub(crate) fn dispatch(&self, ev: ClusterEvent) {
        match ev {
            ClusterEvent::CbOpen { id, timeout_ms } => {
                if let Some(cb) = self.breakers.lookup(&id) {
                    if cb.open_as_told(Duration::from_millis(timeout_ms)) {
                        if let Some(suppressed) = self.ignored_open_throttle.should_log() {
                            info!(
                                breaker = %id,
                                suppressed,
                                "another node opened its circuit breaker, but requests of this node succeed, so it is not followed; the other node may have a problem of its own"
                            );
                        }
                    }
                }
            }
            ClusterEvent::CbClose { id } => {
                if let Some(cb) = self.breakers.lookup(&id) {
                    cb.close_as_told();
                }
            }
            ClusterEvent::HostEject { id, host, for_ms } => {
                if let Some(pool) = self.pools.lookup(&id) {
                    let _ = pool.apply_remote_ejection(&host, Duration::from_millis(for_ms));
                }
            }
            ClusterEvent::HostDown { id, host, for_ms } => {
                if let Some(pool) = self.pools.lookup(&id) {
                    let _ = pool.apply_remote_host_down(&host, Duration::from_millis(for_ms));
                }
            }
            ClusterEvent::HostUp { id, host } => {
                if let Some(pool) = self.pools.lookup(&id) {
                    pool.clear_remote_ejection(&host);
                }
            }
        }
    }
}

pub(crate) fn spawn_publisher_task(
    store: Arc<RedisStore>,
    mut rx: mpsc::Receiver<ClusterEvent>,
    instance_id: u64,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev {
                ClusterEvent::CbOpen { ref id, timeout_ms } => {
                    let key = store.key("cb", id, "");
                    let ttl = Duration::from_millis(timeout_ms.max(1));
                    let _ = store.set_px(&key, Bytes::from_static(b"1"), ttl).await;
                }
                ClusterEvent::CbClose { ref id } => {
                    let key = store.key("cb", id, "");
                    let _ = store.del(&key).await;
                }
                _ => {}
            }
            let envelope = EventEnvelope {
                o: instance_id,
                e: ev,
            };
            if let Ok(payload) = serde_json::to_vec(&envelope) {
                let _ = store.publish(Bytes::from(payload)).await;
            }
        }
    })
}

pub(crate) fn spawn_breaker_observer_task(events: Weak<EventBus>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let Some(bus) = events.upgrade() else {
                return;
            };
            bus.observe_breakers();
        }
    })
}

const SUBSCRIBER_PING_INTERVAL: Duration = Duration::from_secs(15);

pub(crate) fn spawn_subscriber_task(
    store: Arc<RedisStore>,
    events: Weak<EventBus>,
    instance_id: u64,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let decode_log_throttle = LogThrottle::new(DECODE_LOG_INTERVAL.as_secs());

        const SUBSCRIBER_MAX_RETRY_DELAY: Duration = Duration::from_secs(30);
        const HEALTHY_STREAM_THRESHOLD: Duration = Duration::from_secs(5);
        let mut local_backoff = SUBSCRIBER_INITIAL_RETRY_DELAY;
        loop {
            if events.strong_count() == 0 {
                break;
            }
            let mut stream_healthy = false;
            if let Ok((mut sink, mut stream)) = store.subscribe_with_sink().await {
                let connected_at = Instant::now();
                // Re-sync circuit breaker open markers on every successful (re)subscribe.
                if let Some(bus) = events.upgrade() {
                    bus.resync_breakers().await;
                } else {
                    return;
                }

                let mut ping_interval = tokio::time::interval(SUBSCRIBER_PING_INTERVAL);
                ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ping_interval.tick().await;
                let ping_timeout = store.command_timeout().max(Duration::from_secs(2));

                loop {
                    tokio::select! {
                        next_item = stream.next() => {
                            let Some(payload) = next_item else {
                                break;
                            };
                            stream_healthy = true;
                            let Some(bus) = events.upgrade() else {
                                return;
                            };
                            match decode_envelope(&payload, instance_id) {
                                DecodeOutcome::Event(ev) => bus.dispatch(ev),
                                DecodeOutcome::OwnOrigin => {}
                                DecodeOutcome::Malformed(err) => {
                                    if let Some(suppressed) = decode_log_throttle.should_log() {
                                        debug!(
                                            error = %err,
                                            suppressed,
                                            "ignoring undecodable cluster event payload"
                                        );
                                    }
                                }
                            }
                        }
                        _ = ping_interval.tick() => {
                            if events.strong_count() == 0 {
                                return;
                            }
                            let ping_res = tokio::time::timeout(
                                ping_timeout,
                                sink.ping::<redis::Value>(),
                            )
                            .await;
                            if !matches!(ping_res, Ok(Ok(_))) {
                                debug!("cluster Pub/Sub heartbeat PING failed; reconnecting");
                                break;
                            }
                            stream_healthy = true;
                        }
                    }
                }
                if connected_at.elapsed() >= HEALTHY_STREAM_THRESHOLD {
                    stream_healthy = true;
                }
            }
            if stream_healthy {
                local_backoff = SUBSCRIBER_INITIAL_RETRY_DELAY;
            }
            let delay = store
                .next_probe_delay()
                .unwrap_or(local_backoff)
                .max(local_backoff)
                .max(MIN_BACKOFF_SLEEP);
            if !stream_healthy {
                local_backoff = (local_backoff * 2).min(SUBSCRIBER_MAX_RETRY_DELAY);
            }
            tokio::time::sleep(delay).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CircuitBreakerConfig, ClusterRedisConfig};

    fn dummy_store(metrics: Arc<Metrics>) -> Arc<RedisStore> {
        RedisStore::new(
            &ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".to_string(),
                ..Default::default()
            },
            metrics,
        )
        .expect("dummy store")
    }

    #[test]
    fn event_wire_format_roundtrip() {
        let cases = vec![
            (
                ClusterEvent::CbOpen {
                    id: "cb1".to_string(),
                    timeout_ms: 5000,
                },
                r#"{"o":42,"e":{"t":"cb_open","id":"cb1","timeout_ms":5000}}"#,
            ),
            (
                ClusterEvent::CbClose {
                    id: "cb1".to_string(),
                },
                r#"{"o":42,"e":{"t":"cb_close","id":"cb1"}}"#,
            ),
            (
                ClusterEvent::HostEject {
                    id: "p1".to_string(),
                    host: "http://10.0.0.1:8080".to_string(),
                    for_ms: 30000,
                },
                r#"{"o":42,"e":{"t":"host_eject","id":"p1","host":"http://10.0.0.1:8080","for_ms":30000}}"#,
            ),
            (
                ClusterEvent::HostDown {
                    id: "p1".to_string(),
                    host: "http://10.0.0.1:8080".to_string(),
                    for_ms: 15000,
                },
                r#"{"o":42,"e":{"t":"host_down","id":"p1","host":"http://10.0.0.1:8080","for_ms":15000}}"#,
            ),
            (
                ClusterEvent::HostUp {
                    id: "p1".to_string(),
                    host: "http://10.0.0.1:8080".to_string(),
                },
                r#"{"o":42,"e":{"t":"host_up","id":"p1","host":"http://10.0.0.1:8080"}}"#,
            ),
        ];

        for (ev, expected_json) in cases {
            let env = EventEnvelope {
                o: 42,
                e: ev.clone(),
            };
            let raw = serde_json::to_string(&env).expect("serialize");
            assert_eq!(raw, expected_json);

            match decode_envelope(raw.as_bytes(), 99) {
                DecodeOutcome::Event(decoded) => assert_eq!(decoded, ev),
                _ => panic!("expected decoded event for {expected_json}"),
            }
        }
    }

    #[test]
    fn decode_ignores_own_origin_and_malformed() {
        let env = EventEnvelope {
            o: 7,
            e: ClusterEvent::CbClose {
                id: "abc".to_string(),
            },
        };
        let raw = serde_json::to_vec(&env).unwrap();
        assert!(matches!(decode_envelope(&raw, 7), DecodeOutcome::OwnOrigin));
        assert!(matches!(
            decode_envelope(b"not-valid-json", 7),
            DecodeOutcome::Malformed(_)
        ));
        assert!(matches!(
            decode_envelope(br#"{"o":8,"e":{"t":"unknown_variant"}}"#, 7),
            DecodeOutcome::Malformed(_)
        ));
    }

    #[test]
    fn emit_drops_and_counts_metric_when_channel_full() {
        let metrics = Arc::new(Metrics::new());
        let store = dummy_store(Arc::clone(&metrics));
        let (bus, _rx) = EventBus::new(store, Arc::clone(&metrics));

        for i in 0..EVENT_CHANNEL_CAPACITY {
            bus.emit(ClusterEvent::CbClose {
                id: format!("id-{i}"),
            });
        }
        let mut prom_before = String::new();
        metrics.append_cluster_prometheus(&mut prom_before);
        assert!(
            prom_before.contains("axle_cluster_events_dropped_total 0\n"),
            "no events should be dropped before capacity is reached:\n{prom_before}"
        );

        // Next 3 events must be dropped without blocking
        for i in 0..3 {
            bus.emit(ClusterEvent::CbClose {
                id: format!("overflow-{i}"),
            });
        }
        let mut prom_after = String::new();
        metrics.append_cluster_prometheus(&mut prom_after);
        assert!(
            prom_after.contains("axle_cluster_events_dropped_total 3\n"),
            "expected 3 dropped events in metrics:\n{prom_after}"
        );
    }

    #[test]
    fn breaker_sink_does_not_hold_strong_ref_to_event_bus() {
        let metrics = Arc::new(Metrics::new());
        let store = dummy_store(Arc::clone(&metrics));
        let (bus, _rx) = EventBus::new(store, metrics);
        let weak_bus = Arc::downgrade(&bus);

        let cb = Arc::new(CircuitBreaker::from_config(&CircuitBreakerConfig {
            max_errors: 1,
            timeout: Duration::from_secs(5),
            ..Default::default()
        }));
        cb.attach_cluster(&bus, "weak-test".to_string());
        bus.register_breaker("weak-test".to_string(), &cb);

        drop(bus);
        assert!(
            weak_bus.upgrade().is_none(),
            "attached CircuitBreaker must not keep EventBus alive"
        );

        // Tripping after EventBus drop must not panic
        cb.acquire().unwrap().record_failure();
        assert!(cb.is_open());
    }

    #[test]
    fn register_breaker_uses_weak_and_replaces_on_reload() {
        let metrics = Arc::new(Metrics::new());
        let store = dummy_store(Arc::clone(&metrics));
        let (bus, _rx) = EventBus::new(store, metrics);

        let cb1 = Arc::new(CircuitBreaker::from_config(&CircuitBreakerConfig {
            max_errors: 2,
            timeout: Duration::from_secs(5),
            ..Default::default()
        }));
        bus.register_breaker("id1".to_string(), &cb1);
        assert_eq!(bus.registered_breaker_count(), 1);

        let cb2 = Arc::new(CircuitBreaker::from_config(&CircuitBreakerConfig {
            max_errors: 2,
            timeout: Duration::from_secs(5),
            ..Default::default()
        }));
        bus.register_breaker("id1".to_string(), &cb2);
        assert_eq!(bus.registered_breaker_count(), 1);

        bus.dispatch(ClusterEvent::CbOpen {
            id: "id1".to_string(),
            timeout_ms: 5000,
        });
        assert!(!cb1.is_open(), "replaced breaker must not receive events");
        assert!(cb2.is_open(), "replacement breaker must receive CbOpen");

        drop(cb2);
        assert_eq!(bus.registered_breaker_count(), 0);
        // Dispatching to a dropped breaker prunes it cleanly
        bus.dispatch(ClusterEvent::CbClose {
            id: "id1".to_string(),
        });
    }

    #[test]
    fn pool_sink_does_not_hold_strong_ref_to_event_bus() {
        use crate::middleware::health::HostSlot;

        let metrics = Arc::new(Metrics::new());
        let store = dummy_store(Arc::clone(&metrics));
        let (bus, _rx) = EventBus::new(store, metrics);
        let weak_bus = Arc::downgrade(&bus);

        let s1 = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2 = Arc::new(HostSlot::new("http://h2".into(), None));
        let pool = Arc::new(HostHealthPool::new(vec![s1, s2], None, None));
        pool.attach_cluster(&bus, "pool-weak".to_string(), 50);
        bus.register_pool("pool-weak".to_string(), &pool);

        drop(bus);
        assert!(
            weak_bus.upgrade().is_none(),
            "attached HostHealthPool must not keep EventBus alive"
        );
    }

    #[test]
    fn register_pool_dispatches_host_events_and_replaces_on_reload() {
        use crate::middleware::health::HostSlot;

        let metrics = Arc::new(Metrics::new());
        let store = dummy_store(Arc::clone(&metrics));
        let (bus, _rx) = EventBus::new(store, metrics);

        let s1_a = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2_a = Arc::new(HostSlot::new("http://h2".into(), None));
        let pool1 = Arc::new(HostHealthPool::new(
            vec![Arc::clone(&s1_a), Arc::clone(&s2_a)],
            None,
            None,
        ));
        bus.register_pool("p1".to_string(), &pool1);
        assert_eq!(bus.registered_pool_count(), 1);

        let s1_b = Arc::new(HostSlot::new("http://h1".into(), None));
        let s2_b = Arc::new(HostSlot::new("http://h2".into(), None));
        let pool2 = Arc::new(HostHealthPool::new(
            vec![Arc::clone(&s1_b), Arc::clone(&s2_b)],
            None,
            None,
        ));
        bus.register_pool("p1".to_string(), &pool2);
        assert_eq!(bus.registered_pool_count(), 1);

        bus.dispatch(ClusterEvent::HostEject {
            id: "p1".to_string(),
            host: "http://h1".to_string(),
            for_ms: 10_000,
        });
        assert!(
            s1_a.is_available(pool1.now_ms()),
            "replaced pool must not receive events"
        );
        assert!(
            !s1_b.is_available(pool2.now_ms()),
            "replacement pool must apply HostEject"
        );

        // HostUp clears the 10s remote ejection immediately
        bus.dispatch(ClusterEvent::HostUp {
            id: "p1".to_string(),
            host: "http://h1".to_string(),
        });
        assert!(
            s1_b.is_available(pool2.now_ms()),
            "HostUp must clear remote ejection immediately"
        );

        // HostDown also applies remote ejection
        bus.dispatch(ClusterEvent::HostDown {
            id: "p1".to_string(),
            host: "http://h1".to_string(),
            for_ms: 5_000,
        });
        assert!(
            !s1_b.is_available(pool2.now_ms()),
            "HostDown must apply remote ejection"
        );

        drop(pool2);
        assert_eq!(bus.registered_pool_count(), 0);
        bus.dispatch(ClusterEvent::HostUp {
            id: "p1".to_string(),
            host: "http://h1".to_string(),
        });
    }
}
