pub mod cache;
mod connections;
pub mod events;
pub mod ids;
pub mod introspection;
pub mod rate_limit;
pub mod store;

pub use cache::{ClusterCache, L2Entry};
pub use events::{ClusterEvent, EventBus};
pub use ids::{id_hash, id_hash_with_hosts};
pub use introspection::ClusterIntrospectionCache;
pub use rate_limit::ClusterRateLimiter;
pub use store::{GcraReply, GcraRequest, RedisStore, Unavailable};

use crate::config::{ClusterConfig, ConfigError};
use crate::metrics::Metrics;
use crate::middleware::health::BackgroundTaskGuard;
use parking_lot::Mutex;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const HEALTHY_PROBE_INTERVAL: Duration = Duration::from_secs(5);
/// Shorter than any idle limit of Redis, a firewall or a load balancer that is likely.
const KEEP_ALIVE_INTERVAL: Duration = match cfg!(test) {
    true => Duration::from_millis(200),
    false => Duration::from_secs(10),
};
const INITIAL_RETRY_DELAY: Duration = Duration::from_millis(5);
const MIN_BACKOFF_SLEEP: Duration = Duration::from_millis(10);

/// Runtime handle for an active cluster mode instance.
///
/// Owns a `BackgroundTaskGuard` for cluster background tasks; dropping the last `Arc`
/// aborts all background tasks cleanly.
pub struct ClusterHandle {
    pub cfg: ClusterConfig,
    pub store: Arc<RedisStore>,
    pub metrics: Arc<Metrics>,
    pub instance_id: u64,
    pub events: Arc<EventBus>,
    batched_limiters: Arc<Mutex<Vec<Weak<ClusterRateLimiter>>>>,
    settle_notify: Arc<Notify>,
    settle_started: AtomicBool,
    pending_event_rx: Mutex<Option<tokio::sync::mpsc::Receiver<events::ClusterEvent>>>,
    started: AtomicBool,
    bg_tasks: Mutex<BackgroundTaskGuard>,
}

impl ClusterHandle {
    /// Prepare a `ClusterHandle` (parse/validate Redis URI and build the client) without
    /// spawning background tasks, mutating live `Metrics`, or emitting startup logs.
    /// Call `activate()` once the surrounding configuration reload is committed.
    pub fn prepare(cfg: &ClusterConfig, metrics: Arc<Metrics>) -> Result<Arc<Self>, ConfigError> {
        let store = RedisStore::prepare(&cfg.redis, Arc::clone(&metrics))?;
        let raw_id = RandomState::new().hash_one(0u8);
        let instance_id = if raw_id == 0 { 1 } else { raw_id };
        let (events, event_rx) = EventBus::new(Arc::clone(&store), Arc::clone(&metrics));

        Ok(Arc::new(Self {
            cfg: cfg.clone(),
            store,
            metrics,
            instance_id,
            events,
            batched_limiters: Arc::new(Mutex::new(Vec::new())),
            settle_notify: Arc::new(Notify::new()),
            settle_started: AtomicBool::new(false),
            pending_event_rx: Mutex::new(Some(event_rx)),
            started: AtomicBool::new(false),
            bg_tasks: Mutex::new(BackgroundTaskGuard::new()),
        }))
    }

    /// Commit a prepared `ClusterHandle`: activate the store (touching `axle_cluster_redis_up`
    /// and emitting startup security warnings) and spawn background connectivity/event tasks.
    /// Idempotent: subsequent calls on an already-activated handle are a no-op.
    pub fn activate(&self) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        self.store.activate();
        let event_rx = self.pending_event_rx.lock().take();
        if tokio::runtime::Handle::try_current().is_ok() {
            let mut guard = self.bg_tasks.lock();
            guard.push(spawn_connectivity_task(Arc::clone(&self.store)));
            let store = Arc::clone(&self.store);
            guard.push(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(KEEP_ALIVE_INTERVAL).await;
                    store.keep_alive().await;
                }
            }));
            if self.cfg.cache.enabled {
                let store = Arc::clone(&self.store);
                guard.push(tokio::spawn(async move {
                    loop {
                        let pause = store.recover_responses().await;
                        tokio::time::sleep(pause.max(MIN_BACKOFF_SLEEP)).await;
                    }
                }));
            }
            if let Some(rx) = event_rx {
                guard.push(events::spawn_publisher_task(
                    Arc::clone(&self.store),
                    rx,
                    self.instance_id,
                ));
            }
            if self.cfg.circuit_breaker.enabled {
                let events = Arc::downgrade(&self.events);
                guard.push(events::spawn_breaker_observer_task(events));
            }
            if self.cfg.circuit_breaker.enabled || self.cfg.health.enabled {
                guard.push(events::spawn_subscriber_task(
                    Arc::clone(&self.store),
                    Arc::downgrade(&self.events),
                    self.instance_id,
                ));
            }
        }
    }

    /// Construct the cluster store and start background connectivity tracking without blocking startup.
    pub fn start(cfg: &ClusterConfig, metrics: Arc<Metrics>) -> Result<Arc<Self>, ConfigError> {
        let handle = Self::prepare(cfg, metrics)?;
        handle.activate();
        Ok(handle)
    }

    /// Whether this handle can go on with `cfg`, which also depends on the content of the file with the
    /// certificate authorities of Redis.
    pub fn is_current(&self, cfg: &ClusterConfig) -> Result<bool, ConfigError> {
        Ok(self.cfg == *cfg && self.store.has_current_ca(&cfg.redis)?)
    }

    /// Attach a cluster-scoped background task that will be aborted when this handle is dropped.
    pub fn register_bg_task(&self, handle: JoinHandle<()>) {
        self.bg_tasks.lock().push(handle);
    }

    /// Register a batched-mode `ClusterRateLimiter` for periodic and threshold-triggered settling.
    /// Stores a `Weak` reference so limiters replaced across SIGHUP reloads are pruned automatically.
    pub fn register_batched(&self, limiter: &Arc<ClusterRateLimiter>) {
        limiter.local().set_batched_active(true);
        {
            let weak = Arc::downgrade(limiter);
            let mut list = self.batched_limiters.lock();
            list.retain(|w| w.strong_count() > 0);
            if !list.iter().any(|w| w.ptr_eq(&weak)) {
                list.push(weak);
            }
        }
        if tokio::runtime::Handle::try_current().is_ok()
            && !self.settle_started.swap(true, Ordering::AcqRel)
        {
            let task = rate_limit::spawn_settle_task(
                Arc::clone(&self.store),
                Arc::clone(&self.metrics),
                Arc::clone(&self.batched_limiters),
                Arc::clone(&self.settle_notify),
                self.cfg.rate_limit.settle_interval,
            );
            self.register_bg_task(task);
        }
    }

    /// Number of currently live batched rate limiters registered for background settling.
    pub fn batched_limiter_count(&self) -> usize {
        self.batched_limiters
            .lock()
            .iter()
            .filter(|w| w.strong_count() > 0)
            .count()
    }

    pub(crate) fn settle_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.settle_notify)
    }
}

fn spawn_connectivity_task(store: Arc<RedisStore>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if store.ping().await.is_ok() {
                tokio::time::sleep(HEALTHY_PROBE_INTERVAL).await;
            } else if let Some(delay) = store.next_probe_delay() {
                tokio::time::sleep(delay.max(MIN_BACKOFF_SLEEP)).await;
            } else {
                tokio::time::sleep(INITIAL_RETRY_DELAY).await;
            }
        }
    })
}
