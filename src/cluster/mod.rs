pub mod ids;
pub mod rate_limit;
pub mod store;

pub use ids::id_hash;
pub use rate_limit::ClusterRateLimiter;
pub use store::{GcraReply, RedisStore, Unavailable};

use crate::config::{ClusterConfig, ConfigError};
use crate::metrics::Metrics;
use crate::middleware::health::BackgroundTaskGuard;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use uuid::Uuid;

const HEALTHY_PROBE_INTERVAL: Duration = Duration::from_secs(5);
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
    bg_tasks: Mutex<BackgroundTaskGuard>,
}

impl ClusterHandle {
    /// Construct the cluster store and start background connectivity tracking without blocking startup.
    pub fn start(cfg: &ClusterConfig, metrics: Arc<Metrics>) -> Result<Arc<Self>, ConfigError> {
        let store = RedisStore::new(&cfg.redis, Arc::clone(&metrics))?;
        let raw_id = Uuid::new_v4().as_u128() as u64;
        let instance_id = if raw_id == 0 { 1 } else { raw_id };

        let mut guard = BackgroundTaskGuard::new();
        if tokio::runtime::Handle::try_current().is_ok() {
            guard.push(spawn_connectivity_task(Arc::clone(&store)));
        }

        Ok(Arc::new(Self {
            cfg: cfg.clone(),
            store,
            metrics,
            instance_id,
            bg_tasks: Mutex::new(guard),
        }))
    }

    /// Attach a cluster-scoped background task that will be aborted when this handle is dropped.
    pub fn register_bg_task(&self, handle: JoinHandle<()>) {
        self.bg_tasks.lock().push(handle);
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
