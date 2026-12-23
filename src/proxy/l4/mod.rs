pub mod proxy_protocol;
pub mod sni;
pub mod tcp;
pub mod udp;

use crate::config::{
    L4Config, L4ProxyProtocolVersion, DEFAULT_L4_MAX_TCP_CONNECTIONS, DEFAULT_L4_MAX_UDP_SESSIONS,
    DEFAULT_L4_MAX_UDP_SESSIONS_PER_PORT, DEFAULT_L4_TCP_DRAIN_TIMEOUT,
};
#[cfg(feature = "pangolin")]
use crate::net::client_auth::{ClientAuthPolicy, Policies};
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use proxy_protocol::ProxyProtocolOutVersion;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tcp::{run_tcp_proxy_listener, L4RuntimeContext, TcpTargetSet};
use tokio::sync::{watch, Semaphore};
use tracing::{info, warn};
use udp::{run_udp_proxy_listener, UdpTargetSet};

/// Configurable global concurrency/FD caps and graceful TCP drain timeout shared across all L4
/// listeners so raw-port floods cannot exhaust process file descriptors and impact L7 HTTPS traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L4Limits {
    pub max_tcp_connections: usize,
    pub max_udp_sessions: usize,
    pub max_udp_sessions_per_port: usize,
    pub tcp_drain_timeout: Duration,
}

impl Default for L4Limits {
    fn default() -> Self {
        Self {
            max_tcp_connections: DEFAULT_L4_MAX_TCP_CONNECTIONS,
            max_udp_sessions: DEFAULT_L4_MAX_UDP_SESSIONS,
            max_udp_sessions_per_port: DEFAULT_L4_MAX_UDP_SESSIONS_PER_PORT,
            tcp_drain_timeout: DEFAULT_L4_TCP_DRAIN_TIMEOUT,
        }
    }
}

impl L4Limits {
    pub fn from_config(cfg: &L4Config) -> Self {
        let max_tcp_connections = cfg.max_tcp_connections.max(1);
        let max_udp_sessions = cfg.max_udp_sessions.max(1);
        let max_udp_sessions_per_port = cfg.max_udp_sessions_per_port.min(max_udp_sessions).max(1);
        Self {
            max_tcp_connections,
            max_udp_sessions,
            max_udp_sessions_per_port,
            tcp_drain_timeout: cfg.tcp_drain_timeout,
        }
    }
}

/// Desired snapshot of all L4 raw TCP and UDP listeners reconciled from Pangolin.
/// Relative weights aligned 1:1 with a target set's `servers` (Traefik L4 `weighted` services).
#[derive(Debug, Clone)]
pub struct L4Weights {
    weights: Vec<u32>,
    schedule: crate::middleware::health::WeightedSchedule,
}

impl L4Weights {
    pub fn new(weights: Vec<u32>) -> Self {
        Self {
            schedule: crate::middleware::health::WeightedSchedule::from_weights(&weights),
            weights,
        }
    }

    pub fn weights(&self) -> &[u32] {
        &self.weights
    }

    /// Weighted pick among the servers `usable` accepts (`None` when there are none).
    pub(crate) fn pick_usable(
        &self,
        cursor: usize,
        usable: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        let candidates = || {
            self.weights
                .iter()
                .enumerate()
                .filter(|(i, _)| usable(*i))
                .map(|(i, &w)| (i, u64::from(w)))
        };
        let total: u64 = candidates().map(|(_, w)| w).sum();
        if total == 0 {
            return None;
        }
        let mut target = crate::middleware::health::splitmix64(cursor as u64) % total;
        candidates()
            .find(|&(_, w)| {
                let hit = target < w;
                target = target.saturating_sub(w);
                hit
            })
            .map(|(i, _)| i)
    }

    #[inline]
    pub(crate) fn pick(&self, cursor: usize, servers_len: usize) -> usize {
        self.schedule.pick(cursor, servers_len)
    }
}

impl PartialEq for L4Weights {
    fn eq(&self, other: &Self) -> bool {
        self.weights == other.weights
    }
}

impl Eq for L4Weights {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L4DesiredState {
    pub tcp_ports: HashMap<u16, TcpTargetSet>,
    pub udp_ports: HashMap<u16, UdpTargetSet>,
}

struct RunningTcpPort {
    targets: Arc<ArcSwap<TcpTargetSet>>,
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

struct RunningUdpPort {
    targets: Arc<ArcSwap<UdpTargetSet>>,
    target_gen: Arc<AtomicU64>,
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

#[cfg(target_os = "linux")]
pub(crate) enum L4WorkerCmd {
    ServeTcp {
        socket: std::net::TcpListener,
        targets: Arc<ArcSwap<TcpTargetSet>>,
        runtime: L4RuntimeContext,
        stop_rx: watch::Receiver<bool>,
    },
    ServeUdp {
        socket: std::net::UdpSocket,
        targets: Arc<ArcSwap<UdpTargetSet>>,
        target_gen: Arc<AtomicU64>,
        resolved_cache: udp::ResolvedUdpCache,
        per_worker_port_cap: usize,
        runtime: L4RuntimeContext,
        stop_rx: watch::Receiver<bool>,
    },
}

#[cfg(target_os = "linux")]
fn spawn_merged_shutdown(
    mut port_rx: watch::Receiver<bool>,
    mut pool_rx: watch::Receiver<bool>,
) -> (watch::Receiver<bool>, AbortOnDrop) {
    let (merged_tx, merged_rx) = watch::channel(*port_rx.borrow() || *pool_rx.borrow());
    let fwd = AbortOnDrop(tokio::spawn(async move {
        if !*port_rx.borrow() && !*pool_rx.borrow() {
            tokio::select! {
                _ = port_rx.changed() => {}
                _ = pool_rx.changed() => {}
            }
        }
        let _ = merged_tx.send(true);
    }));
    (merged_rx, fwd)
}

/// Run the per-worker L4 TCP/UDP command dispatcher on a `current_thread` Tokio runtime.
/// Shared by both `L4WorkerPool` (standalone `L4Manager::new`) and `run_server_thread_per_core`'s
/// existing `axle-worker-*` threads (eliminating duplicate OS threads and mimalloc arenas).
#[cfg(target_os = "linux")]
pub(crate) async fn run_l4_worker_dispatcher(
    mut rx: tokio::sync::mpsc::UnboundedReceiver<L4WorkerCmd>,
    num_workers: usize,
    limits: L4Limits,
    drain_timeout_ms: Arc<AtomicU64>,
    mut pool_stop_rx: watch::Receiver<bool>,
) {
    let num_workers = num_workers.max(1);
    let per_worker_tcp_cap = limits.max_tcp_connections.div_ceil(num_workers).max(1);
    let per_worker_udp_cap = limits.max_udp_sessions.div_ceil(num_workers).max(1);
    let tcp_sem = Arc::new(Semaphore::new(per_worker_tcp_cap));
    let udp_sem = Arc::new(Semaphore::new(per_worker_udp_cap));
    let udp_unverified_sem = Arc::new(Semaphore::new((per_worker_udp_cap / 2).max(1)));
    let mut tasks = tokio::task::JoinSet::new();

    loop {
        if *pool_stop_rx.borrow() {
            break;
        }
        let cmd = tokio::select! {
            _ = pool_stop_rx.changed() => break,
            // Reap finished listener tasks even when no new commands arrive.
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            maybe = rx.recv() => match maybe {
                Some(c) => c,
                None => break,
            },
        };
        while tasks.try_join_next().is_some() {}
        match cmd {
            L4WorkerCmd::ServeTcp {
                socket,
                targets,
                runtime,
                stop_rx,
            } => {
                let sem = Arc::clone(&tcp_sem);
                let pool_rx = pool_stop_rx.clone();
                tasks.spawn(async move {
                    let (merged_rx, _fwd) = spawn_merged_shutdown(stop_rx, pool_rx);
                    match tokio::net::TcpListener::from_std(socket) {
                        Ok(l) => {
                            if let Err(e) =
                                tcp::serve_tcp_proxy_listener(l, targets, sem, runtime, merged_rx)
                                    .await
                            {
                                warn!(error = %e, "L4 TCP worker listener failed");
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, "L4 TCP worker socket conversion failed");
                        }
                    }
                });
            }
            L4WorkerCmd::ServeUdp {
                socket,
                targets,
                target_gen,
                resolved_cache,
                per_worker_port_cap,
                runtime,
                stop_rx,
            } => {
                let sem = Arc::clone(&udp_sem);
                let unverified_sem = Arc::clone(&udp_unverified_sem);
                let pool_rx = pool_stop_rx.clone();
                tasks.spawn(async move {
                    let (merged_rx, _fwd) = spawn_merged_shutdown(stop_rx, pool_rx);
                    match tokio::net::UdpSocket::from_std(socket) {
                        Ok(s) => {
                            if let Err(e) = udp::serve_udp_proxy_listener(
                                s,
                                udp::UdpProxyConfig {
                                    targets,
                                    target_gen,
                                    global_session_sem: sem,
                                    unverified_session_sem: unverified_sem,
                                    per_worker_port_cap,
                                    runtime,
                                },
                                resolved_cache,
                                merged_rx,
                            )
                            .await
                            {
                                warn!(error = %e, "L4 UDP worker listener failed");
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, "L4 UDP worker socket conversion failed");
                        }
                    }
                });
            }
        }
    }

    // Read the live (SIGHUP-updatable) graceful drain timeout so configured timeouts up to 300s
    // are honored cleanly; idle listeners exit immediately in 0ms because `pool_stop_rx` wakes
    // every per-port `merged_rx`.
    let live_drain = Duration::from_millis(drain_timeout_ms.load(Ordering::Relaxed))
        .min(Duration::from_secs(300));
    let worker_drain_wait = live_drain.saturating_add(Duration::from_millis(250));
    let _ = tokio::time::timeout(worker_drain_wait, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(target_os = "linux")]
struct L4WorkerPool {
    pool_stop_tx: watch::Sender<bool>,
    senders: Vec<tokio::sync::mpsc::UnboundedSender<L4WorkerCmd>>,
    handles: Vec<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl L4WorkerPool {
    fn start(num_workers: usize, limits: L4Limits, drain_timeout_ms: Arc<AtomicU64>) -> Self {
        let num_workers = num_workers.clamp(1, 1024);
        let (pool_stop_tx, _) = watch::channel(false);
        let mut senders = Vec::with_capacity(num_workers);
        let mut handles = Vec::with_capacity(num_workers);

        for worker_idx in 0..num_workers {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<L4WorkerCmd>();
            let pool_stop_rx = pool_stop_tx.subscribe();
            let worker_drain_ms = Arc::clone(&drain_timeout_ms);
            let handle = std::thread::Builder::new()
                .name(format!("axle-l4-{worker_idx}"))
                .spawn(move || {
                    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    else {
                        warn!(worker = worker_idx, "failed to build L4 worker runtime");
                        return;
                    };
                    rt.block_on(run_l4_worker_dispatcher(
                        rx,
                        num_workers,
                        limits,
                        worker_drain_ms,
                        pool_stop_rx,
                    ));
                });
            match handle {
                Ok(h) => {
                    senders.push(tx);
                    handles.push(h);
                }
                Err(e) => {
                    warn!(worker = worker_idx, error = %e, "failed to spawn L4 worker thread");
                }
            }
        }

        Self {
            pool_stop_tx,
            senders,
            handles,
        }
    }

    fn signal_stop(&self) {
        let _ = self.pool_stop_tx.send(true);
    }

    fn shutdown(self) {
        let _ = self.pool_stop_tx.send(true);
        drop(self.senders);
        for h in self.handles {
            let _ = h.join();
        }
    }
}

/// Dynamic L4 TCP & UDP listener manager with Linux thread-per-core `SO_REUSEPORT` scaling.
///
/// Reconciles active raw TCP/UDP port listeners against standalone YAML (`l4:`) or Pangolin's
/// dynamic config:
/// - On Linux with `num_workers > 1`, lazily starts a single pool of `num_workers` `current_thread`
///   worker threads (`axle-l4-0..N-1`) and binds `SO_REUSEPORT` sockets per worker for every active
///   TCP and UDP port (0 extra threads when no L4 listeners are configured).
/// - Existing ports hot-swap upstream targets / PROXY protocol settings via `ArcSwap` with zero
///   dropped connections.
/// - Removed ports are cleanly stopped.
pub struct L4Manager {
    bind_ip: IpAddr,
    runtime: L4RuntimeContext,
    limits: L4Limits,
    max_udp_sessions_per_port: AtomicUsize,
    drain_timeout_ms: Arc<AtomicU64>,
    shutting_down: AtomicBool,
    #[cfg(target_os = "linux")]
    num_workers: usize,
    #[cfg(target_os = "linux")]
    external_senders: Mutex<Option<Vec<tokio::sync::mpsc::UnboundedSender<L4WorkerCmd>>>>,
    #[cfg(target_os = "linux")]
    pool: Mutex<Option<L4WorkerPool>>,
    tcp_sem: Arc<Semaphore>,
    udp_sem: Arc<Semaphore>,
    udp_unverified_sem: Arc<Semaphore>,
    tcp: Mutex<HashMap<SocketAddr, RunningTcpPort>>,
    udp: Mutex<HashMap<SocketAddr, RunningUdpPort>>,
    /// The TLS generation for which client certificates have been checked.
    #[cfg(feature = "pangolin")]
    checked_generation: AtomicU64,
}

/// The client authentication of TCP routes, by router name. The client CAs are those in use at that
/// moment, so they are never older than those of a handshake. A tunnel of a router that is gone stays
/// open, whatever its TLS options were.
#[cfg(feature = "pangolin")]
struct TcpPolicies {
    routes: HashMap<String, tcp::TcpRoute>,
    tls: Arc<ArcSwap<crate::tls::TlsGeneration>>,
}

#[cfg(feature = "pangolin")]
impl TcpPolicies {
    fn route(&self, router: Option<&str>) -> Option<&tcp::TcpRoute> {
        self.routes.get(router?)
    }
}

#[cfg(feature = "pangolin")]
impl Policies for TcpPolicies {
    fn policy(&self, router: Option<&str>) -> ClientAuthPolicy {
        let policy = |route: &tcp::TcpRoute| route.client_auth_policy(&self.tls.load());
        self.route(router).map(policy).unwrap_or_default()
    }

    fn known_hash(&self, router: Option<&str>) -> Option<u64> {
        match self.route(router) {
            Some(route) => route.client_auth_hash(&self.tls.load()),
            None => Some(0),
        }
    }
}

/// Many ports may share one long server list, so only its start is logged for each of them.
fn log_swapped_servers(protocol: &str, addr: SocketAddr, servers: &[String]) {
    info!(
        listen = %addr,
        protocol,
        count = servers.len(),
        servers = ?&servers[..servers.len().min(8)],
        "hot-swapped L4 targets"
    );
}

impl L4Manager {
    pub fn new(bind_ip: IpAddr) -> Self {
        Self::new_with_context(bind_ip, L4RuntimeContext::default())
    }

    pub fn new_with_context(bind_ip: IpAddr, runtime: L4RuntimeContext) -> Self {
        Self::new_with_limits_and_context(bind_ip, L4Limits::default(), runtime)
    }

    pub fn new_with_limits_and_context(
        bind_ip: IpAddr,
        limits: L4Limits,
        runtime: L4RuntimeContext,
    ) -> Self {
        let available = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .max(1);
        let env_workers = std::env::var("TOKIO_WORKER_THREADS").ok();
        let num_workers = crate::server::resolve_worker_count(env_workers.as_deref(), available);
        Self::with_workers_limits_and_context(bind_ip, num_workers, limits, runtime)
    }

    pub fn with_workers(bind_ip: IpAddr, num_workers: usize) -> Self {
        Self::with_workers_limits_and_context(
            bind_ip,
            num_workers,
            L4Limits::default(),
            L4RuntimeContext::default(),
        )
    }

    pub fn with_workers_and_context(
        bind_ip: IpAddr,
        num_workers: usize,
        runtime: L4RuntimeContext,
    ) -> Self {
        Self::with_workers_limits_and_context(bind_ip, num_workers, L4Limits::default(), runtime)
    }

    pub fn with_workers_limits_and_context(
        bind_ip: IpAddr,
        num_workers: usize,
        limits: L4Limits,
        mut runtime: L4RuntimeContext,
    ) -> Self {
        #[cfg(not(target_os = "linux"))]
        let _ = num_workers;
        let drain_ms_val = u64::try_from(limits.tcp_drain_timeout.as_millis()).unwrap_or(u64::MAX);
        let drain_timeout_ms = runtime
            .tcp_drain_timeout_ms
            .clone()
            .unwrap_or_else(|| Arc::new(AtomicU64::new(drain_ms_val)));
        drain_timeout_ms.store(drain_ms_val, Ordering::Relaxed);
        runtime.tcp_drain_timeout_ms = Some(Arc::clone(&drain_timeout_ms));
        let max_tcp = limits.max_tcp_connections.max(1);
        let max_udp = limits.max_udp_sessions.max(1);
        let per_port = limits.max_udp_sessions_per_port.min(max_udp).max(1);
        Self {
            bind_ip,
            runtime,
            limits: L4Limits {
                max_tcp_connections: max_tcp,
                max_udp_sessions: max_udp,
                max_udp_sessions_per_port: per_port,
                tcp_drain_timeout: limits.tcp_drain_timeout,
            },
            max_udp_sessions_per_port: AtomicUsize::new(per_port),
            drain_timeout_ms,
            shutting_down: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            num_workers: num_workers.max(1),
            #[cfg(target_os = "linux")]
            external_senders: Mutex::new(None),
            #[cfg(target_os = "linux")]
            pool: Mutex::new(None),
            tcp_sem: Arc::new(Semaphore::new(max_tcp)),
            udp_sem: Arc::new(Semaphore::new(max_udp)),
            udp_unverified_sem: Arc::new(Semaphore::new((max_udp / 2).max(1))),
            tcp: Mutex::new(HashMap::new()),
            udp: Mutex::new(HashMap::new()),
            #[cfg(feature = "pangolin")]
            checked_generation: AtomicU64::new(0),
        }
    }

    /// Close TCP tunnels whose client certificate is no longer accepted, if the client CAs have changed
    /// since the last call. Changed routes are taken care of when they are reconciled.
    #[cfg(feature = "pangolin")]
    pub fn check_client_certificates(&self) {
        let generation = self.runtime.tls_generation().number;
        if self.checked_generation.swap(generation, Ordering::AcqRel) != generation {
            self.runtime.client_connections.check_all();
        }
    }

    #[cfg(all(test, feature = "pangolin"))]
    pub(crate) fn runtime(&self) -> &L4RuntimeContext {
        &self.runtime
    }

    #[cfg(all(test, feature = "pangolin"))]
    pub(crate) fn routes_of_port(&self, port: u16) -> Arc<ArcSwap<TcpTargetSet>> {
        let running = self.tcp.lock();
        let mut ports = running.iter();
        let port = ports.find(|(addr, _)| addr.port() == port);
        Arc::clone(&port.unwrap().1.targets)
    }

    /// The hash of what a router that terminates TLS wants from client certificates, if anything.
    #[cfg(all(test, feature = "pangolin"))]
    pub(crate) fn client_auth_policy(&self, router: &str) -> Option<u64> {
        let policies = self.runtime.client_connections.policies();
        let (hash, _) = policies.policy(Some(router));
        Some(hash).filter(|hash| *hash != 0)
    }

    /// Attach to pre-existing thread-per-core worker runtimes (e.g. `run_server_thread_per_core`'s
    /// `axle-worker-*` threads) so L7, HTTP/3, and L4 share one worker thread per core with zero
    /// duplicate OS threads or allocator arenas.
    #[cfg(target_os = "linux")]
    pub(crate) fn with_external_workers_and_context(
        bind_ip: IpAddr,
        senders: Vec<tokio::sync::mpsc::UnboundedSender<L4WorkerCmd>>,
        limits: L4Limits,
        runtime: L4RuntimeContext,
    ) -> Self {
        let num_workers = senders.len().max(1);
        let mgr = Self::with_workers_limits_and_context(bind_ip, num_workers, limits, runtime);
        *mgr.external_senders.lock() = Some(senders);
        mgr
    }

    /// Reconcile port-keyed Pangolin L4 state onto `self.bind_ip`.
    pub fn reconcile(&self, desired: &L4DesiredState) {
        let tcp = desired
            .tcp_ports
            .iter()
            .map(|(&port, ts)| (SocketAddr::new(self.bind_ip, port), ts.clone()))
            .collect();
        let udp = desired
            .udp_ports
            .iter()
            .map(|(&port, ts)| (SocketAddr::new(self.bind_ip, port), ts.clone()))
            .collect();
        self.reconcile_addrs(&tcp, &udp);
    }

    /// Reconcile standalone YAML `L4Config` listeners and live-updatable limits.
    pub fn reconcile_config(&self, cfg: &L4Config) {
        if cfg.max_tcp_connections != self.limits.max_tcp_connections {
            warn!(
                active = self.limits.max_tcp_connections,
                configured = cfg.max_tcp_connections,
                "l4.max_tcp_connections changed on reload; restart required to apply global TCP cap"
            );
        }
        if cfg.max_udp_sessions != self.limits.max_udp_sessions {
            warn!(
                active = self.limits.max_udp_sessions,
                configured = cfg.max_udp_sessions,
                "l4.max_udp_sessions changed on reload; restart required to apply global UDP cap"
            );
        }
        let next_per_port = cfg
            .max_udp_sessions_per_port
            .min(self.limits.max_udp_sessions)
            .max(1);
        self.max_udp_sessions_per_port
            .store(next_per_port, Ordering::Relaxed);
        let next_drain_ms = u64::try_from(cfg.tcp_drain_timeout.as_millis()).unwrap_or(u64::MAX);
        self.drain_timeout_ms
            .store(next_drain_ms, Ordering::Relaxed);

        let mut tcp = HashMap::with_capacity(cfg.tcp.len());
        for entry in &cfg.tcp {
            if let Ok(addr) = entry.listen.parse::<SocketAddr>() {
                let proxy_protocol = entry.proxy_protocol.map(|v| match v {
                    L4ProxyProtocolVersion::V1 => ProxyProtocolOutVersion::V1,
                    L4ProxyProtocolVersion::V2 => ProxyProtocolOutVersion::V2,
                });
                tcp.insert(
                    addr,
                    TcpTargetSet {
                        servers: entry.backends.clone().into(),
                        proxy_protocol,
                        sticky_ip: entry.sticky_ip,
                        ..Default::default()
                    },
                );
            }
        }
        let mut udp = HashMap::with_capacity(cfg.udp.len());
        for entry in &cfg.udp {
            if let Ok(addr) = entry.listen.parse::<SocketAddr>() {
                udp.insert(
                    addr,
                    UdpTargetSet {
                        servers: entry.backends.clone().into(),
                        sticky_ip: entry.sticky_ip,
                        ..Default::default()
                    },
                );
            }
        }
        self.reconcile_addrs(&tcp, &udp);
    }

    /// Shared live-updatable graceful TCP drain timeout (milliseconds) wired to external workers.
    pub fn drain_timeout_ms(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.drain_timeout_ms)
    }

    #[cfg(target_os = "linux")]
    fn ensure_worker_senders(&self) -> Vec<tokio::sync::mpsc::UnboundedSender<L4WorkerCmd>> {
        if self.num_workers <= 1 || self.shutting_down.load(Ordering::Acquire) {
            return Vec::new();
        }
        if let Some(ext) = self.external_senders.lock().as_ref() {
            return ext.clone();
        }
        let mut guard = self.pool.lock();
        if self.shutting_down.load(Ordering::Acquire) {
            return Vec::new();
        }
        let pool = guard.get_or_insert_with(|| {
            L4WorkerPool::start(
                self.num_workers,
                self.limits,
                Arc::clone(&self.drain_timeout_ms),
            )
        });
        pool.senders.clone()
    }

    fn spawn_single_tcp_listener(
        &self,
        addr: SocketAddr,
        targets: Arc<ArcSwap<TcpTargetSet>>,
        runtime: L4RuntimeContext,
        stop_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let sem = Arc::clone(&self.tcp_sem);
        tokio::spawn(async move {
            if let Err(e) = run_tcp_proxy_listener(addr, targets, sem, runtime, stop_rx).await {
                warn!(listen = %addr, error = %e, "L4 TCP listener failed");
            }
        })
    }

    fn spawn_single_udp_listener(
        &self,
        addr: SocketAddr,
        targets: Arc<ArcSwap<UdpTargetSet>>,
        target_gen: Arc<AtomicU64>,
        runtime: L4RuntimeContext,
        stop_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let sem = Arc::clone(&self.udp_sem);
        let unverified_sem = Arc::clone(&self.udp_unverified_sem);
        let per_port_cap = self.max_udp_sessions_per_port.load(Ordering::Relaxed);
        tokio::spawn(async move {
            if let Err(e) = run_udp_proxy_listener(
                addr,
                udp::UdpProxyConfig {
                    targets,
                    target_gen,
                    global_session_sem: sem,
                    unverified_session_sem: unverified_sem,
                    per_worker_port_cap: per_port_cap,
                    runtime,
                },
                stop_rx,
            )
            .await
            {
                warn!(listen = %addr, error = %e, "L4 UDP listener failed");
            }
        })
    }

    pub fn reconcile_addrs(
        &self,
        desired_tcp: &HashMap<SocketAddr, TcpTargetSet>,
        desired_udp: &HashMap<SocketAddr, UdpTargetSet>,
    ) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        // Fast no-op when nothing is active and nothing is desired (keeps pool lazy = 0 threads).
        if desired_tcp.is_empty()
            && desired_udp.is_empty()
            && self.tcp.lock().is_empty()
            && self.udp.lock().is_empty()
        {
            return;
        }

        // 1. Reconcile TCP listeners
        {
            let mut map = self.tcp.lock();
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            let mut shared = crate::util::SharedEq::default();
            // Kept until all have been compared, since `shared` identifies values by address.
            let running: HashMap<_, _> = map
                .iter()
                .map(|(addr, port)| (*addr, port.targets.load_full()))
                .collect();
            let is_unchanged = |(addr, targets): &(&SocketAddr, &Arc<TcpTargetSet>)| {
                let desired = desired_tcp.get(addr);
                desired.is_some_and(|desired| targets.same_config(desired, &mut shared))
            };
            let unchanged: HashMap<_, _> = running.iter().filter(is_unchanged).collect();
            // Before they are used, see `ClientConnections::add`.
            #[cfg(feature = "pangolin")]
            if unchanged.len() != running.len() || unchanged.len() != desired_tcp.len() {
                let routes = desired_tcp.iter().flat_map(|(addr, desired)| {
                    let running = unchanged.get(addr).map(|targets| &***targets);
                    &running.unwrap_or(desired).routes
                });
                let routes = routes.filter(|route| route.tls_mode == tcp::TcpTlsMode::Terminate);
                let routes = routes.map(|route| (route.router_name.clone(), route.clone()));
                let policies = TcpPolicies {
                    routes: routes.collect(),
                    tls: self.runtime.tls_generation.clone().unwrap_or_default(),
                };
                self.runtime.client_connections.set_policies_from(policies);
            }
            let to_remove: Vec<SocketAddr> = map
                .keys()
                .copied()
                .filter(|addr| !desired_tcp.contains_key(addr))
                .collect();
            for addr in to_remove {
                if let Some(running) = map.remove(&addr) {
                    // Signal graceful drain without aborting the listener task so the listening
                    // socket closes immediately while active TCP tunnels finish draining up to
                    // `tcp_drain_timeout`.
                    let _ = running.stop_tx.send(true);
                    info!(listen = %addr, "draining removed L4 TCP listener");
                }
            }

            for (&addr, target_set) in desired_tcp {
                let alive = map.get(&addr).is_some_and(|r| !r.task.is_finished());
                if alive {
                    if let Some(running) = map.get(&addr) {
                        if !unchanged.contains_key(&addr) {
                            running.targets.store(Arc::new(target_set.clone()));
                            #[cfg(feature = "pangolin")]
                            if !target_set.routes.is_empty() {
                                info!(listen = %addr, routes = target_set.routes.len(), "hot-swapped L4 TCP routes");
                                continue;
                            }
                            log_swapped_servers("TCP", addr, &target_set.servers);
                        }
                    }
                } else {
                    map.remove(&addr);
                    let targets = Arc::new(ArcSwap::from_pointee(target_set.clone()));
                    let (stop_tx, stop_rx) = watch::channel(false);
                    let task_targets = Arc::clone(&targets);
                    let task_runtime = self.runtime.clone();

                    #[cfg(target_os = "linux")]
                    let worker_senders = if addr.port() != 0 {
                        self.ensure_worker_senders()
                    } else {
                        Vec::new()
                    };

                    #[cfg(target_os = "linux")]
                    let task = if worker_senders.len() > 1 {
                        tokio::spawn(async move {
                            let mut stop_rx = stop_rx;
                            let count = worker_senders.len();
                            let sockets = match crate::util::bind_with_addr_in_use_retry(
                                &mut stop_rx,
                                || std::future::ready(tcp::bind_reuseport_tcp_sockets(addr, count)),
                            )
                            .await
                            {
                                Ok(Some(socks)) => socks,
                                Ok(None) => return,
                                Err(e) => {
                                    warn!(listen = %addr, error = %e, "L4 TCP SO_REUSEPORT bind failed");
                                    return;
                                }
                            };
                            let local_addr = sockets[0].local_addr().unwrap_or(addr);
                            info!(
                                listen = %local_addr,
                                workers = count,
                                "L4 TCP SO_REUSEPORT proxy listeners started"
                            );
                            let mut sent = 0usize;
                            for (tx, sock) in worker_senders.into_iter().zip(sockets) {
                                if tx
                                    .send(L4WorkerCmd::ServeTcp {
                                        socket: sock,
                                        targets: Arc::clone(&task_targets),
                                        runtime: task_runtime.clone(),
                                        stop_rx: stop_rx.clone(),
                                    })
                                    .is_ok()
                                {
                                    sent += 1;
                                }
                            }
                            if sent == 0 {
                                warn!(listen = %local_addr, "L4 TCP failed to dispatch sockets to any worker");
                                return;
                            }
                            let _ = stop_rx.changed().await;
                        })
                    } else {
                        self.spawn_single_tcp_listener(addr, task_targets, task_runtime, stop_rx)
                    };

                    #[cfg(not(target_os = "linux"))]
                    let task =
                        self.spawn_single_tcp_listener(addr, task_targets, task_runtime, stop_rx);

                    map.insert(
                        addr,
                        RunningTcpPort {
                            targets,
                            stop_tx,
                            task,
                        },
                    );
                }
            }
        }

        // 2. Reconcile UDP listeners
        {
            let mut map = self.udp.lock();
            if self.shutting_down.load(Ordering::Acquire) {
                return;
            }
            let to_remove: Vec<SocketAddr> = map
                .keys()
                .copied()
                .filter(|addr| !desired_udp.contains_key(addr))
                .collect();
            for addr in to_remove {
                if let Some(running) = map.remove(&addr) {
                    let _ = running.stop_tx.send(true);
                    running.task.abort();
                    info!(listen = %addr, "stopping removed L4 UDP listener");
                }
            }

            let mut shared = crate::util::SharedEq::default();
            let mut replaced = Vec::new();
            for (&addr, target_set) in desired_udp {
                let alive = map.get(&addr).is_some_and(|r| !r.task.is_finished());
                if alive {
                    if let Some(running) = map.get(&addr) {
                        let current = running.targets.load_full();
                        if !current.same_config(target_set, &mut shared) {
                            running.targets.store(Arc::new(target_set.clone()));
                            running.target_gen.fetch_add(1, Ordering::Release);
                            replaced.push(current);
                            log_swapped_servers("UDP", addr, &target_set.servers);
                        }
                    }
                } else {
                    map.remove(&addr);
                    let targets = Arc::new(ArcSwap::from_pointee(target_set.clone()));
                    let target_gen = Arc::new(AtomicU64::new(0));
                    let (stop_tx, stop_rx) = watch::channel(false);
                    let task_targets = Arc::clone(&targets);
                    let task_gen = Arc::clone(&target_gen);
                    let task_runtime = self.runtime.clone();

                    #[cfg(target_os = "linux")]
                    let worker_senders = if addr.port() != 0 {
                        self.ensure_worker_senders()
                    } else {
                        Vec::new()
                    };

                    #[cfg(target_os = "linux")]
                    let task = if worker_senders.len() > 1 {
                        let per_port_cap = self.max_udp_sessions_per_port.load(Ordering::Relaxed);
                        tokio::spawn(async move {
                            let mut stop_rx = stop_rx;
                            let count = worker_senders.len();
                            let sockets = match crate::util::bind_with_addr_in_use_retry(
                                &mut stop_rx,
                                || std::future::ready(udp::bind_reuseport_udp_sockets(addr, count)),
                            )
                            .await
                            {
                                Ok(Some(socks)) => socks,
                                Ok(None) => return,
                                Err(e) => {
                                    warn!(listen = %addr, error = %e, "L4 UDP SO_REUSEPORT bind failed");
                                    return;
                                }
                            };
                            let local_addr = sockets[0].local_addr().unwrap_or(addr);
                            info!(
                                listen = %local_addr,
                                workers = count,
                                "L4 UDP SO_REUSEPORT proxy listeners started"
                            );
                            let (resolved_cache, resolver_task) = udp::spawn_udp_dns_resolver(
                                Arc::clone(&task_targets),
                                Arc::clone(&task_gen),
                                stop_rx.clone(),
                            )
                            .await;
                            let _resolver_guard = AbortOnDrop(resolver_task);
                            let per_worker_port_cap = per_port_cap.div_ceil(count).max(1);
                            let mut sent = 0usize;
                            for (tx, sock) in worker_senders.into_iter().zip(sockets) {
                                if tx
                                    .send(L4WorkerCmd::ServeUdp {
                                        socket: sock,
                                        targets: Arc::clone(&task_targets),
                                        target_gen: Arc::clone(&task_gen),
                                        resolved_cache: Arc::clone(&resolved_cache),
                                        per_worker_port_cap,
                                        runtime: task_runtime.clone(),
                                        stop_rx: stop_rx.clone(),
                                    })
                                    .is_ok()
                                {
                                    sent += 1;
                                }
                            }
                            if sent == 0 {
                                warn!(listen = %local_addr, "L4 UDP failed to dispatch sockets to any worker");
                                return;
                            }
                            let _ = stop_rx.changed().await;
                        })
                    } else {
                        self.spawn_single_udp_listener(
                            addr,
                            task_targets,
                            task_gen,
                            task_runtime,
                            stop_rx,
                        )
                    };

                    #[cfg(not(target_os = "linux"))]
                    let task = self.spawn_single_udp_listener(
                        addr,
                        task_targets,
                        task_gen,
                        task_runtime,
                        stop_rx,
                    );

                    map.insert(
                        addr,
                        RunningUdpPort {
                            targets,
                            target_gen,
                            stop_tx,
                            task,
                        },
                    );
                }
            }
        }
    }

    fn stop_listeners(&self) -> Vec<tokio::task::JoinHandle<()>> {
        self.shutting_down.store(true, Ordering::Release);
        let mut tcp = self.tcp.lock();
        let mut tcp_tasks = Vec::with_capacity(tcp.len());
        for (_, r) in tcp.drain() {
            // Signal graceful drain without immediate abort so active TCP tunnels can finish cleanly.
            let _ = r.stop_tx.send(true);
            tcp_tasks.push(r.task);
        }
        drop(tcp);
        let mut udp = self.udp.lock();
        for (_, r) in udp.drain() {
            let _ = r.stop_tx.send(true);
            r.task.abort();
        }
        drop(udp);
        #[cfg(target_os = "linux")]
        {
            let _ = self.external_senders.lock().take();
        }
        tcp_tasks
    }

    /// Signal all L4 listeners and worker pool threads to stop without blocking on thread joins
    /// (safe to call from async `Drop` paths).
    pub fn stop_all_nonblocking(&self) {
        let _ = self.stop_listeners();
        #[cfg(target_os = "linux")]
        if let Some(pool) = self.pool.lock().take() {
            pool.signal_stop();
        }
    }

    /// Stop all L4 listeners, asynchronously await graceful TCP draining on single-worker /
    /// non-Linux / port-0 listeners up to the live `tcp_drain_timeout`, and join dedicated
    /// `L4WorkerPool` OS threads on Linux.
    pub async fn shutdown_all_async(&self) {
        let tcp_tasks = self.stop_listeners();
        if !tcp_tasks.is_empty() {
            let live_drain = Duration::from_millis(self.drain_timeout_ms.load(Ordering::Relaxed))
                .min(Duration::from_secs(300));
            let wait_cap = live_drain.saturating_add(Duration::from_millis(250));
            let mut join_set = tokio::task::JoinSet::new();
            for handle in tcp_tasks {
                join_set.spawn(async move {
                    // Ensure `join_set.abort_all()` aborts the underlying listener task on
                    // timeout instead of merely detaching its `JoinHandle`.
                    let mut guard = AbortOnDrop(handle);
                    let _ = (&mut guard.0).await;
                });
            }
            let _ = tokio::time::timeout(wait_cap, async {
                while join_set.join_next().await.is_some() {}
            })
            .await;
            join_set.abort_all();
            while join_set.join_next().await.is_some() {}
        }
        #[cfg(target_os = "linux")]
        {
            let pool = self.pool.lock().take();
            if let Some(pool) = pool {
                let _ = tokio::task::spawn_blocking(move || pool.shutdown()).await;
            }
        }
    }

    /// Stop all L4 listeners and join all dedicated `L4WorkerPool` OS threads (call from a
    /// blocking thread / `spawn_blocking` during clean shutdown or reload).
    pub fn shutdown_all(&self) {
        let _ = self.stop_listeners();
        #[cfg(target_os = "linux")]
        if let Some(pool) = self.pool.lock().take() {
            pool.shutdown();
        }
    }
}

impl Drop for L4Manager {
    fn drop(&mut self) {
        self.stop_all_nonblocking();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    #[tokio::test]
    async fn l4_manager_thread_per_core_tcp_and_udp_echo_and_hotswap() {
        // Reserve concrete free ports for L4 TCP & UDP listeners so SO_REUSEPORT multi-worker path runs on Linux.
        let tcp_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let udp_port = {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port()
        };

        // Start two TCP echo upstreams (to test hot-swap)
        let up_tcp_1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_tcp_1_addr = up_tcp_1.local_addr().unwrap();
        let up1_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = up_tcp_1.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let mut reply = b"u1:".to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = s.write_all(&reply).await;
                    }
                });
            }
        });

        let up_tcp_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_tcp_2_addr = up_tcp_2.local_addr().unwrap();
        let up2_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = up_tcp_2.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let mut reply = b"u2:".to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = s.write_all(&reply).await;
                    }
                });
            }
        });

        // Start UDP echo upstream
        let up_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_udp_addr = up_udp.local_addr().unwrap();
        let up_udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = up_udp.recv_from(&mut buf).await {
                let mut reply = b"pong:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = up_udp.send_to(&reply, peer).await;
            }
        });

        let mgr = L4Manager::with_workers(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 2);
        let tcp_listen = SocketAddr::from(([127, 0, 0, 1], tcp_port));
        let udp_listen = SocketAddr::from(([127, 0, 0, 1], udp_port));

        let mut tcp_map = HashMap::new();
        tcp_map.insert(
            tcp_listen,
            TcpTargetSet {
                servers: [up_tcp_1_addr.to_string()].into(),
                proxy_protocol: None,
                sticky_ip: false,
                ..Default::default()
            },
        );
        let mut udp_map = HashMap::new();
        udp_map.insert(
            udp_listen,
            UdpTargetSet {
                servers: [up_udp_addr.to_string()].into(),
                sticky_ip: false,
                ..Default::default()
            },
        );
        mgr.reconcile_addrs(&tcp_map, &udp_map);

        // Wait briefly for SO_REUSEPORT workers to bind and start accepting
        let mut tcp_ok = false;
        for _ in 0..30 {
            if let Ok(mut conn) = TcpStream::connect(tcp_listen).await {
                conn.write_all(b"hello").await.unwrap();
                let mut buf = [0u8; 32];
                let n = conn.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"u1:hello");
                tcp_ok = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(tcp_ok, "L4 TCP SO_REUSEPORT listener did not respond");

        // Hot-swap TCP target to up_tcp_2
        tcp_map.get_mut(&tcp_listen).unwrap().servers = [up_tcp_2_addr.to_string()].into();
        mgr.reconcile_addrs(&tcp_map, &udp_map);
        {
            let mut conn = TcpStream::connect(tcp_listen).await.unwrap();
            conn.write_all(b"swap").await.unwrap();
            let mut buf = [0u8; 32];
            let n = conn.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"u2:swap");
        }

        // Send multiple UDP echo requests across independent client sockets (hits multiple SO_REUSEPORT workers)
        for i in 0..8u8 {
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.connect(udp_listen).await.unwrap();
            let msg = format!("pkt-{i}");
            let mut got = false;
            for _ in 0..10 {
                client.send(msg.as_bytes()).await.unwrap();
                let mut buf = [0u8; 64];
                if let Ok(Ok(n)) = tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    client.recv(&mut buf),
                )
                .await
                {
                    assert_eq!(&buf[..n], format!("pong:pkt-{i}").as_bytes());
                    got = true;
                    break;
                }
            }
            assert!(got, "L4 UDP SO_REUSEPORT listener did not echo pkt-{i}");
        }

        tokio::task::spawn_blocking(move || mgr.shutdown_all())
            .await
            .unwrap();
        up1_task.abort();
        up2_task.abort();
        up_udp_task.abort();
    }
}
