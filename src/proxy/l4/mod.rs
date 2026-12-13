pub mod proxy_protocol;
pub mod tcp;
pub mod udp;

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tcp::{run_tcp_proxy_listener, TcpTargetSet};
use tokio::sync::{watch, Semaphore};
use tracing::{info, warn};
use udp::{run_udp_proxy_listener, UdpTargetSet};

/// Global concurrency/FD caps shared across all dynamic L4 listeners so raw-port floods
/// can never exhaust process file descriptors and impact L7 HTTPS traffic.
const L4_MAX_TCP_CONNECTIONS: usize = 4096;
const L4_MAX_UDP_SESSIONS: usize = 1024;

/// Desired snapshot of all L4 raw TCP and UDP listeners reconciled from Pangolin.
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
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Dynamic L4 TCP & UDP listener manager.
///
/// Reconciles active raw TCP/UDP port listeners against Pangolin's dynamic config:
/// - New ports are bound automatically without restarting Axle.
/// - Existing ports hot-swap upstream targets / PROXY protocol settings via `ArcSwap` with zero
///   dropped connections.
/// - Removed ports are cleanly stopped.
pub struct L4Manager {
    bind_ip: IpAddr,
    tcp_sem: Arc<Semaphore>,
    udp_sem: Arc<Semaphore>,
    tcp: Mutex<HashMap<u16, RunningTcpPort>>,
    udp: Mutex<HashMap<u16, RunningUdpPort>>,
}

impl L4Manager {
    pub fn new(bind_ip: IpAddr) -> Self {
        Self {
            bind_ip,
            tcp_sem: Arc::new(Semaphore::new(L4_MAX_TCP_CONNECTIONS)),
            udp_sem: Arc::new(Semaphore::new(L4_MAX_UDP_SESSIONS)),
            tcp: Mutex::new(HashMap::new()),
            udp: Mutex::new(HashMap::new()),
        }
    }

    pub fn reconcile(&self, desired: &L4DesiredState) {
        // 1. Reconcile TCP listeners
        {
            let mut map = self.tcp.lock();
            let to_remove: Vec<u16> = map
                .keys()
                .copied()
                .filter(|p| !desired.tcp_ports.contains_key(p))
                .collect();
            for port in to_remove {
                if let Some(running) = map.remove(&port) {
                    let _ = running.stop_tx.send(true);
                    running.task.abort();
                    info!(port, "stopping removed L4 TCP listener");
                }
            }

            for (&port, target_set) in &desired.tcp_ports {
                let alive = map.get(&port).is_some_and(|r| !r.task.is_finished());
                if alive {
                    if let Some(running) = map.get(&port) {
                        if running.targets.load().as_ref() != target_set {
                            running.targets.store(Arc::new(target_set.clone()));
                            info!(port, servers = ?target_set.servers, "hot-swapped L4 TCP targets");
                        }
                    }
                } else {
                    map.remove(&port);
                    let targets = Arc::new(ArcSwap::from_pointee(target_set.clone()));
                    let (stop_tx, stop_rx) = watch::channel(false);
                    let addr = SocketAddr::new(self.bind_ip, port);
                    let task_targets = Arc::clone(&targets);
                    let sem = Arc::clone(&self.tcp_sem);
                    let task = tokio::spawn(async move {
                        if let Err(e) =
                            run_tcp_proxy_listener(addr, task_targets, sem, stop_rx).await
                        {
                            warn!(listen = %addr, error = %e, "L4 TCP listener failed");
                        }
                    });
                    map.insert(
                        port,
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
            let to_remove: Vec<u16> = map
                .keys()
                .copied()
                .filter(|p| !desired.udp_ports.contains_key(p))
                .collect();
            for port in to_remove {
                if let Some(running) = map.remove(&port) {
                    let _ = running.stop_tx.send(true);
                    running.task.abort();
                    info!(port, "stopping removed L4 UDP listener");
                }
            }

            for (&port, target_set) in &desired.udp_ports {
                let alive = map.get(&port).is_some_and(|r| !r.task.is_finished());
                if alive {
                    if let Some(running) = map.get(&port) {
                        if running.targets.load().as_ref() != target_set {
                            running.targets.store(Arc::new(target_set.clone()));
                            info!(port, servers = ?target_set.servers, "hot-swapped L4 UDP targets");
                        }
                    }
                } else {
                    map.remove(&port);
                    let targets = Arc::new(ArcSwap::from_pointee(target_set.clone()));
                    let (stop_tx, stop_rx) = watch::channel(false);
                    let addr = SocketAddr::new(self.bind_ip, port);
                    let task_targets = Arc::clone(&targets);
                    let sem = Arc::clone(&self.udp_sem);
                    let task = tokio::spawn(async move {
                        if let Err(e) =
                            run_udp_proxy_listener(addr, task_targets, sem, stop_rx).await
                        {
                            warn!(listen = %addr, error = %e, "L4 UDP listener failed");
                        }
                    });
                    map.insert(
                        port,
                        RunningUdpPort {
                            targets,
                            stop_tx,
                            task,
                        },
                    );
                }
            }
        }
    }

    pub fn shutdown_all(&self) {
        let mut tcp = self.tcp.lock();
        for (_, r) in tcp.drain() {
            let _ = r.stop_tx.send(true);
            r.task.abort();
        }
        let mut udp = self.udp.lock();
        for (_, r) in udp.drain() {
            let _ = r.stop_tx.send(true);
            r.task.abort();
        }
    }
}

impl Drop for L4Manager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}
