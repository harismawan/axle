use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

const UDP_MAX_PACKET_SIZE: usize = 65_535;
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const UDP_PER_PORT_MAX_SESSIONS: usize = 512;
const UDP_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_DNS_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpTargetSet {
    pub servers: Vec<String>,
    pub sticky_ip: bool,
}

impl UdpTargetSet {
    fn select<'a>(&'a self, peer: SocketAddr, rr: &AtomicUsize) -> Option<&'a str> {
        if self.servers.is_empty() {
            return None;
        }
        let idx = if self.sticky_ip && self.servers.len() > 1 {
            let mut h = DefaultHasher::new();
            peer.ip().hash(&mut h);
            (h.finish() as usize) % self.servers.len()
        } else {
            rr.fetch_add(1, Ordering::Relaxed) % self.servers.len()
        };
        Some(self.servers[idx].as_str())
    }
}

struct UdpSession {
    target_addr: String,
    target_gen: AtomicU64,
    upstream: Arc<UdpSocket>,
    last_activity_ms: Arc<AtomicU64>,
    reply_seen: Arc<AtomicBool>,
    _global_permit: OwnedSemaphorePermit,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub type ResolvedUdpCache = Arc<ArcSwap<HashMap<String, Vec<SocketAddr>>>>;

async fn resolve_target_map(
    servers: &[String],
    prev: &HashMap<String, Vec<SocketAddr>>,
) -> HashMap<String, Vec<SocketAddr>> {
    let mut map = HashMap::with_capacity(servers.len());
    for srv in servers {
        if let Ok(addr) = srv.parse::<SocketAddr>() {
            map.insert(srv.clone(), vec![addr]);
            continue;
        }
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(UDP_RESOLVE_TIMEOUT, tokio::net::lookup_host(srv.as_str())).await
        {
            let list: Vec<SocketAddr> = addrs.collect();
            if !list.is_empty() {
                map.insert(srv.clone(), list);
                continue;
            }
        }
        // Preserve previously cached IPs on transient DNS lookup failure instead of blackholing
        // traffic for 30s; removed servers are naturally dropped because they are not in `servers`.
        if let Some(cached) = prev.get(srv) {
            map.insert(srv.clone(), cached.clone());
        }
    }
    map
}

/// Spawn a single background DNS resolver cache shared across all `SO_REUSEPORT` workers of a UDP port.
pub async fn spawn_udp_dns_resolver(
    targets: Arc<ArcSwap<UdpTargetSet>>,
    mut shutdown: watch::Receiver<bool>,
) -> (ResolvedUdpCache, tokio::task::JoinHandle<()>) {
    let empty_prev = HashMap::new();
    let initial_resolved = resolve_target_map(&targets.load().servers, &empty_prev).await;
    let resolved_cache = Arc::new(ArcSwap::from_pointee(initial_resolved));
    let resolver_cache = Arc::clone(&resolved_cache);
    let resolver_task = tokio::spawn(async move {
        let mut last_servers = targets.load().servers.clone();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_refresh = Instant::now();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tick.tick() => {
                    let cur = targets.load().servers.clone();
                    let prev_snap = resolver_cache.load();
                    let any_unresolved = cur.iter().any(|srv| {
                        srv.parse::<SocketAddr>().is_err() && !prev_snap.contains_key(srv)
                    });
                    if cur != last_servers
                        || any_unresolved
                        || last_refresh.elapsed() >= UDP_DNS_REFRESH_INTERVAL
                    {
                        let fresh = resolve_target_map(&cur, &prev_snap).await;
                        resolver_cache.store(Arc::new(fresh));
                        last_servers = cur;
                        last_refresh = Instant::now();
                    }
                }
            }
        }
    });
    (resolved_cache, resolver_task)
}

/// Bind `count` Linux `SO_REUSEPORT` non-blocking UDP sockets (with 2 MiB socket buffers) so
/// Linux 4-tuple hashing consistently routes each client flow to a dedicated worker thread.
#[cfg(target_os = "linux")]
pub fn bind_reuseport_udp_sockets(
    addr: SocketAddr,
    count: usize,
) -> std::io::Result<Vec<std::net::UdpSocket>> {
    use socket2::{Domain, Protocol, Socket, Type};

    let count = count.max(1);
    let mut out = Vec::with_capacity(count);
    let mut effective_addr = addr;

    for i in 0..count {
        let domain = Domain::for_address(effective_addr);
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        sock.set_reuse_port(true)?;
        let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
        let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
        sock.set_nonblocking(true)?;
        sock.bind(&effective_addr.into())?;
        let std_u: std::net::UdpSocket = sock.into();
        if i == 0 && effective_addr.port() == 0 {
            effective_addr = std_u.local_addr()?;
        }
        out.push(std_u);
    }
    Ok(out)
}

async fn bind_and_connect_any(candidates: &[SocketAddr]) -> Option<UdpSocket> {
    for &addr in candidates {
        let bind_ephemeral = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(sock) = UdpSocket::bind(bind_ephemeral).await else {
            continue;
        };
        if sock.connect(addr).await.is_ok() {
            return Some(sock);
        }
    }
    None
}

/// Bind a single UDP listener (with `AddrInUse` retry backoff) and serve it on the current runtime.
pub async fn run_udp_proxy_listener(
    bind_addr: SocketAddr,
    targets: Arc<ArcSwap<UdpTargetSet>>,
    target_gen: Arc<AtomicU64>,
    global_session_sem: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let front_sock = {
        let mut attempts = 0u32;
        loop {
            match UdpSocket::bind(bind_addr).await {
                Ok(s) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempts < 10 => {
                    attempts += 1;
                    let delay = Duration::from_millis(50 * u64::from(attempts));
                    tokio::select! {
                        _ = shutdown.changed() => return Ok(()),
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
                Err(e) => return Err(e),
            }
        }
    };
    let local_addr = front_sock.local_addr()?;
    info!(listen = %local_addr, "L4 UDP proxy listener started");
    let (resolved_cache, resolver_task) =
        spawn_udp_dns_resolver(Arc::clone(&targets), shutdown.clone()).await;
    let res = serve_udp_proxy_listener(
        front_sock,
        targets,
        target_gen,
        resolved_cache,
        global_session_sem,
        UDP_PER_PORT_MAX_SESSIONS,
        shutdown,
    )
    .await;
    resolver_task.abort();
    res
}

/// Serve an already-bound `UdpSocket` (either single-listener fallback or a per-core
/// `SO_REUSEPORT` worker socket) with a shard-local session table.
pub async fn serve_udp_proxy_listener(
    front_sock: UdpSocket,
    targets: Arc<ArcSwap<UdpTargetSet>>,
    target_gen: Arc<AtomicU64>,
    resolved_cache: ResolvedUdpCache,
    global_session_sem: Arc<Semaphore>,
    per_worker_port_cap: usize,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let front = Arc::new(front_sock);
    let local_addr = front.local_addr()?;
    let per_worker_port_cap = per_worker_port_cap.max(1);

    let started = Instant::now();
    let sessions: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSession>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let rr = AtomicUsize::new(0);

    // Periodic idle, finished, and removed-target session reaper
    let reaper_sessions = Arc::clone(&sessions);
    let reaper_targets = Arc::clone(&targets);
    let mut reaper_shutdown = shutdown.clone();
    let reaper_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        let idle_ms = UDP_SESSION_IDLE_TIMEOUT.as_millis() as u64;
        loop {
            tokio::select! {
                _ = reaper_shutdown.changed() => break,
                _ = interval.tick() => {
                    let now_ms = started.elapsed().as_millis() as u64;
                    let active_servers = reaper_targets.load();
                    let mut map = reaper_sessions.lock();
                    map.retain(|_, s| {
                        let last = s.last_activity_ms.load(Ordering::Relaxed);
                        !s.task.is_finished()
                            && now_ms.saturating_sub(last) < idle_ms
                            && active_servers.servers.iter().any(|srv| srv == &s.target_addr)
                    });
                }
            }
        }
    });

    let mut buf = vec![0u8; UDP_MAX_PACKET_SIZE];
    loop {
        if *shutdown.borrow() {
            break;
        }
        let recv_res = tokio::select! {
            _ = shutdown.changed() => {
                debug!(listen = %local_addr, "L4 UDP proxy listener stopping");
                break;
            }
            res = front.recv_from(&mut buf) => res,
        };

        let (n, peer_addr) = match recv_res {
            Ok(pair) => pair,
            Err(e) => {
                warn!(listen = %local_addr, error = %e, "L4 UDP recv_from error");
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };

        let now_ms = started.elapsed().as_millis() as u64;
        let cur_gen = target_gen.load(Ordering::Acquire);
        let existing = {
            let mut map = sessions.lock();
            match map.get(&peer_addr) {
                Some(s) if !s.task.is_finished() => {
                    if s.target_gen.load(Ordering::Relaxed) == cur_gen {
                        // Fast path: target set unchanged since session creation/last check.
                        s.last_activity_ms.store(now_ms, Ordering::Relaxed);
                        Some(Arc::clone(s))
                    } else {
                        let snap = targets.load();
                        if snap.servers.iter().any(|srv| srv == &s.target_addr) {
                            s.target_gen.store(cur_gen, Ordering::Relaxed);
                            s.last_activity_ms.store(now_ms, Ordering::Relaxed);
                            Some(Arc::clone(s))
                        } else {
                            map.remove(&peer_addr);
                            None
                        }
                    }
                }
                Some(_) => {
                    // Return pump died; recreate session.
                    map.remove(&peer_addr);
                    None
                }
                None => None,
            }
        };

        let session = if let Some(s) = existing {
            s
        } else {
            let snap = targets.load();
            let Some(target_addr) = snap.select(peer_addr, &rr) else {
                debug!(peer = %peer_addr, listen = %local_addr, "L4 UDP: no upstream targets");
                continue;
            };
            let target_addr_owned = target_addr.to_string();
            drop(snap);

            // Non-blocking target lookup: literal SocketAddr parses inline; hostnames read cached DNS.
            let candidates: Vec<SocketAddr> = if let Ok(addr) =
                target_addr_owned.parse::<SocketAddr>()
            {
                vec![addr]
            } else {
                let cache = resolved_cache.load();
                match cache.get(&target_addr_owned) {
                    Some(addrs) if !addrs.is_empty() => addrs.clone(),
                    _ => {
                        debug!(target = %target_addr_owned, "L4 UDP upstream hostname not yet resolved");
                        continue;
                    }
                }
            };

            // Enforce per-port and global UDP session caps BEFORE binding a new socket.
            // Prefer evicting unverified (no upstream reply yet) sessions before established ones.
            let global_permit = match global_session_sem.clone().try_acquire_owned() {
                Ok(p) => {
                    let mut map = sessions.lock();
                    if map.len() >= per_worker_port_cap {
                        if let Some(evict_key) = pick_eviction_candidate(&map) {
                            map.remove(&evict_key);
                        }
                    }
                    p
                }
                Err(_) => {
                    // Global cap reached: evict an unverified session on this port if possible
                    // so established sessions on other ports aren't starved by a spoofed flood.
                    let evicted = {
                        let mut map = sessions.lock();
                        if let Some(evict_key) = pick_unverified_eviction_candidate(&map) {
                            map.remove(&evict_key);
                            true
                        } else {
                            false
                        }
                    };
                    if !evicted {
                        debug!(peer = %peer_addr, listen = %local_addr, "L4 UDP global session cap reached; dropping packet");
                        continue;
                    }
                    match global_session_sem.clone().try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => continue,
                    }
                }
            };

            let Some(upstream_sock) = bind_and_connect_any(&candidates).await else {
                debug!(target = %target_addr_owned, "L4 UDP failed to bind/connect to any resolved address");
                continue;
            };
            let upstream = Arc::new(upstream_sock);
            let last_activity_ms = Arc::new(AtomicU64::new(now_ms));
            let reply_seen = Arc::new(AtomicBool::new(false));

            // Spawn return-path pump (upstream -> client)
            let pump_front = Arc::clone(&front);
            let pump_upstream = Arc::clone(&upstream);
            let pump_last = Arc::clone(&last_activity_ms);
            let pump_reply_seen = Arc::clone(&reply_seen);
            let pump_sessions = Arc::clone(&sessions);
            let mut pump_shutdown = shutdown.clone();
            let task = tokio::spawn(async move {
                let mut rbuf = vec![0u8; UDP_MAX_PACKET_SIZE];
                loop {
                    let res = tokio::select! {
                        _ = pump_shutdown.changed() => break,
                        r = pump_upstream.recv(&mut rbuf) => r,
                    };
                    match res {
                        Ok(rn) => {
                            pump_reply_seen.store(true, Ordering::Relaxed);
                            pump_last
                                .store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                            if let Err(e) = pump_front.send_to(&rbuf[..rn], peer_addr).await {
                                debug!(peer = %peer_addr, error = %e, "L4 UDP send_to client failed");
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                            // Transient ICMP Port Unreachable (e.g. upstream restart); keep session alive.
                            debug!(peer = %peer_addr, error = %e, "L4 UDP transient upstream ICMP error");
                            continue;
                        }
                        Err(e) => {
                            debug!(peer = %peer_addr, error = %e, "L4 UDP upstream recv failed");
                            break;
                        }
                    }
                }
                // Evict our own session entry so a finished pump never leaves a zombie entry.
                let mut map = pump_sessions.lock();
                if map
                    .get(&peer_addr)
                    .is_some_and(|entry| Arc::ptr_eq(&entry.upstream, &pump_upstream))
                {
                    map.remove(&peer_addr);
                }
            });

            let new_session = Arc::new(UdpSession {
                target_addr: target_addr_owned,
                target_gen: AtomicU64::new(cur_gen),
                upstream,
                last_activity_ms,
                reply_seen,
                _global_permit: global_permit,
                task,
            });
            sessions.lock().insert(peer_addr, Arc::clone(&new_session));
            new_session
        };

        if let Err(e) = session.upstream.send(&buf[..n]).await {
            debug!(peer = %peer_addr, error = %e, "L4 UDP forward to upstream failed");
        }
    }

    reaper_task.abort();
    sessions.lock().clear();
    Ok(())
}

/// Prefer evicting the oldest unverified (no upstream reply yet) session before established ones.
fn pick_eviction_candidate(map: &HashMap<SocketAddr, Arc<UdpSession>>) -> Option<SocketAddr> {
    pick_unverified_eviction_candidate(map).or_else(|| {
        map.iter()
            .min_by_key(|(_, s)| s.last_activity_ms.load(Ordering::Relaxed))
            .map(|(k, _)| *k)
    })
}

fn pick_unverified_eviction_candidate(
    map: &HashMap<SocketAddr, Arc<UdpSession>>,
) -> Option<SocketAddr> {
    map.iter()
        .filter(|(_, s)| !s.reply_seen.load(Ordering::Relaxed))
        .min_by_key(|(_, s)| s.last_activity_ms.load(Ordering::Relaxed))
        .map(|(k, _)| *k)
}
