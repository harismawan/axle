use crate::proxy::l4::L4Weights;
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
/// Maximum number of UDP datagrams drained per readiness wakeup / `recvmmsg` syscall.
const UDP_RECV_BATCH: usize = 16;

#[derive(Debug, Clone, Default)]
pub struct UdpTargetSet {
    pub servers: Arc<[String]>,
    pub weights: Option<Arc<L4Weights>>,
    pub sticky_ip: bool,
    pub router_name: Option<String>,
    pub entrypoint: Option<String>,
}

impl UdpTargetSet {
    pub(crate) fn same_config(&self, other: &Self, shared: &mut crate::util::SharedEq) -> bool {
        // No `..`, so that a new field cannot be forgotten here.
        let Self {
            servers,
            weights,
            sticky_ip,
            router_name,
            entrypoint,
        } = self;
        shared.eq(servers, &other.servers)
            && shared.eq_option(weights, &other.weights)
            && *sticky_ip == other.sticky_ip
            && *router_name == other.router_name
            && *entrypoint == other.entrypoint
    }

    fn select<'a>(&'a self, peer: SocketAddr, rr: &AtomicUsize) -> Option<&'a str> {
        if self.servers.is_empty() {
            return None;
        }
        let idx = if self.sticky_ip && self.servers.len() > 1 {
            let mut h = DefaultHasher::new();
            peer.ip().to_canonical().hash(&mut h);
            (h.finish() as usize) % self.servers.len()
        } else {
            let cursor = rr.fetch_add(1, Ordering::Relaxed);
            match &self.weights {
                Some(w) => w.pick(cursor, self.servers.len()),
                None => cursor % self.servers.len(),
            }
        };
        Some(self.servers[idx].as_str())
    }
}

impl PartialEq for UdpTargetSet {
    fn eq(&self, other: &Self) -> bool {
        self.same_config(other, &mut Default::default())
    }
}

impl Eq for UdpTargetSet {}

struct UdpSession {
    target_addr: String,
    target_gen: AtomicU64,
    upstream: Arc<UdpSocket>,
    last_activity_ms: Arc<AtomicU64>,
    reply_seen: Arc<AtomicBool>,
    _global_permit: OwnedSemaphorePermit,
    /// Held only until the first upstream reply (`reply_seen = true`) is observed; caps total
    /// unverified sessions across all ports so a spoofed flood on one port cannot starve others.
    _unverified_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    metrics: Option<Arc<crate::metrics::Metrics>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        // Release the unverified permit synchronously BEFORE aborting the pump task so
        // `try_acquire_owned()` immediately after `sessions.remove()` observes the freed slot.
        let _ = self._unverified_permit.lock().take();
        if let Some(ref m) = self.metrics {
            m.dec_l4_udp_session();
        }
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
    target_gen: Arc<AtomicU64>,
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
                        let changed = *prev_snap.as_ref() != fresh;
                        resolver_cache.store(Arc::new(fresh));
                        if changed {
                            target_gen.fetch_add(1, Ordering::Release);
                        }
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
    let count = count.max(1);
    let mut out = Vec::with_capacity(count);
    let mut effective_addr = addr;

    for i in 0..count {
        let std_u = crate::util::bind_reuseport_udp_socket(effective_addr)?;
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

#[cfg(target_os = "linux")]
struct LinuxUdpBatch {
    bufs: Vec<Vec<u8>>,
    addrs: Vec<libc::sockaddr_storage>,
    lens: [usize; UDP_RECV_BATCH],
    namelens: [usize; UDP_RECV_BATCH],
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
impl LinuxUdpBatch {
    fn new() -> Self {
        let bufs = (0..UDP_RECV_BATCH)
            .map(|_| vec![0u8; UDP_MAX_PACKET_SIZE])
            .collect();
        // SAFETY: `sockaddr_storage` is a C POD struct valid when zeroed.
        let addrs = vec![unsafe { std::mem::zeroed() }; UDP_RECV_BATCH];
        Self {
            bufs,
            addrs,
            lens: [0; UDP_RECV_BATCH],
            namelens: [0; UDP_RECV_BATCH],
        }
    }

    fn try_recv_batch(&mut self, sock: &UdpSocket) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd;

        // Build `iovec` and `mmsghdr` arrays on the stack inside this synchronous call so
        // `LinuxUdpBatch` holds no raw pointers across `.await` points and is naturally `Send`.
        // SAFETY: `iovec` and `mmsghdr` are C POD structs valid when zeroed.
        let mut iovs: [libc::iovec; UDP_RECV_BATCH] = unsafe { std::mem::zeroed() };
        let mut hdrs: [libc::mmsghdr; UDP_RECV_BATCH] = unsafe { std::mem::zeroed() };
        for i in 0..UDP_RECV_BATCH {
            iovs[i].iov_base = self.bufs[i].as_mut_ptr().cast();
            iovs[i].iov_len = UDP_MAX_PACKET_SIZE;
            hdrs[i].msg_hdr.msg_name = (&mut self.addrs[i] as *mut libc::sockaddr_storage).cast();
            hdrs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdrs[i].msg_hdr.msg_iov = &mut iovs[i];
            hdrs[i].msg_hdr.msg_iovlen = 1;
        }

        let fd = sock.as_raw_fd();
        let mut got = 0usize;
        let res = sock.try_io(tokio::io::Interest::READABLE, || {
            // SAFETY: `hdrs` points to `UDP_RECV_BATCH` valid `mmsghdr` structs whose `iovec`
            // and `sockaddr_storage` pointers remain valid for the duration of the syscall.
            let rc = unsafe {
                libc::recvmmsg(
                    fd,
                    hdrs.as_mut_ptr(),
                    UDP_RECV_BATCH as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                    std::ptr::null_mut(),
                )
            };
            if rc < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                let n = (rc as usize).min(UDP_RECV_BATCH);
                if n < UDP_RECV_BATCH {
                    // Kernel hit EAGAIN internally after filling `n < UDP_RECV_BATCH` packets.
                    // Return `WouldBlock` to `try_io` so Tokio clears pre-syscall `READABLE`
                    // readiness race-free, avoiding a wasted second `recvmmsg` wakeup.
                    got = n;
                    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
                } else {
                    Ok(n)
                }
            }
        });
        let count = match res {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && got > 0 => got,
            Err(e) => return Err(e),
        };
        for i in 0..count {
            self.lens[i] = (hdrs[i].msg_len as usize).min(UDP_MAX_PACKET_SIZE);
            self.namelens[i] = hdrs[i].msg_hdr.msg_namelen as usize;
        }
        Ok(count)
    }

    #[inline]
    fn packet(&self, idx: usize) -> Option<(&[u8], SocketAddr)> {
        let len = self.lens[idx];
        let namelen = self.namelens[idx];
        let peer = sockaddr_storage_to_socket_addr(&self.addrs[idx], namelen)?;
        Some((&self.bufs[idx][..len], peer))
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
#[inline]
fn sockaddr_storage_to_socket_addr(
    storage: &libc::sockaddr_storage,
    namelen: usize,
) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            if namelen < std::mem::size_of::<libc::sockaddr_in>() {
                return None;
            }
            // SAFETY: `ss_family == AF_INET` and `namelen >= size_of::<sockaddr_in>()`.
            let sin: libc::sockaddr_in = unsafe {
                std::ptr::read_unaligned(storage as *const _ as *const libc::sockaddr_in)
            };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            if namelen < std::mem::size_of::<libc::sockaddr_in6>() {
                return None;
            }
            // SAFETY: `ss_family == AF_INET6` and `namelen >= size_of::<sockaddr_in6>()`.
            let sin6: libc::sockaddr_in6 = unsafe {
                std::ptr::read_unaligned(storage as *const _ as *const libc::sockaddr_in6)
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Shared runtime configuration for an L4 UDP proxy listener or worker shard.
pub struct UdpProxyConfig {
    pub targets: Arc<ArcSwap<UdpTargetSet>>,
    pub target_gen: Arc<AtomicU64>,
    pub global_session_sem: Arc<Semaphore>,
    pub unverified_session_sem: Arc<Semaphore>,
    pub per_worker_port_cap: usize,
    pub runtime: crate::proxy::l4::tcp::L4RuntimeContext,
}

/// Bind a single UDP listener (with `AddrInUse` retry backoff) and serve it on the current runtime.
pub async fn run_udp_proxy_listener(
    bind_addr: SocketAddr,
    mut cfg: UdpProxyConfig,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let Some(front_sock) =
        crate::util::bind_with_addr_in_use_retry(&mut shutdown, || UdpSocket::bind(bind_addr))
            .await?
    else {
        return Ok(());
    };
    let local_addr = front_sock.local_addr()?;
    info!(listen = %local_addr, "L4 UDP proxy listener started");
    let (resolved_cache, resolver_task) = spawn_udp_dns_resolver(
        Arc::clone(&cfg.targets),
        Arc::clone(&cfg.target_gen),
        shutdown.clone(),
    )
    .await;
    cfg.per_worker_port_cap = cfg.per_worker_port_cap.max(1);
    let res = serve_udp_proxy_listener(front_sock, cfg, resolved_cache, shutdown).await;
    resolver_task.abort();
    res
}

struct UdpForwardCtx<'a> {
    local_addr: SocketAddr,
    started: Instant,
    front: &'a Arc<UdpSocket>,
    targets: &'a Arc<ArcSwap<UdpTargetSet>>,
    resolved_cache: &'a ResolvedUdpCache,
    global_session_sem: &'a Arc<Semaphore>,
    unverified_session_sem: &'a Arc<Semaphore>,
    per_worker_port_cap: usize,
    sessions: &'a Arc<Mutex<HashMap<SocketAddr, Arc<UdpSession>>>>,
    rr: &'a AtomicUsize,
    runtime: &'a crate::proxy::l4::tcp::L4RuntimeContext,
    shutdown: &'a watch::Receiver<bool>,
}

async fn forward_udp_packet(
    pkt: &[u8],
    peer_addr: SocketAddr,
    now_ms: u64,
    cur_gen: u64,
    ctx: &UdpForwardCtx<'_>,
) {
    let existing = {
        let mut map = ctx.sessions.lock();
        match map.get(&peer_addr) {
            Some(s) if !s.task.is_finished() => {
                if s.target_gen.load(Ordering::Relaxed) == cur_gen {
                    // Fast path: target set unchanged since session creation/last check.
                    s.last_activity_ms.store(now_ms, Ordering::Relaxed);
                    Some(Arc::clone(s))
                } else {
                    let snap = ctx.targets.load();
                    let server_still_active = snap.servers.iter().any(|srv| srv == &s.target_addr);
                    // Also re-validate connected IP against latest DNS cache when `target_gen` bumped.
                    let ip_still_valid = if server_still_active {
                        if s.target_addr.parse::<SocketAddr>().is_ok() {
                            true
                        } else if let Ok(connected_peer) = s.upstream.peer_addr() {
                            let cache = ctx.resolved_cache.load();
                            cache
                                .get(&s.target_addr)
                                .is_some_and(|addrs| addrs.contains(&connected_peer))
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if ip_still_valid {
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
        let snap = ctx.targets.load();
        let Some(target_addr) = snap.select(peer_addr, ctx.rr) else {
            if let Some(ref m) = ctx.runtime.metrics {
                m.record_l4_udp_error();
            }
            debug!(peer = %peer_addr, listen = %ctx.local_addr, "L4 UDP: no upstream targets");
            return;
        };
        let target_addr_owned = target_addr.to_string();
        #[cfg(feature = "pangolin")]
        let log_meta = if ctx.runtime.access_log.is_some() {
            Some((snap.router_name.clone(), snap.entrypoint.clone()))
        } else {
            None
        };
        drop(snap);

        // Non-blocking target lookup: literal SocketAddr parses inline; hostnames read cached DNS.
        let candidates: Vec<SocketAddr> = if let Ok(addr) = target_addr_owned.parse::<SocketAddr>()
        {
            vec![addr]
        } else {
            let cache = ctx.resolved_cache.load();
            match cache.get(&target_addr_owned) {
                Some(addrs) if !addrs.is_empty() => addrs.clone(),
                _ => {
                    debug!(target = %target_addr_owned, "L4 UDP upstream hostname not yet resolved");
                    return;
                }
            }
        };

        // Enforce unverified, per-port, and global UDP session caps BEFORE binding a new socket.
        // Never evict established (`reply_seen == true`) sessions to admit an unverified packet;
        // only evict the oldest unverified session on this port, otherwise drop the new packet.
        // Bounding total unverified sessions via `unverified_session_sem` (<= 50% of global cap)
        // prevents a spoofed-source flood on one UDP port from starving other ports on the worker.
        let unverified_permit = match ctx.unverified_session_sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                let evicted = {
                    let mut map = ctx.sessions.lock();
                    if let Some(evict_key) = pick_unverified_eviction_candidate(&map) {
                        map.remove(&evict_key);
                        true
                    } else {
                        false
                    }
                };
                if !evicted {
                    if let Some(ref m) = ctx.runtime.metrics {
                        m.record_l4_udp_error();
                    }
                    debug!(peer = %peer_addr, listen = %ctx.local_addr, "L4 UDP unverified session cap reached; dropping packet");
                    return;
                }
                match ctx.unverified_session_sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        if let Some(ref m) = ctx.runtime.metrics {
                            m.record_l4_udp_error();
                        }
                        return;
                    }
                }
            }
        };

        let global_permit = match ctx.global_session_sem.clone().try_acquire_owned() {
            Ok(p) => {
                let mut map = ctx.sessions.lock();
                if map.len() >= ctx.per_worker_port_cap {
                    if let Some(evict_key) = pick_unverified_eviction_candidate(&map) {
                        map.remove(&evict_key);
                    } else {
                        drop(map);
                        drop(p);
                        drop(unverified_permit);
                        if let Some(ref m) = ctx.runtime.metrics {
                            m.record_l4_udp_error();
                        }
                        debug!(peer = %peer_addr, listen = %ctx.local_addr, "L4 UDP per-port established session cap reached; dropping packet");
                        return;
                    }
                }
                p
            }
            Err(_) => {
                let evicted = {
                    let mut map = ctx.sessions.lock();
                    if let Some(evict_key) = pick_unverified_eviction_candidate(&map) {
                        map.remove(&evict_key);
                        true
                    } else {
                        false
                    }
                };
                if !evicted {
                    drop(unverified_permit);
                    if let Some(ref m) = ctx.runtime.metrics {
                        m.record_l4_udp_error();
                    }
                    debug!(peer = %peer_addr, listen = %ctx.local_addr, "L4 UDP global session cap reached; dropping packet");
                    return;
                }
                match ctx.global_session_sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        drop(unverified_permit);
                        if let Some(ref m) = ctx.runtime.metrics {
                            m.record_l4_udp_error();
                        }
                        return;
                    }
                }
            }
        };

        let Some(upstream_sock) = bind_and_connect_any(&candidates).await else {
            if let Some(ref m) = ctx.runtime.metrics {
                m.record_l4_udp_error();
            }
            debug!(target = %target_addr_owned, "L4 UDP failed to bind/connect to any resolved address");
            return;
        };
        #[cfg(feature = "pangolin")]
        if let (Some(ref log), Some((ref rname, ref ep))) = (&ctx.runtime.access_log, &log_meta) {
            let dst = upstream_sock.peer_addr().unwrap_or(ctx.local_addr);
            log.record_l4("udp", peer_addr, dst, rname.as_deref(), ep.as_deref(), None);
        }
        let upstream = Arc::new(upstream_sock);
        let last_activity_ms = Arc::new(AtomicU64::new(now_ms));
        let reply_seen = Arc::new(AtomicBool::new(false));
        let unverified_slot = Arc::new(Mutex::new(Some(unverified_permit)));

        // Spawn return-path pump (upstream -> client) with batched non-blocking drain.
        let pump_front = Arc::clone(ctx.front);
        let pump_upstream = Arc::clone(&upstream);
        let pump_last = Arc::clone(&last_activity_ms);
        let pump_reply_seen = Arc::clone(&reply_seen);
        let pump_unverified = Arc::clone(&unverified_slot);
        let pump_sessions = Arc::clone(ctx.sessions);
        let mut pump_shutdown = ctx.shutdown.clone();
        let started = ctx.started;
        let task = tokio::spawn(async move {
            // Borrow a worker thread-local 64 KiB scratch buffer during synchronous
            // `try_recv` + `try_send_to` so idle/flood UDP sessions hold 0 bytes of packet buffer
            // instead of 64 KiB each; copy only on the rare `WouldBlock` `.await` path.
            thread_local! {
                static UDP_RETURN_SCRATCH: std::cell::RefCell<Box<[u8]>> =
                    std::cell::RefCell::new(vec![0u8; UDP_MAX_PACKET_SIZE].into_boxed_slice());
            }
            loop {
                let ready_res = tokio::select! {
                    biased;
                    _ = pump_shutdown.changed() => break,
                    r = pump_upstream.readable() => r,
                };
                if let Err(e) = ready_res {
                    debug!(peer = %peer_addr, error = %e, "L4 UDP upstream readable failed");
                    break;
                }
                enum RecvStep {
                    Sent,
                    PendingSend(Vec<u8>),
                    WouldBlockRecv,
                    Continue,
                    Fatal,
                }
                let mut drained_any = false;
                let mut fatal = false;
                for _ in 0..UDP_RECV_BATCH {
                    let step = UDP_RETURN_SCRATCH.with(|cell| {
                        let mut rbuf = cell.borrow_mut();
                        match pump_upstream.try_recv(&mut rbuf) {
                            Ok(rn) => {
                                drained_any = true;
                                match pump_front.try_send_to(&rbuf[..rn], peer_addr) {
                                    Ok(_) => RecvStep::Sent,
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                        RecvStep::PendingSend(rbuf[..rn].to_vec())
                                    }
                                    Err(e) => {
                                        debug!(peer = %peer_addr, error = %e, "L4 UDP send_to client failed");
                                        RecvStep::Sent
                                    }
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                RecvStep::WouldBlockRecv
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                                debug!(peer = %peer_addr, error = %e, "L4 UDP transient upstream ICMP error");
                                RecvStep::Continue
                            }
                            Err(e) => {
                                debug!(peer = %peer_addr, error = %e, "L4 UDP upstream recv failed");
                                RecvStep::Fatal
                            }
                        }
                    });
                    match step {
                        RecvStep::Sent | RecvStep::Continue => {}
                        RecvStep::PendingSend(pkt) => {
                            if let Err(se) = pump_front.send_to(&pkt, peer_addr).await {
                                debug!(peer = %peer_addr, error = %se, "L4 UDP send_to client failed");
                            }
                        }
                        RecvStep::WouldBlockRecv => break,
                        RecvStep::Fatal => {
                            fatal = true;
                            break;
                        }
                    }
                }
                if drained_any {
                    if !pump_reply_seen.swap(true, Ordering::Relaxed) {
                        let _ = pump_unverified.lock().take();
                    }
                    pump_last.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                }
                if fatal {
                    break;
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

        if let Some(ref m) = ctx.runtime.metrics {
            m.inc_l4_udp_session();
        }
        let new_session = Arc::new(UdpSession {
            target_addr: target_addr_owned,
            target_gen: AtomicU64::new(cur_gen),
            upstream,
            last_activity_ms,
            reply_seen,
            _global_permit: global_permit,
            _unverified_permit: unverified_slot,
            metrics: ctx.runtime.metrics.clone(),
            task,
        });
        ctx.sessions
            .lock()
            .insert(peer_addr, Arc::clone(&new_session));
        new_session
    };

    // Perform a direct non-blocking kernel `send()` via `socket2::SockRef` (bypasses Tokio's
    // initial unprimed `WRITABLE` readiness flag on newly bound sockets while never `.await`ing
    // on the shared front receive loop, preventing head-of-line blocking).
    match socket2::SockRef::from(&*session.upstream).send(pkt) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            if let Some(ref m) = ctx.runtime.metrics {
                m.record_l4_udp_error();
            }
            debug!(peer = %peer_addr, "L4 UDP upstream send buffer full; dropping datagram");
        }
        Err(e) => {
            if let Some(ref m) = ctx.runtime.metrics {
                m.record_l4_udp_error();
            }
            debug!(peer = %peer_addr, error = %e, "L4 UDP forward to upstream failed");
        }
    }
}

/// Serve an already-bound `UdpSocket` (either single-listener fallback or a per-core
/// `SO_REUSEPORT` worker socket) with a shard-local session table and batched `recvmmsg` on Linux.
pub async fn serve_udp_proxy_listener(
    front_sock: UdpSocket,
    cfg: UdpProxyConfig,
    resolved_cache: ResolvedUdpCache,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let UdpProxyConfig {
        targets,
        target_gen,
        global_session_sem,
        unverified_session_sem,
        per_worker_port_cap,
        runtime,
    } = cfg;
    let front = Arc::new(front_sock);
    let local_addr = front.local_addr()?;
    let per_worker_port_cap = per_worker_port_cap.max(1);

    let started = Instant::now();
    let sessions: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSession>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let rr = AtomicUsize::new(0);

    // Periodic idle, finished, removed-target, and stale-DNS session reaper.
    // Unverified (no upstream reply yet) sessions expire faster (10s) than established ones (60s).
    let reaper_sessions = Arc::clone(&sessions);
    let reaper_targets = Arc::clone(&targets);
    let reaper_resolved = Arc::clone(&resolved_cache);
    let mut reaper_shutdown = shutdown.clone();
    let reaper_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        let idle_ms = UDP_SESSION_IDLE_TIMEOUT.as_millis() as u64;
        let unverified_idle_ms = 10_000u64.min(idle_ms);
        loop {
            tokio::select! {
                _ = reaper_shutdown.changed() => break,
                _ = interval.tick() => {
                    let now_ms = started.elapsed().as_millis() as u64;
                    let active_servers = reaper_targets.load();
                    let resolved = reaper_resolved.load();
                    let mut map = reaper_sessions.lock();
                    map.retain(|_, s| {
                        let last = s.last_activity_ms.load(Ordering::Relaxed);
                        let limit = if s.reply_seen.load(Ordering::Relaxed) {
                            idle_ms
                        } else {
                            unverified_idle_ms
                        };
                        let server_active =
                            active_servers.servers.iter().any(|srv| srv == &s.target_addr);
                        let ip_still_valid = if server_active {
                            if s.target_addr.parse::<SocketAddr>().is_ok() {
                                true
                            } else if let Ok(peer) = s.upstream.peer_addr() {
                                resolved
                                    .get(&s.target_addr)
                                    .is_some_and(|addrs| addrs.contains(&peer))
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        !s.task.is_finished()
                            && now_ms.saturating_sub(last) < limit
                            && ip_still_valid
                    });
                }
            }
        }
    });

    #[cfg(target_os = "linux")]
    let mut batch = LinuxUdpBatch::new();
    #[cfg(not(target_os = "linux"))]
    let mut buf = vec![0u8; UDP_MAX_PACKET_SIZE];

    loop {
        if *shutdown.borrow() {
            break;
        }
        let ready_res = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                debug!(listen = %local_addr, "L4 UDP proxy listener stopping");
                break;
            }
            res = front.readable() => res,
        };
        if let Err(e) = ready_res {
            warn!(listen = %local_addr, error = %e, "L4 UDP readable error");
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        }

        let now_ms = started.elapsed().as_millis() as u64;
        let cur_gen = target_gen.load(Ordering::Acquire);
        let fwd_ctx = UdpForwardCtx {
            local_addr,
            started,
            front: &front,
            targets: &targets,
            resolved_cache: &resolved_cache,
            global_session_sem: &global_session_sem,
            unverified_session_sem: &unverified_session_sem,
            per_worker_port_cap,
            sessions: &sessions,
            rr: &rr,
            runtime: &runtime,
            shutdown: &shutdown,
        };

        #[cfg(target_os = "linux")]
        {
            match batch.try_recv_batch(&front) {
                Ok(count) => {
                    for idx in 0..count {
                        if let Some((pkt, peer_addr)) = batch.packet(idx) {
                            forward_udp_packet(pkt, peer_addr, now_ms, cur_gen, &fwd_ctx).await;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    warn!(listen = %local_addr, error = %e, "L4 UDP recvmmsg error");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            for _ in 0..UDP_RECV_BATCH {
                match front.try_recv_from(&mut buf) {
                    Ok((n, peer_addr)) => {
                        forward_udp_packet(&buf[..n], peer_addr, now_ms, cur_gen, &fwd_ctx).await;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        warn!(listen = %local_addr, error = %e, "L4 UDP recv_from error");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        break;
                    }
                }
            }
        }
    }

    reaper_task.abort();
    sessions.lock().clear();
    Ok(())
}

fn pick_unverified_eviction_candidate(
    map: &HashMap<SocketAddr, Arc<UdpSession>>,
) -> Option<SocketAddr> {
    map.iter()
        .filter(|(_, s)| !s.reply_seen.load(Ordering::Relaxed))
        .min_by_key(|(_, s)| s.last_activity_ms.load(Ordering::Relaxed))
        .map(|(k, _)| *k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn sticky_ip_canonicalizes_ipv4_mapped_ipv6() {
        let targets = UdpTargetSet {
            servers: (0..16).map(|i| format!("10.0.0.{i}:51820")).collect(),
            sticky_ip: true,
            router_name: None,
            entrypoint: None,
            weights: None,
        };
        let rr = AtomicUsize::new(0);
        for octet in [1u8, 7, 42, 128, 203] {
            let v4 = Ipv4Addr::new(192, 0, 2, octet);
            let mapped = v4.to_ipv6_mapped();
            let s4 = targets.select(SocketAddr::new(IpAddr::V4(v4), 10001), &rr);
            let s6 = targets.select(SocketAddr::new(IpAddr::V6(mapped), 20002), &rr);
            assert_eq!(
                s4, s6,
                "IPv4 {v4} and IPv4-mapped IPv6 {mapped} must hash to identical sticky backend"
            );
        }
    }

    #[test]
    fn reload_comparison_notices_a_change_in_every_field() {
        // Built anew each time, so that equal values are not one allocation.
        let set = || UdpTargetSet {
            servers: ["127.0.0.1:1".to_string(), "127.0.0.1:2".to_string()].into(),
            weights: Some(Arc::new(L4Weights::new(vec![1, 1]))),
            sticky_ip: false,
            router_name: Some("r".into()),
            entrypoint: Some("udp-1".into()),
        };
        assert!(set() == set());
        type Change = (&'static str, fn(&mut UdpTargetSet));
        let changes: [Change; 6] = [
            ("servers", |s| Arc::make_mut(&mut s.servers).reverse()),
            ("weights", |s| {
                s.weights = Some(Arc::new(L4Weights::new(vec![2, 1])))
            }),
            ("no weights", |s| s.weights = None),
            ("sticky_ip", |s| s.sticky_ip = true),
            ("router_name", |s| s.router_name = None),
            ("entrypoint", |s| s.entrypoint = None),
        ];
        for (field, change) in changes {
            let mut other = set();
            change(&mut other);
            assert!(set() != other, "{field}");
        }
    }
}
