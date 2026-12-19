use crate::proxy::l4::proxy_protocol::{encode_proxy_header, ProxyProtocolOutVersion};
use arc_swap::ArcSwap;
use ipnet::IpNet;
use parking_lot::Mutex;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tracing::{debug, info, warn};

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(feature = "pangolin")]
const TCP_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle timeout check interval (30s) and threshold (20 ticks = 600s).
const TCP_IDLE_TICK: Duration = Duration::from_secs(30);
const TCP_IDLE_MAX_TICKS: u32 = 20;
/// Copy buffer size per direction (32 KiB cuts syscalls 4x vs Tokio's 8 KiB default on bulk streams).
const TCP_COPY_BUF_BYTES: usize = 32 * 1024;
/// Hard cap on distinct client IP entries tracked by a single `inFlightConn` limiter.
const MAX_INFLIGHT_IP_ENTRIES: usize = 65_536;

/// Runtime hooks shared with L4 TCP/UDP listeners (live SNI cert resolver & TLS options
/// for per-route raw TCP TLS termination, optional non-blocking Pangolin access log writer,
/// and optional lock-free Prometheus metrics collector).
#[derive(Clone, Default)]
pub struct L4RuntimeContext {
    #[cfg(feature = "pangolin")]
    pub tcp_cert_resolver: Option<Arc<ArcSwap<crate::tls::SniCertResolver>>>,
    #[cfg(feature = "pangolin")]
    pub tls_options: Option<Arc<ArcSwap<crate::tls::TlsServerOptions>>>,
    #[cfg(feature = "pangolin")]
    pub tls_gen: Option<Arc<std::sync::atomic::AtomicU64>>,
    #[cfg(feature = "pangolin")]
    pub access_log: Option<Arc<crate::pangolin::access_log::PangolinAccessLog>>,
    pub metrics: Option<Arc<crate::metrics::Metrics>>,
}

impl L4RuntimeContext {
    pub fn with_metrics(metrics: Arc<crate::metrics::Metrics>) -> Self {
        Self {
            metrics: Some(metrics),
            #[cfg(feature = "pangolin")]
            tcp_cert_resolver: None,
            #[cfg(feature = "pangolin")]
            tls_options: None,
            #[cfg(feature = "pangolin")]
            tls_gen: None,
            #[cfg(feature = "pangolin")]
            access_log: None,
        }
    }
}

struct L4TcpConnMetricGuard(Option<Arc<crate::metrics::Metrics>>);

impl L4TcpConnMetricGuard {
    #[inline]
    fn new(metrics: Option<Arc<crate::metrics::Metrics>>) -> Self {
        if let Some(ref m) = metrics {
            m.record_l4_tcp_connect();
        }
        Self(metrics)
    }
}

impl Drop for L4TcpConnMetricGuard {
    #[inline]
    fn drop(&mut self) {
        if let Some(ref m) = self.0 {
            m.record_l4_tcp_disconnect();
        }
    }
}

struct IdleTrackedTcp<T> {
    inner: T,
    activity: Arc<AtomicBool>,
}

impl<T> IdleTrackedTcp<T> {
    #[inline]
    fn touch(&self) {
        self.activity.store(true, Ordering::Relaxed);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for IdleTrackedTcp<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.touch();
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for IdleTrackedTcp<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.touch();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// TLS handling mode for a compiled L4 TCP router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpTlsMode {
    /// Plain TCP forwarding (no TLS termination).
    None,
    /// TLS passthrough: peek SNI for routing and replay raw ClientHello bytes verbatim to upstream.
    Passthrough,
    /// TLS termination: terminate TLS with Axle's live certificates and forward decrypted stream.
    Terminate,
}

/// Bounded per-client-IP concurrent TCP connection limiter with RAII release on drop.
#[derive(Debug)]
pub struct TcpInFlightLimiter {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

/// RAII guard decrementing an IP's active connection count when the TCP tunnel finishes.
pub struct TcpInFlightGuard {
    limiter: Arc<TcpInFlightLimiter>,
    ip: IpAddr,
}

impl Drop for TcpInFlightGuard {
    fn drop(&mut self) {
        let mut map = self.limiter.counts.lock();
        if let Some(c) = map.get_mut(&self.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

impl TcpInFlightLimiter {
    pub fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip,
            counts: Mutex::new(HashMap::new()),
        }
    }

    #[inline]
    pub fn max_per_ip(&self) -> usize {
        self.max_per_ip
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<TcpInFlightGuard> {
        if self.max_per_ip == 0 {
            return None;
        }
        let canonical = ip.to_canonical();
        let mut map = self.counts.lock();
        let cur = map.get(&canonical).copied().unwrap_or(0);
        if cur >= self.max_per_ip {
            return None;
        }
        if cur == 0 && map.len() >= MAX_INFLIGHT_IP_ENTRIES {
            return None;
        }
        map.insert(canonical, cur + 1);
        Some(TcpInFlightGuard {
            limiter: Arc::clone(self),
            ip: canonical,
        })
    }
}

/// Compiled L4 TCP middleware enforced before connecting to upstream.
#[derive(Debug, Clone)]
pub enum CompiledTcpMiddleware {
    /// Allow only client IPs matching at least one canonicalized CIDR (fail-closed if empty).
    IpAllowList(Vec<IpNet>),
    /// Bound concurrent connections per client IP with RAII Drop guard.
    InFlightConn(Arc<TcpInFlightLimiter>),
    /// Fail-closed sentinel for unknown, unresolved, or misconfigured TCP middlewares.
    RejectAll,
}

impl PartialEq for CompiledTcpMiddleware {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::IpAllowList(a), Self::IpAllowList(b)) => a == b,
            (Self::InFlightConn(a), Self::InFlightConn(b)) => a.max_per_ip() == b.max_per_ip(),
            (Self::RejectAll, Self::RejectAll) => true,
            _ => false,
        }
    }
}

impl Eq for CompiledTcpMiddleware {}

/// Evaluate all compiled TCP middlewares in order, returning RAII guards on allow or `None` on reject.
pub fn enforce_tcp_middlewares(
    middlewares: &[CompiledTcpMiddleware],
    client_ip: IpAddr,
) -> Option<smallvec::SmallVec<[TcpInFlightGuard; 2]>> {
    let canonical = client_ip.to_canonical();
    let mut guards = smallvec::SmallVec::new();
    for mw in middlewares {
        match mw {
            CompiledTcpMiddleware::RejectAll => return None,
            CompiledTcpMiddleware::IpAllowList(nets) => {
                if nets.is_empty() || !nets.iter().any(|n| n.contains(&canonical)) {
                    return None;
                }
            }
            CompiledTcpMiddleware::InFlightConn(limiter) => {
                let g = limiter.try_acquire(canonical)?;
                guards.push(g);
            }
        }
    }
    Some(guards)
}

/// Single compiled Traefik TCP router entry on a multi-router TCP listener or `websecure` passthrough.
#[cfg(feature = "pangolin")]
#[derive(Clone)]
pub struct TcpRoute {
    pub router_name: String,
    pub entrypoint: String,
    pub rule: crate::pangolin::tcp_rule::TraefikTcpRule,
    pub priority: i64,
    pub servers: Vec<String>,
    pub proxy_protocol: Option<ProxyProtocolOutVersion>,
    pub sticky_ip: bool,
    pub tls_mode: TcpTlsMode,
    pub tls_auth: crate::tls::TcpRouteTlsAuth,
    pub tls_options: Option<crate::tls::TlsServerOptions>,
    pub middlewares: Vec<CompiledTcpMiddleware>,
    rr: Arc<AtomicUsize>,
    tls_acceptor_cache: Arc<Mutex<Option<(u64, tokio_rustls::TlsAcceptor)>>>,
}

#[cfg(feature = "pangolin")]
impl std::fmt::Debug for TcpRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpRoute")
            .field("router_name", &self.router_name)
            .field("entrypoint", &self.entrypoint)
            .field("rule", &self.rule)
            .field("priority", &self.priority)
            .field("servers", &self.servers)
            .field("proxy_protocol", &self.proxy_protocol)
            .field("sticky_ip", &self.sticky_ip)
            .field("tls_mode", &self.tls_mode)
            .field("tls_auth", &self.tls_auth)
            .field("middlewares", &self.middlewares)
            .finish()
    }
}

#[cfg(feature = "pangolin")]
impl TcpRoute {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        router_name: String,
        entrypoint: String,
        rule: crate::pangolin::tcp_rule::TraefikTcpRule,
        priority: i64,
        servers: Vec<String>,
        proxy_protocol: Option<ProxyProtocolOutVersion>,
        sticky_ip: bool,
        tls_mode: TcpTlsMode,
        tls_auth: crate::tls::TcpRouteTlsAuth,
        middlewares: Vec<CompiledTcpMiddleware>,
    ) -> Self {
        Self {
            router_name,
            entrypoint,
            rule,
            priority,
            servers,
            proxy_protocol,
            sticky_ip,
            tls_mode,
            tls_auth,
            tls_options: None,
            middlewares,
            rr: Arc::new(AtomicUsize::new(0)),
            tls_acceptor_cache: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_tls_options(mut self, opts: Option<crate::tls::TlsServerOptions>) -> Self {
        self.tls_options = opts;
        self
    }

    pub fn select_server(&self, peer: SocketAddr) -> Option<&str> {
        select_tcp_server(&self.servers, self.sticky_ip, peer, &self.rr)
    }
}

#[cfg(feature = "pangolin")]
impl PartialEq for TcpRoute {
    fn eq(&self, other: &Self) -> bool {
        self.router_name == other.router_name
            && self.entrypoint == other.entrypoint
            && self.rule == other.rule
            && self.priority == other.priority
            && self.servers == other.servers
            && self.proxy_protocol == other.proxy_protocol
            && self.sticky_ip == other.sticky_ip
            && self.tls_mode == other.tls_mode
            && self.tls_auth == other.tls_auth
            && self.tls_options == other.tls_options
            && self.middlewares == other.middlewares
    }
}

#[cfg(feature = "pangolin")]
impl Eq for TcpRoute {}

#[inline]
fn select_tcp_server<'a>(
    servers: &'a [String],
    sticky_ip: bool,
    peer: SocketAddr,
    rr: &AtomicUsize,
) -> Option<&'a str> {
    if servers.is_empty() {
        return None;
    }
    let idx = if sticky_ip && servers.len() > 1 {
        let mut h = DefaultHasher::new();
        peer.ip().to_canonical().hash(&mut h);
        (h.finish() as usize) % servers.len()
    } else {
        rr.fetch_add(1, Ordering::Relaxed) % servers.len()
    };
    Some(servers[idx].as_str())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpTargetSet {
    pub servers: Vec<String>,
    pub proxy_protocol: Option<ProxyProtocolOutVersion>,
    pub sticky_ip: bool,
    pub router_name: Option<String>,
    pub entrypoint: Option<String>,
    /// Multi-router dispatch table (ordered by priority DESC, router_name ASC).
    /// Empty for standalone YAML `l4:` and single-router unconditional `HostSNI(*)` plain TCP
    /// without middlewares, preserving the zero-overhead fast path.
    #[cfg(feature = "pangolin")]
    pub routes: Vec<TcpRoute>,
}

impl TcpTargetSet {
    fn select<'a>(&'a self, peer: SocketAddr, rr: &AtomicUsize) -> Option<&'a str> {
        select_tcp_server(&self.servers, self.sticky_ip, peer, rr)
    }
}

/// Bind `count` Linux `SO_REUSEPORT` non-blocking TCP sockets for thread-per-core L4 TCP scaling.
#[cfg(target_os = "linux")]
pub fn bind_reuseport_tcp_sockets(
    addr: SocketAddr,
    count: usize,
) -> std::io::Result<Vec<std::net::TcpListener>> {
    use socket2::{Domain, Protocol, Socket, Type};

    let count = count.max(1);
    let mut out = Vec::with_capacity(count);
    let mut effective_addr = addr;

    for i in 0..count {
        let domain = Domain::for_address(effective_addr);
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_reuse_address(true)?;
        sock.set_reuse_port(true)?;
        sock.set_nonblocking(true)?;
        sock.bind(&effective_addr.into())?;
        sock.listen(4096)?;
        let std_l: std::net::TcpListener = sock.into();
        if i == 0 && effective_addr.port() == 0 {
            effective_addr = std_l.local_addr()?;
        }
        out.push(std_l);
    }
    Ok(out)
}

/// Bind a single TCP listener (with `AddrInUse` retry backoff) and serve it on the current runtime.
pub async fn run_tcp_proxy_listener(
    bind_addr: SocketAddr,
    targets: Arc<ArcSwap<TcpTargetSet>>,
    conn_sem: Arc<Semaphore>,
    runtime: L4RuntimeContext,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = {
        let mut attempts = 0u32;
        loop {
            match TcpListener::bind(bind_addr).await {
                Ok(l) => break l,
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
    let local_addr = listener.local_addr()?;
    info!(listen = %local_addr, "L4 TCP proxy listener started");
    serve_tcp_proxy_listener(listener, targets, conn_sem, runtime, shutdown).await
}

async fn connect_upstream_tcp(
    target_addr: &str,
    conn_shutdown: &mut watch::Receiver<bool>,
) -> Option<TcpStream> {
    let upstream_res = tokio::select! {
        _ = conn_shutdown.changed() => return None,
        res = tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(target_addr)) => res,
    };
    match upstream_res {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            Some(s)
        }
        Ok(Err(e)) => {
            debug!(target = target_addr, error = %e, "L4 TCP upstream connect failed");
            None
        }
        Err(_) => {
            debug!(target = target_addr, "L4 TCP upstream connect timed out");
            None
        }
    }
}

async fn write_bounded(
    outbound: &mut TcpStream,
    data: &[u8],
    target_addr: &str,
    label: &'static str,
    conn_shutdown: &mut watch::Receiver<bool>,
) -> bool {
    if data.is_empty() {
        return true;
    }
    let write_res = tokio::select! {
        _ = conn_shutdown.changed() => return false,
        res = tokio::time::timeout(TCP_CONNECT_TIMEOUT, outbound.write_all(data)) => res,
    };
    match write_res {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            debug!(target = target_addr, error = %e, label, "L4 TCP upstream write failed");
            false
        }
        Err(_) => {
            debug!(
                target = target_addr,
                label, "L4 TCP upstream write timed out"
            );
            false
        }
    }
}

async fn pump_bidirectional<I, O>(
    inbound: I,
    outbound: O,
    peer_addr: SocketAddr,
    target_addr: &str,
    conn_shutdown: &mut watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Arc::new(AtomicBool::new(false));
    let mut in_io = IdleTrackedTcp {
        inner: inbound,
        activity: Arc::clone(&activity),
    };
    let mut out_io = IdleTrackedTcp {
        inner: outbound,
        activity: Arc::clone(&activity),
    };
    let idle_watch = async {
        let mut tick = tokio::time::interval(TCP_IDLE_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let mut idle_ticks = 0u32;
        loop {
            tick.tick().await;
            if activity.swap(false, Ordering::Relaxed) {
                idle_ticks = 0;
            } else {
                idle_ticks += 1;
                if idle_ticks >= TCP_IDLE_MAX_TICKS {
                    break;
                }
            }
        }
    };

    tokio::select! {
        _ = conn_shutdown.changed() => {}
        _ = idle_watch => {
            debug!(peer = %peer_addr, target = target_addr, "closing idle L4 TCP tunnel");
        }
        res = tokio::io::copy_bidirectional_with_sizes(
            &mut in_io,
            &mut out_io,
            TCP_COPY_BUF_BYTES,
            TCP_COPY_BUF_BYTES,
        ) => {
            if let Err(e) = res {
                debug!(peer = %peer_addr, target = target_addr, error = %e, "L4 TCP tunnel closed");
            }
        }
    }
}

#[cfg(feature = "pangolin")]
async fn terminate_tcp_tls<S>(
    stream: S,
    peer_addr: SocketAddr,
    route: &TcpRoute,
    runtime: &L4RuntimeContext,
    conn_shutdown: &mut watch::Receiver<bool>,
) -> Option<tokio_rustls::server::TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(resolver_swap) = runtime.tcp_cert_resolver.as_ref() else {
        warn!(
            peer = %peer_addr,
            router = %route.router_name,
            "L4 TCP TLS termination requested but no TLS certificate resolver is configured; failing closed"
        );
        return None;
    };
    let cur_gen = runtime
        .tls_gen
        .as_ref()
        .map(|g| g.load(Ordering::Acquire))
        .unwrap_or(0);

    let cached = {
        let guard = route.tls_acceptor_cache.lock();
        guard
            .as_ref()
            .filter(|(g, _)| *g == cur_gen)
            .map(|(_, acc)| acc.clone())
    };

    let tls = match cached {
        Some(acc) => acc,
        None => {
            let resolver_clone = Arc::clone(resolver_swap);
            let auth_clone = route.tls_auth.clone();
            let effective_opts = match &route.tls_options {
                Some(route_opts) => route_opts.clone(),
                None => runtime
                    .tls_options
                    .as_ref()
                    .map(|o| o.load().as_ref().clone())
                    .unwrap_or_default(),
            };
            let built = tokio::select! {
                _ = conn_shutdown.changed() => return None,
                res = tokio::task::spawn_blocking(move || {
                    let dyn_resolver: Arc<dyn rustls::server::ResolvesServerCert> =
                        if effective_opts.sni_strict {
                            Arc::new(crate::tls::StrictDynamicSniCertResolver(resolver_clone))
                        } else {
                            Arc::new(crate::tls::DynamicSniCertResolver(resolver_clone))
                        };
                    crate::tls::build_raw_tcp_tls_acceptor(dyn_resolver, &auth_clone, &effective_opts)
                }) => match res {
                    Ok(acc) => acc,
                    Err(e) => {
                        warn!(
                            peer = %peer_addr,
                            router = %route.router_name,
                            error = %e,
                            "L4 TCP TLS acceptor build task failed; failing closed"
                        );
                        return None;
                    }
                }
            };
            let mut guard = route.tls_acceptor_cache.lock();
            if guard.as_ref().is_none_or(|(g, _)| *g < cur_gen) {
                *guard = Some((cur_gen, built.clone()));
            }
            built
        }
    };

    tokio::select! {
        _ = conn_shutdown.changed() => None,
        res = tokio::time::timeout(TCP_TLS_HANDSHAKE_TIMEOUT, tls.accept(stream)) => match res {
            Ok(Ok(s)) => {
                if let Some(ref m) = runtime.metrics {
                    m.record_tls_handshake(true);
                }
                Some(s)
            }
            Ok(Err(e)) => {
                if let Some(ref m) = runtime.metrics {
                    m.record_tls_handshake(false);
                }
                debug!(peer = %peer_addr, router = %route.router_name, error = %e, "L4 TCP TLS handshake failed");
                None
            }
            Err(_) => {
                if let Some(ref m) = runtime.metrics {
                    m.record_tls_handshake(false);
                }
                debug!(peer = %peer_addr, router = %route.router_name, "L4 TCP TLS handshake timed out");
                None
            }
        }
    }
}

/// Forward a connection already matched on the HTTPS (`websecure`) listener to a TCP TLS
/// passthrough backend, enforcing its TCP middlewares, optional outbound PROXY protocol header,
/// verbatim ClientHello replay, and non-blocking L4 access log emission.
#[cfg(feature = "pangolin")]
#[allow(clippy::too_many_arguments)]
pub async fn serve_matched_passthrough_stream<S>(
    inbound: S,
    peeked_bytes: Vec<u8>,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    route: &TcpRoute,
    sni: Option<&str>,
    access_log: Option<&crate::pangolin::access_log::PangolinAccessLog>,
    metrics: Option<Arc<crate::metrics::Metrics>>,
    mut conn_shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _metric_guard = L4TcpConnMetricGuard::new(metrics.clone());
    let Some(_mw_guards) = enforce_tcp_middlewares(&route.middlewares, peer_addr.ip()) else {
        debug!(
            peer = %peer_addr,
            router = %route.router_name,
            sni = ?sni,
            "TCP passthrough connection rejected by middleware"
        );
        return;
    };
    let Some(target_addr) = route.select_server(peer_addr) else {
        if let Some(ref m) = metrics {
            m.record_l4_tcp_error();
        }
        debug!(
            peer = %peer_addr,
            router = %route.router_name,
            "TCP passthrough route has no upstream targets"
        );
        return;
    };
    let Some(mut outbound) = connect_upstream_tcp(target_addr, &mut conn_shutdown).await else {
        if let Some(ref m) = metrics {
            m.record_l4_tcp_error();
        }
        return;
    };

    if let Some(log) = access_log {
        let dst = outbound.peer_addr().unwrap_or(local_addr);
        log.record_l4(
            "tcp",
            peer_addr,
            dst,
            Some(&route.router_name),
            Some(&route.entrypoint),
            sni,
        );
    }

    if let Some(pp_ver) = route.proxy_protocol {
        let hdr = encode_proxy_header(pp_ver, peer_addr, local_addr);
        if !write_bounded(
            &mut outbound,
            &hdr,
            target_addr,
            "PROXY protocol header",
            &mut conn_shutdown,
        )
        .await
        {
            if let Some(ref m) = metrics {
                m.record_l4_tcp_error();
            }
            return;
        }
    }

    if !write_bounded(
        &mut outbound,
        &peeked_bytes,
        target_addr,
        "peeked ClientHello",
        &mut conn_shutdown,
    )
    .await
    {
        if let Some(ref m) = metrics {
            m.record_l4_tcp_error();
        }
        return;
    }

    pump_bidirectional(
        inbound,
        outbound,
        peer_addr,
        target_addr,
        &mut conn_shutdown,
    )
    .await;
}

#[cfg(feature = "pangolin")]
async fn serve_multi_router_tcp_conn(
    mut inbound: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    snap: Arc<TcpTargetSet>,
    runtime: L4RuntimeContext,
    mut conn_shutdown: watch::Receiver<bool>,
) {
    let needs_sni_peek = snap
        .routes
        .iter()
        .any(|r| r.rule.needs_sni() || r.tls_mode != TcpTlsMode::None);

    let (sni, peeked_bytes) = if needs_sni_peek {
        let peek_res = tokio::select! {
            _ = conn_shutdown.changed() => return,
            res = crate::proxy::l4::sni::peek_client_hello_sni(
                &mut inbound,
                crate::proxy::l4::sni::DEFAULT_SNI_PEEK_TIMEOUT,
            ) => res,
        };
        match peek_res {
            Ok(pair) => pair,
            Err(e) => {
                if let Some(ref m) = runtime.metrics {
                    m.record_l4_tcp_error();
                }
                debug!(peer = %peer_addr, listen = %local_addr, error = %e, "L4 TCP SNI peek failed");
                return;
            }
        }
    } else {
        (None, Vec::new())
    };

    let Some(route) = snap
        .routes
        .iter()
        .find(|r| r.rule.matches(sni.as_deref(), peer_addr.ip()))
    else {
        debug!(
            peer = %peer_addr,
            listen = %local_addr,
            sni = ?sni,
            "L4 TCP connection matched no router; closing"
        );
        return;
    };

    let Some(_mw_guards) = enforce_tcp_middlewares(&route.middlewares, peer_addr.ip()) else {
        debug!(
            peer = %peer_addr,
            listen = %local_addr,
            router = %route.router_name,
            sni = ?sni,
            "L4 TCP connection rejected by middleware"
        );
        return;
    };

    let Some(target_addr) = route.select_server(peer_addr) else {
        if let Some(ref m) = runtime.metrics {
            m.record_l4_tcp_error();
        }
        debug!(
            peer = %peer_addr,
            listen = %local_addr,
            router = %route.router_name,
            "L4 TCP route has no upstream targets"
        );
        return;
    };

    let dst_local = inbound.local_addr().unwrap_or(local_addr);

    if route.tls_mode == TcpTlsMode::Terminate {
        let prefixed = crate::proxy_protocol::PrefixedStream::new(
            bytes::BytesMut::from(peeked_bytes.as_slice()),
            inbound,
        );
        let Some(tls_stream) =
            terminate_tcp_tls(prefixed, peer_addr, route, &runtime, &mut conn_shutdown).await
        else {
            if let Some(ref m) = runtime.metrics {
                m.record_l4_tcp_error();
            }
            return;
        };
        let Some(outbound) = connect_and_prepare_upstream(
            target_addr,
            peer_addr,
            dst_local,
            route,
            sni.as_deref(),
            &runtime,
            &mut conn_shutdown,
        )
        .await
        else {
            if let Some(ref m) = runtime.metrics {
                m.record_l4_tcp_error();
            }
            return;
        };
        pump_bidirectional(
            tls_stream,
            outbound,
            peer_addr,
            target_addr,
            &mut conn_shutdown,
        )
        .await;
    } else {
        let Some(mut outbound) = connect_and_prepare_upstream(
            target_addr,
            peer_addr,
            dst_local,
            route,
            sni.as_deref(),
            &runtime,
            &mut conn_shutdown,
        )
        .await
        else {
            if let Some(ref m) = runtime.metrics {
                m.record_l4_tcp_error();
            }
            return;
        };
        if !write_bounded(
            &mut outbound,
            &peeked_bytes,
            target_addr,
            "peeked prefix bytes",
            &mut conn_shutdown,
        )
        .await
        {
            if let Some(ref m) = runtime.metrics {
                m.record_l4_tcp_error();
            }
            return;
        }
        pump_bidirectional(
            inbound,
            outbound,
            peer_addr,
            target_addr,
            &mut conn_shutdown,
        )
        .await;
    }
}

#[cfg(feature = "pangolin")]
async fn connect_and_prepare_upstream(
    target_addr: &str,
    peer_addr: SocketAddr,
    dst_local: SocketAddr,
    route: &TcpRoute,
    sni: Option<&str>,
    runtime: &L4RuntimeContext,
    conn_shutdown: &mut watch::Receiver<bool>,
) -> Option<TcpStream> {
    let mut outbound = connect_upstream_tcp(target_addr, conn_shutdown).await?;
    if let Some(ref log) = runtime.access_log {
        let dst = outbound.peer_addr().unwrap_or(dst_local);
        log.record_l4(
            "tcp",
            peer_addr,
            dst,
            Some(&route.router_name),
            Some(&route.entrypoint),
            sni,
        );
    }
    if let Some(pp_ver) = route.proxy_protocol {
        let hdr = encode_proxy_header(pp_ver, peer_addr, dst_local);
        if !write_bounded(
            &mut outbound,
            &hdr,
            target_addr,
            "PROXY protocol header",
            conn_shutdown,
        )
        .await
        {
            return None;
        }
    }
    Some(outbound)
}

/// Serve an already-bound `TcpListener` (either single-listener fallback or a per-core
/// `SO_REUSEPORT` worker socket) until `shutdown` fires.
pub async fn serve_tcp_proxy_listener(
    listener: TcpListener,
    targets: Arc<ArcSwap<TcpTargetSet>>,
    conn_sem: Arc<Semaphore>,
    runtime: L4RuntimeContext,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let local_addr = listener.local_addr()?;
    let rr = Arc::new(AtomicUsize::new(0));
    loop {
        if *shutdown.borrow() {
            break;
        }
        let accepted = tokio::select! {
            _ = shutdown.changed() => {
                debug!(listen = %local_addr, "L4 TCP proxy listener stopping");
                break;
            }
            res = listener.accept() => res,
        };
        match accepted {
            Ok((inbound, peer_addr)) => {
                let Ok(_permit) = conn_sem.clone().try_acquire_owned() else {
                    if let Some(ref m) = runtime.metrics {
                        m.record_l4_tcp_error();
                    }
                    debug!(peer = %peer_addr, listen = %local_addr, "L4 TCP max concurrent connections reached; dropping");
                    continue;
                };
                let _ = inbound.set_nodelay(true);
                let snap = targets.load_full();
                let rr = Arc::clone(&rr);
                let runtime_conn = runtime.clone();
                let mut conn_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _conn_permit = _permit;
                    let _metric_guard = L4TcpConnMetricGuard::new(runtime_conn.metrics.clone());

                    #[cfg(feature = "pangolin")]
                    if !snap.routes.is_empty() {
                        serve_multi_router_tcp_conn(
                            inbound,
                            peer_addr,
                            local_addr,
                            snap,
                            runtime_conn,
                            conn_shutdown,
                        )
                        .await;
                        return;
                    }

                    // Zero-overhead fast path for standalone YAML `l4:` and simple single-router
                    // unconditional `HostSNI(*)` plain TCP listeners (no SNI peek, no extra buffers).
                    let Some(target_addr) = snap.select(peer_addr, &rr) else {
                        if let Some(ref m) = runtime_conn.metrics {
                            m.record_l4_tcp_error();
                        }
                        debug!(peer = %peer_addr, listen = %local_addr, "L4 TCP: no upstream targets");
                        return;
                    };
                    let Some(mut outbound) =
                        connect_upstream_tcp(target_addr, &mut conn_shutdown).await
                    else {
                        if let Some(ref m) = runtime_conn.metrics {
                            m.record_l4_tcp_error();
                        }
                        return;
                    };

                    #[cfg(feature = "pangolin")]
                    if let Some(ref log) = runtime_conn.access_log {
                        let dst = outbound.peer_addr().unwrap_or(local_addr);
                        log.record_l4(
                            "tcp",
                            peer_addr,
                            dst,
                            snap.router_name.as_deref(),
                            snap.entrypoint.as_deref(),
                            None,
                        );
                    }

                    if let Some(pp_ver) = snap.proxy_protocol {
                        let dst = inbound.local_addr().unwrap_or(local_addr);
                        let hdr = encode_proxy_header(pp_ver, peer_addr, dst);
                        if !write_bounded(
                            &mut outbound,
                            &hdr,
                            target_addr,
                            "PROXY protocol header",
                            &mut conn_shutdown,
                        )
                        .await
                        {
                            if let Some(ref m) = runtime_conn.metrics {
                                m.record_l4_tcp_error();
                            }
                            return;
                        }
                    }

                    pump_bidirectional(
                        inbound,
                        outbound,
                        peer_addr,
                        target_addr,
                        &mut conn_shutdown,
                    )
                    .await;
                });
            }
            Err(e) => {
                warn!(listen = %local_addr, error = %e, "L4 TCP accept error");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    Ok(())
}
