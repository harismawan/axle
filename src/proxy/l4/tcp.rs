#[cfg(feature = "pangolin")]
use crate::net::client_auth::{
    AcceptedClient, ClientAuthPolicy, ClientConnections, ClientSocket, ConnectionGuard,
    ConnectionHandle,
};
use crate::proxy::l4::proxy_protocol::{encode_proxy_header, ProxyProtocolOutVersion};
use crate::proxy::l4::L4Weights;
use crate::util::IpSet;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tracing::{debug, info, warn};

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Aggregate connect budget across all multi-server failover attempts so blackholed upstreams
/// cannot hold a connection semaphore slot for `4 * 10s = 40s`.
const TCP_FAILOVER_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(feature = "pangolin")]
const TCP_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default graceful drain timeout for active L4 TCP tunnels on shutdown or listener removal.
pub const DEFAULT_TCP_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum distinct upstream servers tried per L4 TCP connection during connect failover.
const TCP_FAILOVER_MAX_ATTEMPTS: usize = 4;
/// Passive cooldown after a failed upstream TCP connect before retrying that server (unless all are ejected).
const TCP_PASSIVE_EJECT_COOLDOWN: Duration = Duration::from_secs(5);
/// Bounded capacity of the per-listener passive TCP health ejection map.
const TCP_PASSIVE_HEALTH_MAX_ENTRIES: usize = 256;
/// Idle timeout check interval (30s) and threshold (20 ticks = 600s).
const TCP_IDLE_TICK: Duration = Duration::from_secs(30);
const TCP_IDLE_MAX_TICKS: u32 = 20;
/// Copy buffer size per direction (32 KiB cuts syscalls 4x vs Tokio's 8 KiB default on bulk streams).
const TCP_COPY_BUF_BYTES: usize = 32 * 1024;
/// Hard cap on distinct client IP entries tracked by a single `inFlightConn` limiter.
const MAX_INFLIGHT_IP_ENTRIES: usize = 65_536;

/// Lock-free-fast-path passive connect-failure tracker for L4 TCP upstreams.
/// When all backends are healthy (`any_ejected == false`), every check is a single `Acquire`
/// atomic load with zero locking or allocations; expired entries are pruned in a single lock
/// acquisition so `any_ejected` automatically clears back to `false` once cooldowns expire.
#[derive(Debug, Default)]
pub(crate) struct TcpPassiveHealth {
    any_ejected: AtomicBool,
    ejected_until: Mutex<HashMap<String, Instant>>,
}

impl TcpPassiveHealth {
    pub(crate) fn mark_failed(&self, addr: &str, now: Instant) {
        self.mark_failed_for(addr, now, TCP_PASSIVE_EJECT_COOLDOWN);
    }

    pub(crate) fn mark_failed_for(&self, addr: &str, now: Instant, cooldown: Duration) {
        let mut guard = self.ejected_until.lock();
        guard.retain(|_, until| *until > now);
        if guard.len() < TCP_PASSIVE_HEALTH_MAX_ENTRIES || guard.contains_key(addr) {
            guard.insert(addr.to_string(), now + cooldown);
            self.any_ejected.store(true, Ordering::Release);
        } else if guard.is_empty() {
            self.any_ejected.store(false, Ordering::Release);
        }
    }

    #[inline]
    pub(crate) fn mark_healthy(&self, addr: &str, now: Instant) {
        if !self.any_ejected.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self.ejected_until.lock();
        guard.remove(addr);
        guard.retain(|_, until| *until > now);
        if guard.is_empty() {
            self.any_ejected.store(false, Ordering::Release);
        }
    }

    /// Replace an ejected weighted pick with one drawn by weight from the remaining servers, so
    /// the ejected share is not dumped on its neighbor in the list.
    fn repick_weighted(
        &self,
        servers: &[String],
        weights: &L4Weights,
        picked: usize,
        cursor: usize,
        now: Instant,
    ) -> usize {
        if !self.any_ejected.load(Ordering::Acquire) {
            return picked;
        }
        let guard = self.ejected_until.lock();
        let usable = |i: usize| guard.get(&servers[i]).is_none_or(|until| *until <= now);
        if usable(picked) {
            return picked;
        }
        weights.pick_usable(cursor, usable).unwrap_or(picked)
    }

    /// Build an ordered candidate list (up to `TCP_FAILOVER_MAX_ATTEMPTS`) starting from
    /// `start_idx`, preferring healthy (non-ejected) servers first and falling back to ejected
    /// servers if all are in cooldown so recovery probing always happens. Acquires the mutex at
    /// most once when `any_ejected` is true, pruning expired cooldowns and restoring the lock-free
    /// fast path as soon as the map empties.
    pub(crate) fn ordered_candidates(
        &self,
        servers: &[String],
        start_idx: usize,
        now: Instant,
    ) -> smallvec::SmallVec<[usize; TCP_FAILOVER_MAX_ATTEMPTS]> {
        let mut candidates = smallvec::SmallVec::<[usize; TCP_FAILOVER_MAX_ATTEMPTS]>::new();
        let max_attempts = servers.len().min(TCP_FAILOVER_MAX_ATTEMPTS);
        if max_attempts == 0 {
            return candidates;
        }
        // Servers may be listed repeatedly; an attempt must not be spent on the same address twice.
        let push_distinct = |out: &mut smallvec::SmallVec<[usize; TCP_FAILOVER_MAX_ATTEMPTS]>,
                             idx: usize| {
            if out.len() < max_attempts && !out.iter().any(|&c| servers[c] == servers[idx]) {
                out.push(idx);
            }
            out.len() < max_attempts
        };
        let from_start = || (0..servers.len()).map(|offset| (start_idx + offset) % servers.len());
        let fill_all = |out: &mut smallvec::SmallVec<[usize; TCP_FAILOVER_MAX_ATTEMPTS]>| {
            for idx in from_start() {
                if !push_distinct(out, idx) {
                    break;
                }
            }
        };
        if !self.any_ejected.load(Ordering::Acquire) {
            fill_all(&mut candidates);
            return candidates;
        }
        let mut guard = self.ejected_until.lock();
        guard.retain(|_, until| *until > now);
        if guard.is_empty() {
            self.any_ejected.store(false, Ordering::Release);
            drop(guard);
            fill_all(&mut candidates);
            return candidates;
        }
        for idx in from_start() {
            if !guard.contains_key(servers[idx].as_str()) && !push_distinct(&mut candidates, idx) {
                return candidates;
            }
        }
        if candidates.is_empty() {
            fill_all(&mut candidates);
        }
        candidates
    }
}

/// Runtime hooks shared with L4 TCP/UDP listeners (live SNI cert resolver & TLS options
/// for per-route raw TCP TLS termination, optional non-blocking Pangolin access log writer,
/// optional lock-free Prometheus metrics collector, and live-updatable graceful drain timeout).
#[derive(Clone, Default)]
pub struct L4RuntimeContext {
    #[cfg(feature = "pangolin")]
    pub tcp_cert_resolver: Option<Arc<ArcSwap<crate::tls::SniCertResolver>>>,
    #[cfg(feature = "pangolin")]
    pub tls_options: Option<Arc<ArcSwap<crate::tls::TlsServerOptions>>>,
    #[cfg(feature = "pangolin")]
    pub tls_gen: Option<Arc<AtomicU64>>,
    #[cfg(feature = "pangolin")]
    pub access_log: Option<Arc<crate::pangolin::access_log::PangolinAccessLog>>,
    pub metrics: Option<Arc<crate::metrics::Metrics>>,
    pub tcp_drain_timeout_ms: Option<Arc<AtomicU64>>,
    /// Tunnels whose TLS handshake asked for a client certificate.
    #[cfg(feature = "pangolin")]
    pub(crate) client_connections: Arc<ClientConnections>,
}

impl L4RuntimeContext {
    pub fn with_metrics(metrics: Arc<crate::metrics::Metrics>) -> Self {
        Self {
            metrics: Some(metrics),
            tcp_drain_timeout_ms: None,
            #[cfg(feature = "pangolin")]
            client_connections: Default::default(),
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

    #[inline]
    pub fn tcp_drain_timeout(&self) -> Duration {
        self.tcp_drain_timeout_ms
            .as_ref()
            .map_or(DEFAULT_TCP_DRAIN_TIMEOUT, |ms| {
                Duration::from_millis(ms.load(Ordering::Relaxed))
            })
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

struct AtomicBoolActivity(Arc<AtomicBool>);

impl crate::util::ActivityHook for AtomicBoolActivity {
    #[inline]
    fn touch(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

type IdleTrackedTcp<T> = crate::util::ActivityTrackedIo<T, AtomicBoolActivity>;

fn idle_tracked_tcp<T>(inner: T, activity: Arc<AtomicBool>) -> IdleTrackedTcp<T> {
    crate::util::ActivityTrackedIo::new(inner, AtomicBoolActivity(activity))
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

/// Open connections by client IP.
#[derive(Debug, Default)]
pub struct TcpInFlightCounts(Mutex<HashMap<IpAddr, usize>>);

/// Bounded per-client-IP concurrent TCP connection limiter with RAII release on drop. The counts are
/// shared with the limiters that other generations of the configuration built for the same middleware.
#[derive(Debug)]
pub struct TcpInFlightLimiter {
    max_per_ip: usize,
    counts: Arc<TcpInFlightCounts>,
}

/// RAII guard decrementing an IP's active connection count when the TCP tunnel finishes.
pub struct TcpInFlightGuard {
    counts: Arc<TcpInFlightCounts>,
    ip: IpAddr,
}

impl Drop for TcpInFlightGuard {
    fn drop(&mut self) {
        let mut map = self.counts.0.lock();
        if let Some(c) = map.get_mut(&self.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

impl TcpInFlightLimiter {
    pub fn new(max_per_ip: usize, counts: Arc<TcpInFlightCounts>) -> Self {
        Self { max_per_ip, counts }
    }

    fn is_same(&self, other: &Self) -> bool {
        self.max_per_ip == other.max_per_ip && Arc::ptr_eq(&self.counts, &other.counts)
    }

    pub fn try_acquire(&self, ip: IpAddr) -> Option<TcpInFlightGuard> {
        if self.max_per_ip == 0 {
            return None;
        }
        let canonical = ip.to_canonical();
        let mut map = self.counts.0.lock();
        let cur = map.get(&canonical).copied().unwrap_or(0);
        if cur >= self.max_per_ip {
            return None;
        }
        if cur == 0 && map.len() >= MAX_INFLIGHT_IP_ENTRIES {
            return None;
        }
        map.insert(canonical, cur + 1);
        Some(TcpInFlightGuard {
            counts: Arc::clone(&self.counts),
            ip: canonical,
        })
    }
}

/// Compiled L4 TCP middleware enforced before connecting to upstream.
#[derive(Debug, Clone)]
pub enum CompiledTcpMiddleware {
    /// Allow only client IPs matching at least one canonicalized CIDR (fail-closed if empty).
    IpAllowList(Arc<IpSet>),
    /// Bound concurrent connections per client IP with RAII Drop guard.
    InFlightConn(Arc<TcpInFlightLimiter>),
    /// Fail-closed sentinel for unknown, unresolved, or misconfigured TCP middlewares.
    RejectAll,
}

impl PartialEq for CompiledTcpMiddleware {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::IpAllowList(a), Self::IpAllowList(b)) => a == b,
            (Self::InFlightConn(a), Self::InFlightConn(b)) => a.is_same(b),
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
                if !nets.contains(canonical) {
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

/// Outbound dial / TLS settings compiled from a Traefik TCP `serversTransport`.
#[cfg(feature = "pangolin")]
#[derive(Clone)]
pub struct TcpUpstreamTransport {
    pub dial_timeout: Option<Duration>,
    pub keep_alive: Option<Duration>,
    /// `Some(d)`: once one direction reaches EOF, give the other direction `d` before closing.
    pub termination_delay: Option<Duration>,
    pub tls: Option<TcpUpstreamTls>,
    /// Stable digest of every input (including loaded PEM bytes) used for reload equality.
    pub fingerprint: String,
}

#[cfg(feature = "pangolin")]
#[derive(Clone)]
pub struct TcpUpstreamTls {
    pub connector: tokio_rustls::TlsConnector,
    pub server_name: Option<rustls::pki_types::ServerName<'static>>,
}

#[cfg(feature = "pangolin")]
impl std::fmt::Debug for TcpUpstreamTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpUpstreamTransport")
            .field("dial_timeout", &self.dial_timeout)
            .field("keep_alive", &self.keep_alive)
            .field("termination_delay", &self.termination_delay)
            .field("tls", &self.tls.is_some())
            .finish()
    }
}

#[cfg(feature = "pangolin")]
impl PartialEq for TcpUpstreamTransport {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}

#[cfg(feature = "pangolin")]
impl Eq for TcpUpstreamTransport {}

/// Upstream TCP connection, optionally wrapped in client TLS (`servers[].tls: true`).
#[cfg(feature = "pangolin")]
enum TcpUpstreamStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

#[cfg(feature = "pangolin")]
impl AsyncRead for TcpUpstreamStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

#[cfg(feature = "pangolin")]
impl AsyncWrite for TcpUpstreamStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::Tls(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Derive the TLS `ServerName` for an upstream `host:port` / `[v6]:port` address.
#[cfg(feature = "pangolin")]
fn server_name_for_addr(addr: &str) -> Option<rustls::pki_types::ServerName<'static>> {
    let host = if let Some(rest) = addr.strip_prefix('[') {
        rest.split_once(']')?.0
    } else {
        addr.rsplit_once(':').map_or(addr, |(h, _)| h)
    };
    rustls::pki_types::ServerName::try_from(host.to_string()).ok()
}

/// Single compiled Traefik TCP router entry on a multi-router TCP listener or `websecure` passthrough.
#[cfg(feature = "pangolin")]
#[derive(Clone)]
pub struct TcpRoute {
    pub router_name: String,
    pub entrypoint: String,
    pub rule: Arc<crate::pangolin::tcp_rule::TraefikTcpRule>,
    pub priority: i64,
    pub servers: Arc<[String]>,
    pub proxy_protocol: Option<ProxyProtocolOutVersion>,
    pub sticky_ip: bool,
    pub tls_mode: TcpTlsMode,
    pub tls_auth: crate::tls::TcpRouteTlsAuth,
    pub tls_options: Option<Arc<crate::tls::TlsServerOptions>>,
    pub middlewares: Arc<[CompiledTcpMiddleware]>,
    pub transport: Option<Arc<TcpUpstreamTransport>>,
    pub weights: Option<Arc<L4Weights>>,
    /// Parsed client CAs of `tls.options.default`, shared by the routes of one translation.
    default_client_cas: Arc<crate::tls::CaVerifierCell>,
    rr: Arc<AtomicUsize>,
    health: Arc<TcpPassiveHealth>,
    tls_acceptor_cache: Arc<Mutex<Option<CachedTlsAcceptor>>>,
}

#[cfg(feature = "pangolin")]
struct CachedTlsAcceptor {
    tls_gen: u64,
    acceptor: tokio_rustls::TlsAcceptor,
    client_auth: ClientAuthPolicy,
    /// Set when a client CA file could not be loaded: the acceptor rejects every handshake and is
    /// replaced after this time.
    retry_at: Option<Instant>,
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
            .field("transport", &self.transport)
            .field("weights", &self.weights)
            .finish()
    }
}

#[cfg(feature = "pangolin")]
pub struct TcpRouteSpec {
    pub router_name: String,
    pub entrypoint: String,
    pub rule: Arc<crate::pangolin::tcp_rule::TraefikTcpRule>,
    pub priority: i64,
    pub servers: Arc<[String]>,
    pub proxy_protocol: Option<ProxyProtocolOutVersion>,
    pub sticky_ip: bool,
    pub tls_mode: TcpTlsMode,
    pub tls_auth: crate::tls::TcpRouteTlsAuth,
    pub middlewares: Arc<[CompiledTcpMiddleware]>,
    pub transport: Option<Arc<TcpUpstreamTransport>>,
    pub weights: Option<Arc<L4Weights>>,
}

#[cfg(feature = "pangolin")]
impl TcpRoute {
    fn effective_tls_options(
        &self,
        runtime: &L4RuntimeContext,
    ) -> Arc<crate::tls::TlsServerOptions> {
        match &self.tls_options {
            Some(route_opts) => Arc::clone(route_opts),
            None => runtime
                .tls_options
                .as_ref()
                .map(|o| o.load_full())
                .unwrap_or_default(),
        }
    }

    /// What this route wants from client certificates, if it terminates TLS. May read local files.
    pub(crate) fn client_auth_policy(
        &self,
        runtime: &L4RuntimeContext,
        tls_gen: u64,
    ) -> Option<ClientAuthPolicy> {
        (self.tls_mode == TcpTlsMode::Terminate).then(|| {
            crate::tls::tcp_client_auth_policy(
                &self.tls_auth,
                &self.effective_tls_options(runtime),
                &self.default_client_cas,
                tls_gen,
            )
        })
    }

    pub fn new(spec: TcpRouteSpec) -> Self {
        Self {
            router_name: spec.router_name,
            entrypoint: spec.entrypoint,
            rule: spec.rule,
            priority: spec.priority,
            servers: spec.servers,
            proxy_protocol: spec.proxy_protocol,
            sticky_ip: spec.sticky_ip,
            tls_mode: spec.tls_mode,
            tls_auth: spec.tls_auth,
            tls_options: None,
            middlewares: spec.middlewares,
            transport: spec.transport,
            weights: spec.weights,
            default_client_cas: Arc::default(),
            rr: Arc::new(AtomicUsize::new(0)),
            health: Arc::new(TcpPassiveHealth::default()),
            tls_acceptor_cache: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_tls_options(mut self, opts: Option<Arc<crate::tls::TlsServerOptions>>) -> Self {
        self.tls_options = opts;
        self
    }

    fn targets(&self) -> TcpTargets<'_> {
        TcpTargets {
            servers: &self.servers,
            weights: self.weights.as_deref(),
            sticky_ip: self.sticky_ip,
        }
    }

    pub(crate) fn with_default_client_cas(mut self, cas: Arc<crate::tls::CaVerifierCell>) -> Self {
        self.default_client_cas = cas;
        self
    }

    pub fn select_server(&self, peer: SocketAddr) -> Option<&str> {
        let idx = self.targets().starting_index(peer, &self.rr)?;
        Some(self.servers[idx].as_str())
    }

    async fn connect_upstream_failover<'a>(
        &'a self,
        peer: SocketAddr,
        conn_shutdown: &mut watch::Receiver<bool>,
    ) -> Option<(TcpStream, &'a str)> {
        connect_upstream_tcp_failover(
            self.targets(),
            peer,
            &self.rr,
            &self.health,
            TcpDialOptions {
                timeout: self.transport.as_ref().and_then(|t| t.dial_timeout),
                keep_alive: self.transport.as_ref().and_then(|t| t.keep_alive),
            },
            conn_shutdown,
        )
        .await
    }

    #[inline]
    fn termination_delay(&self) -> Option<Duration> {
        self.transport.as_ref().and_then(|t| t.termination_delay)
    }
}

#[cfg(feature = "pangolin")]
impl TcpRoute {
    fn same_config(&self, other: &Self, shared: &mut crate::util::SharedEq) -> bool {
        // No `..`, so that a new field cannot be forgotten here.
        let Self {
            router_name,
            entrypoint,
            rule,
            priority,
            servers,
            proxy_protocol,
            sticky_ip,
            tls_mode,
            tls_auth,
            tls_options,
            middlewares,
            transport,
            weights,
            default_client_cas: _,
            rr: _,
            health: _,
            tls_acceptor_cache: _,
        } = self;
        *router_name == other.router_name
            && *entrypoint == other.entrypoint
            && shared.eq(rule, &other.rule)
            && *priority == other.priority
            && shared.eq(servers, &other.servers)
            && *proxy_protocol == other.proxy_protocol
            && *sticky_ip == other.sticky_ip
            && *tls_mode == other.tls_mode
            && tls_auth.same_policy(&other.tls_auth, shared)
            && shared.eq_option(tls_options, &other.tls_options)
            && shared.eq_with(middlewares, &other.middlewares, same_tcp_middlewares)
            && shared.eq_option(transport, &other.transport)
            && shared.eq_option(weights, &other.weights)
    }
}

#[cfg(feature = "pangolin")]
fn same_tcp_middlewares(
    a: &[CompiledTcpMiddleware],
    b: &[CompiledTcpMiddleware],
    shared: &mut crate::util::SharedEq,
) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|pair| match pair {
            (CompiledTcpMiddleware::IpAllowList(a), CompiledTcpMiddleware::IpAllowList(b)) => {
                shared.eq(a, b)
            }
            (a, b) => a == b,
        })
}

/// Equality of two route lists, comparing each distinct pair of shared parts only once.
#[cfg(feature = "pangolin")]
pub(crate) fn same_tcp_routes(
    a: &[TcpRoute],
    b: &[TcpRoute],
    shared: &mut crate::util::SharedEq,
) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.same_config(b, shared))
}

#[cfg(feature = "pangolin")]
impl PartialEq for TcpRoute {
    fn eq(&self, other: &Self) -> bool {
        self.same_config(other, &mut Default::default())
    }
}

#[cfg(feature = "pangolin")]
impl Eq for TcpRoute {}

/// Borrowed upstream selection inputs shared by single- and multi-router listeners.
#[derive(Clone, Copy)]
struct TcpTargets<'a> {
    servers: &'a [String],
    weights: Option<&'a L4Weights>,
    sticky_ip: bool,
}

impl TcpTargets<'_> {
    #[inline]
    fn starting_index(&self, peer: SocketAddr, rr: &AtomicUsize) -> Option<usize> {
        let len = self.servers.len();
        if len == 0 {
            return None;
        }
        Some(if self.sticky_ip && len > 1 {
            let mut h = DefaultHasher::new();
            peer.ip().to_canonical().hash(&mut h);
            (h.finish() as usize) % len
        } else {
            let cursor = rr.fetch_add(1, Ordering::Relaxed);
            match self.weights {
                Some(w) => w.pick(cursor, len),
                None => cursor % len,
            }
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct TcpTargetSet {
    pub servers: Arc<[String]>,
    pub weights: Option<Arc<L4Weights>>,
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
    pub(crate) fn same_config(&self, other: &Self, shared: &mut crate::util::SharedEq) -> bool {
        // No `..`, so that a new field cannot be forgotten here.
        let Self {
            servers,
            weights,
            proxy_protocol,
            sticky_ip,
            router_name,
            entrypoint,
            #[cfg(feature = "pangolin")]
            routes,
        } = self;
        #[cfg(feature = "pangolin")]
        if !same_tcp_routes(routes, &other.routes, shared) {
            return false;
        }
        shared.eq(servers, &other.servers)
            && shared.eq_option(weights, &other.weights)
            && *proxy_protocol == other.proxy_protocol
            && *sticky_ip == other.sticky_ip
            && *router_name == other.router_name
            && *entrypoint == other.entrypoint
    }
}

impl PartialEq for TcpTargetSet {
    fn eq(&self, other: &Self) -> bool {
        self.same_config(other, &mut Default::default())
    }
}

impl Eq for TcpTargetSet {}

/// Bind `count` Linux `SO_REUSEPORT` non-blocking TCP sockets for thread-per-core L4 TCP scaling.
#[cfg(target_os = "linux")]
pub fn bind_reuseport_tcp_sockets(
    addr: SocketAddr,
    count: usize,
) -> std::io::Result<Vec<std::net::TcpListener>> {
    let count = count.max(1);
    let mut out = Vec::with_capacity(count);
    let mut effective_addr = addr;

    for i in 0..count {
        let std_l = crate::util::bind_reuseport_tcp_socket(effective_addr)?;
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
    let Some(listener) =
        crate::util::bind_with_addr_in_use_retry(&mut shutdown, || TcpListener::bind(bind_addr))
            .await?
    else {
        return Ok(());
    };
    let local_addr = listener.local_addr()?;
    info!(listen = %local_addr, "L4 TCP proxy listener started");
    serve_tcp_proxy_listener(listener, targets, conn_sem, runtime, shutdown).await
}

enum TcpConnectOutcome {
    Connected(TcpStream),
    Failed,
    Shutdown,
}

async fn connect_upstream_tcp_once(
    target_addr: &str,
    attempt_timeout: Duration,
    conn_shutdown: &mut watch::Receiver<bool>,
) -> TcpConnectOutcome {
    if *conn_shutdown.borrow() || attempt_timeout.is_zero() {
        return if *conn_shutdown.borrow() {
            TcpConnectOutcome::Shutdown
        } else {
            TcpConnectOutcome::Failed
        };
    }
    let upstream_res = tokio::select! {
        _ = conn_shutdown.changed() => return TcpConnectOutcome::Shutdown,
        res = tokio::time::timeout(attempt_timeout, TcpStream::connect(target_addr)) => res,
    };
    match upstream_res {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            TcpConnectOutcome::Connected(s)
        }
        Ok(Err(e)) => {
            debug!(target = target_addr, error = %e, "L4 TCP upstream connect failed");
            TcpConnectOutcome::Failed
        }
        Err(_) => {
            debug!(target = target_addr, "L4 TCP upstream connect timed out");
            TcpConnectOutcome::Failed
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct TcpDialOptions {
    timeout: Option<Duration>,
    keep_alive: Option<Duration>,
}

/// Hard ceiling on the aggregate connect budget when a long `dialTimeout` is configured.
const TCP_FAILOVER_MAX_BUDGET: Duration = Duration::from_secs(60);

/// `(aggregate connect budget, cap for every attempt but the last)`. A custom `dialTimeout` may
/// exceed the default aggregate budget, but always leaves half of it for the next candidate.
fn failover_budget(dial_timeout: Option<Duration>, candidates: usize) -> (Duration, Duration) {
    match dial_timeout {
        None => (TCP_FAILOVER_TOTAL_TIMEOUT, TCP_CONNECT_TIMEOUT),
        Some(d) if candidates <= 1 => (d, d),
        Some(d) => {
            let budget = d
                .saturating_mul(2)
                .min(TCP_FAILOVER_MAX_BUDGET)
                .max(TCP_FAILOVER_TOTAL_TIMEOUT);
            (budget, budget / 2)
        }
    }
}

/// Connect to an L4 TCP upstream with multi-server failover (up to `TCP_FAILOVER_MAX_ATTEMPTS`),
/// aggregate connect timeout (`TCP_FAILOVER_TOTAL_TIMEOUT`), and passive connect-failure cooldown.
async fn connect_upstream_tcp_failover<'a>(
    targets: TcpTargets<'a>,
    peer: SocketAddr,
    rr: &AtomicUsize,
    health: &TcpPassiveHealth,
    dial: TcpDialOptions,
    conn_shutdown: &mut watch::Receiver<bool>,
) -> Option<(TcpStream, &'a str)> {
    let per_attempt_timeout = dial.timeout.unwrap_or(TCP_CONNECT_TIMEOUT);
    let keep_alive = dial.keep_alive;
    let started = Instant::now();
    let servers = targets.servers;
    let mut start_idx = targets.starting_index(peer, rr)?;
    if let Some(weights) = targets.weights {
        let cursor = rr.load(Ordering::Relaxed);
        start_idx = health.repick_weighted(servers, weights, start_idx, cursor, started);
    }
    let candidates = health.ordered_candidates(servers, start_idx, started);
    let (total_budget, first_attempts_cap) = failover_budget(dial.timeout, candidates.len());
    let total_deadline = started + total_budget;
    let last = candidates.len().saturating_sub(1);

    for (pos, idx) in candidates.into_iter().enumerate() {
        let now = Instant::now();
        let remaining = total_deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            break;
        }
        let mut attempt_timeout = remaining.min(per_attempt_timeout);
        if pos < last {
            attempt_timeout = attempt_timeout.min(first_attempts_cap);
        }
        let target_addr = servers[idx].as_str();
        match connect_upstream_tcp_once(target_addr, attempt_timeout, conn_shutdown).await {
            TcpConnectOutcome::Connected(stream) => {
                if let Some(ka) = keep_alive.filter(|d| !d.is_zero()) {
                    let _ = socket2::SockRef::from(&stream)
                        .set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(ka));
                }
                health.mark_healthy(target_addr, Instant::now());
                return Some((stream, target_addr));
            }
            TcpConnectOutcome::Failed => {
                health.mark_failed(target_addr, Instant::now());
            }
            TcpConnectOutcome::Shutdown => return None,
        }
    }
    None
}

async fn write_bounded<W: AsyncWrite + Unpin>(
    outbound: &mut W,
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

/// Bidirectional copy that half-closes the peer when one direction reaches EOF, then allows the
/// remaining direction at most `delay` before closing (Traefik `serversTransport.terminationDelay`).
/// Uses `copy` rather than `copy_buf` because only the former flushes while the reader is idle,
/// which TLS upstreams need to push out buffered records.
async fn copy_bidirectional_with_termination_delay<A, B>(
    a: A,
    b: B,
    delay: Duration,
) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_rd, mut a_wr) = tokio::io::split(a);
    let (mut b_rd, mut b_wr) = tokio::io::split(b);
    let a_to_b = async {
        let res = tokio::io::copy(&mut a_rd, &mut b_wr).await;
        let _ = b_wr.shutdown().await;
        res.map(|_| ())
    };
    let b_to_a = async {
        let res = tokio::io::copy(&mut b_rd, &mut a_wr).await;
        let _ = a_wr.shutdown().await;
        res.map(|_| ())
    };
    tokio::pin!(a_to_b);
    tokio::pin!(b_to_a);
    tokio::select! {
        res = &mut a_to_b => {
            let _ = tokio::time::timeout(delay, &mut b_to_a).await;
            res
        }
        res = &mut b_to_a => {
            let _ = tokio::time::timeout(delay, &mut a_to_b).await;
            res
        }
    }
}

async fn pump_bidirectional<I, O>(
    inbound: I,
    outbound: O,
    peer_addr: SocketAddr,
    target_addr: &str,
    resolve_drain_timeout: impl FnOnce() -> Duration,
    termination_delay: Option<Duration>,
    conn_shutdown: &mut watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Arc::new(AtomicBool::new(false));
    let mut in_io = idle_tracked_tcp(inbound, Arc::clone(&activity));
    let mut out_io = idle_tracked_tcp(outbound, Arc::clone(&activity));
    let idle_fut = async {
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
    let copy_fut = async {
        match termination_delay {
            Some(delay) => {
                copy_bidirectional_with_termination_delay(&mut in_io, &mut out_io, delay).await
            }
            None => tokio::io::copy_bidirectional_with_sizes(
                &mut in_io,
                &mut out_io,
                TCP_COPY_BUF_BYTES,
                TCP_COPY_BUF_BYTES,
            )
            .await
            .map(|_| ()),
        }
    };
    tokio::pin!(idle_fut);
    tokio::pin!(copy_fut);

    let shutdown_signaled = if *conn_shutdown.borrow() {
        true
    } else {
        tokio::select! {
            _ = conn_shutdown.changed() => true,
            _ = &mut idle_fut => {
                debug!(peer = %peer_addr, target = target_addr, "closing idle L4 TCP tunnel");
                false
            }
            res = &mut copy_fut => {
                if let Err(e) = res {
                    debug!(peer = %peer_addr, target = target_addr, error = %e, "L4 TCP tunnel closed");
                }
                false
            }
        }
    };

    if shutdown_signaled {
        // Resolve the live (SIGHUP-updatable) drain timeout lazily at shutdown time so long-lived
        // tunnels opened before a SIGHUP reload still honor the updated timeout.
        let drain_timeout = resolve_drain_timeout();
        if !drain_timeout.is_zero() {
            debug!(
                peer = %peer_addr,
                target = target_addr,
                drain_ms = drain_timeout.as_millis(),
                "draining active L4 TCP tunnel"
            );
            tokio::select! {
                _ = tokio::time::sleep(drain_timeout) => {
                    debug!(peer = %peer_addr, target = target_addr, "L4 TCP tunnel drain timeout reached");
                }
                _ = &mut idle_fut => {
                    debug!(peer = %peer_addr, target = target_addr, "closing idle L4 TCP tunnel during drain");
                }
                res = &mut copy_fut => {
                    if let Err(e) = res {
                        debug!(peer = %peer_addr, target = target_addr, error = %e, "L4 TCP tunnel drained with close");
                    }
                }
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
) -> Option<(tokio_rustls::server::TlsStream<S>, Option<ConnectionGuard>)>
where
    S: AsyncRead + AsyncWrite + ClientSocket + Unpin,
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
            .filter(|c| c.tls_gen == cur_gen && c.retry_at.is_none_or(|t| Instant::now() < t))
            .map(|c| (c.acceptor.clone(), c.client_auth.clone()))
    };

    let (tls, (policy, client_auth)) = match cached {
        Some(cached) => cached,
        None => {
            let resolver_clone = Arc::clone(resolver_swap);
            let auth_clone = route.tls_auth.clone();
            let effective_opts = route.effective_tls_options(runtime);
            let default_cas = Arc::clone(&route.default_client_cas);
            let (built, client_auth, retry_at) = tokio::select! {
                _ = conn_shutdown.changed() => return None,
                res = tokio::task::spawn_blocking(move || {
                    let dyn_resolver: Arc<dyn rustls::server::ResolvesServerCert> =
                        if effective_opts.sni_strict {
                            Arc::new(crate::tls::StrictDynamicSniCertResolver(resolver_clone))
                        } else {
                            Arc::new(crate::tls::DynamicSniCertResolver(resolver_clone))
                        };
                    crate::tls::build_raw_tcp_tls_acceptor(
                        dyn_resolver,
                        &auth_clone,
                        &effective_opts,
                        &default_cas,
                        cur_gen,
                    )
                }) => match res {
                    Ok(built) => built,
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
            if guard.as_ref().is_none_or(|c| {
                c.tls_gen < cur_gen || (c.tls_gen == cur_gen && c.retry_at.is_some())
            }) {
                *guard = Some(CachedTlsAcceptor {
                    tls_gen: cur_gen,
                    acceptor: built.clone(),
                    client_auth: client_auth.clone(),
                    retry_at,
                });
            }
            (built, client_auth)
        }
    };

    let stream = tokio::select! {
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
    }?;
    if !client_auth.asks_for_certificate() {
        return Some((stream, None));
    }
    let handle = match ConnectionHandle::tcp(stream.get_ref().0.client_socket()) {
        Ok(handle) => handle,
        Err(e) => {
            warn!(
                peer = %peer_addr,
                router = %route.router_name,
                error = %e,
                "cannot keep track of a TCP tunnel with client authentication; closing it"
            );
            return None;
        }
    };
    let chain = stream.get_ref().1.peer_certificates();
    let guard = runtime.client_connections.add(AcceptedClient {
        name: Some(route.router_name.as_str().into()),
        chain: chain.unwrap_or_default().into(),
        policy,
        handle,
    })?;
    Some((stream, Some(guard)))
}

/// Borrowed connection metadata for `serve_matched_passthrough_stream`.
#[cfg(feature = "pangolin")]
pub struct MatchedPassthroughCtx<'a> {
    pub peer_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub route: &'a TcpRoute,
    pub sni: Option<&'a str>,
    pub access_log: Option<&'a crate::pangolin::access_log::PangolinAccessLog>,
    pub metrics: Option<Arc<crate::metrics::Metrics>>,
}

/// The first of `routes`, which are sorted by priority, that matches a connection. An error if that
/// takes too much work: the route is unknown then, and the connection has to be closed.
#[cfg(feature = "pangolin")]
pub(crate) fn find_tcp_route<'a>(
    routes: &'a [TcpRoute],
    sni: Option<&str>,
    client_ip: IpAddr,
) -> Result<Option<&'a TcpRoute>, crate::regex_engine::RegexLimit> {
    static WARN_THROTTLE: crate::util::LogThrottle = crate::util::LogThrottle::new(60);
    let budget = crate::regex_engine::RegexBudget::default();
    for route in routes {
        match route.rule.matches_within(sni, client_ip, &budget) {
            Ok(true) => return Ok(Some(route)),
            Ok(false) => {}
            Err(limit) => {
                if let Some(suppressed) = WARN_THROTTLE.should_log() {
                    warn!(
                        router = %route.router_name,
                        suppressed,
                        "matching a TCP connection against the regexes of the routers takes too much work; closing it"
                    );
                }
                return Err(limit);
            }
        }
    }
    Ok(None)
}

/// Forward a connection already matched on the HTTPS (`websecure`) listener to a TCP TLS
/// passthrough backend, enforcing its TCP middlewares, optional outbound PROXY protocol header,
/// verbatim ClientHello replay, and non-blocking L4 access log emission.
#[cfg(feature = "pangolin")]
pub async fn serve_matched_passthrough_stream<S>(
    inbound: S,
    peeked_bytes: Vec<u8>,
    ctx: MatchedPassthroughCtx<'_>,
    resolve_drain_timeout: impl FnOnce() -> Duration,
    mut conn_shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let MatchedPassthroughCtx {
        peer_addr,
        local_addr,
        route,
        sni,
        access_log,
        metrics,
    } = ctx;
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
    let Some((mut outbound, target_addr)) = route
        .connect_upstream_failover(peer_addr, &mut conn_shutdown)
        .await
    else {
        if let Some(ref m) = metrics {
            m.record_l4_tcp_error();
        }
        debug!(
            peer = %peer_addr,
            router = %route.router_name,
            "TCP passthrough route failed to connect to any upstream"
        );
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
        resolve_drain_timeout,
        route.termination_delay(),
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

    let Ok(matching) = find_tcp_route(&snap.routes, sni.as_deref(), peer_addr.ip()) else {
        if let Some(ref m) = runtime.metrics {
            m.record_l4_tcp_error();
        }
        return;
    };
    let Some(route) = matching else {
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

    if route.servers.is_empty() {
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
    }

    let dst_local = inbound.local_addr().unwrap_or(local_addr);

    if route.tls_mode == TcpTlsMode::Terminate {
        let prefixed = crate::proxy_protocol::PrefixedStream::new(
            bytes::BytesMut::from(peeked_bytes.as_slice()),
            inbound,
        );
        let Some((tls_stream, _open_connection)) =
            terminate_tcp_tls(prefixed, peer_addr, route, &runtime, &mut conn_shutdown).await
        else {
            if let Some(ref m) = runtime.metrics {
                m.record_l4_tcp_error();
            }
            return;
        };
        let Some((outbound, target_addr)) = connect_and_prepare_upstream(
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
            || runtime.tcp_drain_timeout(),
            route.termination_delay(),
            &mut conn_shutdown,
        )
        .await;
    } else {
        let Some((mut outbound, target_addr)) = connect_and_prepare_upstream(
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
            || runtime.tcp_drain_timeout(),
            route.termination_delay(),
            &mut conn_shutdown,
        )
        .await;
    }
}

#[cfg(feature = "pangolin")]
async fn connect_and_prepare_upstream<'a>(
    peer_addr: SocketAddr,
    dst_local: SocketAddr,
    route: &'a TcpRoute,
    sni: Option<&str>,
    runtime: &L4RuntimeContext,
    conn_shutdown: &mut watch::Receiver<bool>,
) -> Option<(TcpUpstreamStream, &'a str)> {
    let (mut outbound, target_addr) = route
        .connect_upstream_failover(peer_addr, conn_shutdown)
        .await?;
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
    let Some(tls) = route.transport.as_ref().and_then(|t| t.tls.as_ref()) else {
        return Some((TcpUpstreamStream::Plain(outbound), target_addr));
    };
    let Some(server_name) = tls
        .server_name
        .clone()
        .or_else(|| server_name_for_addr(target_addr))
    else {
        warn!(
            router = %route.router_name,
            target = target_addr,
            "cannot derive TLS server name for L4 TCP upstream; set serversTransport.tls.serverName"
        );
        return None;
    };
    let handshake = tokio::select! {
        _ = conn_shutdown.changed() => return None,
        res = tokio::time::timeout(
            TCP_TLS_HANDSHAKE_TIMEOUT,
            tls.connector.connect(server_name, outbound),
        ) => res,
    };
    match handshake {
        Ok(Ok(stream)) => Some((TcpUpstreamStream::Tls(Box::new(stream)), target_addr)),
        Ok(Err(e)) => {
            debug!(router = %route.router_name, target = target_addr, error = %e, "L4 TCP upstream TLS handshake failed");
            None
        }
        Err(_) => {
            debug!(router = %route.router_name, target = target_addr, "L4 TCP upstream TLS handshake timed out");
            None
        }
    }
}

/// Serve an already-bound `TcpListener` (either single-listener fallback or a per-core
/// `SO_REUSEPORT` worker socket) until `shutdown` fires, then drop the listener immediately
/// and gracefully drain active TCP tunnels up to `runtime.tcp_drain_timeout()`.
pub async fn serve_tcp_proxy_listener(
    listener: TcpListener,
    targets: Arc<ArcSwap<TcpTargetSet>>,
    conn_sem: Arc<Semaphore>,
    runtime: L4RuntimeContext,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let local_addr = listener.local_addr()?;
    let rr = Arc::new(AtomicUsize::new(0));
    let health = Arc::new(TcpPassiveHealth::default());
    let mut conn_tasks = tokio::task::JoinSet::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let accepted = tokio::select! {
            _ = shutdown.changed() => {
                debug!(listen = %local_addr, "L4 TCP proxy listener stopping");
                break;
            }
            // Reap completed connection tasks even while the listener is idle so `JoinSet` never
            // retains completed stubs after a traffic burst subsides.
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => continue,
            res = listener.accept() => res,
        };
        while conn_tasks.try_join_next().is_some() {}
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
                let health = Arc::clone(&health);
                let runtime_conn = runtime.clone();
                let mut conn_shutdown = shutdown.clone();
                conn_tasks.spawn(async move {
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
                    let Some((mut outbound, target_addr)) = connect_upstream_tcp_failover(
                        TcpTargets {
                            servers: &snap.servers,
                            weights: snap.weights.as_deref(),
                            sticky_ip: snap.sticky_ip,
                        },
                        peer_addr,
                        &rr,
                        &health,
                        TcpDialOptions::default(),
                        &mut conn_shutdown,
                    )
                    .await
                    else {
                        if let Some(ref m) = runtime_conn.metrics {
                            m.record_l4_tcp_error();
                        }
                        if snap.servers.is_empty() {
                            debug!(peer = %peer_addr, listen = %local_addr, "L4 TCP: no upstream targets");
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
                        || runtime_conn.tcp_drain_timeout(),
                        None,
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

    // Drop the listening socket immediately so the port can be rebound without waiting for drain.
    drop(listener);
    while conn_tasks.try_join_next().is_some() {}
    if !conn_tasks.is_empty() {
        let drain_timeout = runtime.tcp_drain_timeout();
        if !drain_timeout.is_zero() {
            let _ = tokio::time::timeout(
                drain_timeout.saturating_add(Duration::from_millis(100)),
                async { while conn_tasks.join_next().await.is_some() {} },
            )
            .await;
        }
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn candidates_are_distinct_addresses() {
        let servers: Vec<String> = ["a", "a", "a", "a", "b"].map(String::from).to_vec();
        let health = TcpPassiveHealth::default();
        let now = Instant::now();
        assert_eq!(
            health.ordered_candidates(&servers, 0, now).as_slice(),
            [0, 4]
        );
        health.mark_failed("b", now);
        assert_eq!(health.ordered_candidates(&servers, 4, now).as_slice(), [0]);
    }

    #[test]
    fn ejected_weighted_server_share_follows_the_weights() {
        let servers = ["a", "b", "c", "d"].map(String::from);
        let weights = L4Weights::new(vec![100_000, 1, 1, 2]);
        let health = TcpPassiveHealth::default();
        let now = Instant::now();
        assert_eq!(health.repick_weighted(&servers, &weights, 0, 0, now), 0);

        health.mark_failed("a", now);
        let mut hits = [0u32; 4];
        for cursor in 0..8000 {
            hits[health.repick_weighted(&servers, &weights, 0, cursor, now)] += 1;
        }
        assert_eq!(hits[0], 0);
        for (hit, expected) in hits[1..].iter().zip([2000u32, 2000, 4000]) {
            assert!(hit.abs_diff(expected) < 250, "{hits:?}");
        }
        assert_eq!(health.repick_weighted(&servers, &weights, 2, 0, now), 2);

        for s in ["b", "c", "d"] {
            health.mark_failed(s, now);
        }
        assert_eq!(health.repick_weighted(&servers, &weights, 0, 0, now), 0);
    }

    #[tokio::test]
    async fn connects_spread_an_ejected_share_by_weight() {
        let heavy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let light = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let servers = [
            "127.0.0.1:1".to_string(),
            light.local_addr().unwrap().to_string(),
            heavy.local_addr().unwrap().to_string(),
        ];
        for listener in [heavy, light] {
            tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        }
        let weights = L4Weights::new(vec![1000, 1, 4]);
        let health = TcpPassiveHealth::default();
        health.mark_failed_for(&servers[0], Instant::now(), Duration::from_secs(60));
        let rr = AtomicUsize::new(0);
        let (_tx, mut shutdown) = watch::channel(false);
        let mut heavy_hits = 0;
        for _ in 0..200 {
            let targets = TcpTargets {
                servers: &servers,
                weights: Some(&weights),
                sticky_ip: false,
            };
            let (_, addr) = connect_upstream_tcp_failover(
                targets,
                "10.0.0.1:1".parse().unwrap(),
                &rr,
                &health,
                TcpDialOptions::default(),
                &mut shutdown,
            )
            .await
            .unwrap();
            heavy_hits += u32::from(addr == servers[2]);
        }
        assert!(
            (130..=185).contains(&heavy_hits),
            "expected about 160, got {heavy_hits}"
        );
    }

    #[test]
    fn long_dial_timeout_leaves_budget_for_failover() {
        let s = Duration::from_secs;
        assert_eq!(failover_budget(None, 3), (s(15), s(10)));
        assert_eq!(failover_budget(Some(s(90)), 1), (s(90), s(90)));
        assert_eq!(failover_budget(Some(s(30)), 2), (s(60), s(30)));
        assert_eq!(failover_budget(Some(s(90)), 2), (s(60), s(30)));
        assert_eq!(failover_budget(Some(s(1)), 2).0, s(15));
    }

    #[tokio::test]
    async fn termination_delay_closes_half_open_tunnel() {
        let (client, mut client_peer) = tokio::io::duplex(1024);
        let (upstream, mut upstream_peer) = tokio::io::duplex(1024);
        let pump = tokio::spawn(super::copy_bidirectional_with_termination_delay(
            client,
            upstream,
            Duration::from_millis(50),
        ));
        client_peer.write_all(b"bye").await.unwrap();
        client_peer.shutdown().await.unwrap();
        let mut buf = [0u8; 8];
        let n = upstream_peer.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"bye");
        let res = tokio::time::timeout(Duration::from_secs(2), pump).await;
        assert!(
            res.is_ok(),
            "tunnel must close within terminationDelay after half-close"
        );
        drop(upstream_peer);
    }

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn passive_health_skips_ejected_and_falls_back_when_all_ejected() {
        let health = TcpPassiveHealth::default();
        let servers = vec![
            "127.0.0.1:1001".to_string(),
            "127.0.0.1:1002".to_string(),
            "127.0.0.1:1003".to_string(),
        ];
        let now = Instant::now();
        assert_eq!(
            health.ordered_candidates(&servers, 0, now).as_slice(),
            &[0, 1, 2]
        );
        assert!(!health.any_ejected.load(Ordering::Acquire));

        health.mark_failed_for(&servers[0], now, Duration::from_secs(5));
        assert!(health.any_ejected.load(Ordering::Acquire));
        assert_eq!(
            health.ordered_candidates(&servers, 0, now).as_slice(),
            &[1, 2]
        );

        health.mark_failed_for(&servers[1], now, Duration::from_secs(5));
        health.mark_failed_for(&servers[2], now, Duration::from_secs(5));
        // All ejected -> fallback keeps probing in rotation order instead of deadlocking
        assert_eq!(
            health.ordered_candidates(&servers, 1, now).as_slice(),
            &[1, 2, 0]
        );

        // mark_healthy restores candidate immediately
        health.mark_healthy(&servers[2], now);
        assert_eq!(health.ordered_candidates(&servers, 0, now).as_slice(), &[2]);
        // Once cooldown expires, ordered_candidates prunes expired entries and clears `any_ejected`
        // back to `false` so the lock-free fast path resumes automatically.
        assert_eq!(
            health
                .ordered_candidates(&servers, 0, now + Duration::from_secs(6))
                .as_slice(),
            &[0, 1, 2]
        );
        assert!(
            !health.any_ejected.load(Ordering::Acquire),
            "expired passive ejections must clear any_ejected back to false"
        );
    }

    #[tokio::test]
    async fn tcp_proxy_fails_over_from_dead_backend_and_drains_gracefully() {
        // Hold a bound-but-unlistening TCP socket on an ephemeral loopback port so the OS cannot
        // reallocate it to a concurrent test, while `connect()` still gets immediate ECONNREFUSED.
        let dead_guard = tokio::net::TcpSocket::new_v4().unwrap();
        dead_guard.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dead_addr = dead_guard.local_addr().unwrap();
        let live_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_up.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = live_up.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let targets = Arc::new(ArcSwap::from_pointee(TcpTargetSet {
            servers: [dead_addr.to_string(), live_addr.to_string()].into(),
            sticky_ip: false,
            ..Default::default()
        }));
        let drain_ms = Arc::new(AtomicU64::new(1500));
        let runtime = L4RuntimeContext {
            tcp_drain_timeout_ms: Some(drain_ms),
            ..Default::default()
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let listener_task = tokio::spawn(serve_tcp_proxy_listener(
            front,
            targets,
            Arc::new(Semaphore::new(64)),
            runtime,
            stop_rx,
        ));

        // 1. Connect when RR picks dead_addr first -> must automatically fail over to live_addr!
        let mut client = TcpStream::connect(front_addr).await.unwrap();
        client.write_all(b"ping1").await.unwrap();
        let mut buf = [0u8; 32];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping1");

        // 2. Trigger shutdown while tunnel is still open -> active tunnel MUST survive drain!
        let _ = stop_tx.send(true);
        tokio::time::sleep(Duration::from_millis(60)).await;
        client.write_all(b"during-drain").await.unwrap();
        let n2 = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"during-drain");

        // 3. Closing client finishes drain promptly (well before 1500ms timeout)
        drop(client);
        tokio::time::timeout(Duration::from_millis(500), listener_task)
            .await
            .expect("listener must finish promptly after drained client closes")
            .unwrap()
            .unwrap();
        up_task.abort();
        drop(dead_guard);
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn reload_comparison_notices_a_change_in_every_field() {
        use crate::tls::{TcpRouteTlsAuth, TlsServerOptions};
        let weights = |w: u32| Some(Arc::new(L4Weights::new(vec![w, 1])));
        let rule =
            |raw: &str| Arc::new(crate::pangolin::tcp_rule::TraefikTcpRule::parse(raw).unwrap());
        let allow = |net: &str| {
            CompiledTcpMiddleware::IpAllowList(Arc::new(
                [net.parse().unwrap()].into_iter().collect(),
            ))
        };
        let auth = |ca: &str, require| TcpRouteTlsAuth::ClientAuth {
            ca_entries: [ca.to_string()].into(),
            require,
            verifier: Arc::default(),
        };
        let transport = |fingerprint: &str| {
            Some(Arc::new(TcpUpstreamTransport {
                dial_timeout: None,
                keep_alive: None,
                termination_delay: None,
                tls: None,
                fingerprint: fingerprint.into(),
            }))
        };
        let counts = Arc::<TcpInFlightCounts>::default();
        let limit = |amount| {
            let limiter = TcpInFlightLimiter::new(amount, Arc::clone(&counts));
            CompiledTcpMiddleware::InFlightConn(Arc::new(limiter))
        };
        // Built anew each time, so that equal values are not one allocation.
        let route = || {
            TcpRoute::new(TcpRouteSpec {
                router_name: "r".into(),
                entrypoint: "tcp-1".into(),
                rule: rule("HostSNI(`a.example.com`)"),
                priority: 1,
                servers: ["127.0.0.1:1".into(), "127.0.0.1:2".into()].into(),
                proxy_protocol: None,
                sticky_ip: false,
                tls_mode: TcpTlsMode::Terminate,
                tls_auth: auth("a", true),
                middlewares: [allow("10.0.0.0/8"), limit(1)].into(),
                transport: transport("a"),
                weights: weights(1),
            })
            .with_tls_options(Some(Arc::default()))
        };
        let mut changed: Vec<(&str, TcpRoute)> = Vec::new();
        let mut with = |field, change: &dyn Fn(&mut TcpRoute)| {
            let mut r = route();
            change(&mut r);
            changed.push((field, r));
        };
        with("router_name", &|r| r.router_name.push('x'));
        with("entrypoint", &|r| r.entrypoint.push('x'));
        with("priority", &|r| r.priority = 2);
        with("servers", &|r| Arc::make_mut(&mut r.servers).reverse());
        with("sticky_ip", &|r| r.sticky_ip = true);
        with("rule", &|r| r.rule = rule("HostSNI(`b.example.com`)"));
        with("proxy_protocol", &|r| {
            r.proxy_protocol = Some(ProxyProtocolOutVersion::V2)
        });
        with("tls_mode", &|r| r.tls_mode = TcpTlsMode::Passthrough);
        with("tls_auth CA", &|r| r.tls_auth = auth("b", true));
        with("tls_auth require", &|r| r.tls_auth = auth("a", false));
        with("tls_auth kind", &|r| {
            r.tls_auth = TcpRouteTlsAuth::FailClosed
        });
        with("tls_options", &|r| {
            r.tls_options = Some(Arc::new(TlsServerOptions {
                min_tls13: true,
                ..Default::default()
            }))
        });
        with("no tls_options", &|r| r.tls_options = None);
        with("middlewares", &|r| {
            r.middlewares = [allow("10.0.0.0/9"), limit(1)].into()
        });
        with("inFlightConn amount", &|r| {
            r.middlewares = [allow("10.0.0.0/8"), limit(2)].into()
        });
        with("more middlewares", &|r| {
            r.middlewares = [
                allow("10.0.0.0/8"),
                limit(1),
                CompiledTcpMiddleware::RejectAll,
            ]
            .into()
        });
        with("transport", &|r| r.transport = transport("b"));
        with("weights", &|r| r.weights = weights(2));
        with("no weights", &|r| r.weights = None);
        assert!(route() == route());
        for (field, other) in &changed {
            assert!(route() != *other, "route {field}");
        }

        let set = || TcpTargetSet {
            servers: ["127.0.0.1:1".into(), "127.0.0.1:2".into()].into(),
            weights: weights(1),
            proxy_protocol: None,
            sticky_ip: false,
            router_name: Some("r".into()),
            entrypoint: Some("tcp-1".into()),
            routes: vec![route()],
        };
        assert!(set() == set());
        let mut changed: Vec<(&str, TcpTargetSet)> = Vec::new();
        let mut with = |field, change: &dyn Fn(&mut TcpTargetSet)| {
            let mut s = set();
            change(&mut s);
            changed.push((field, s));
        };
        with("servers", &|s| Arc::make_mut(&mut s.servers).reverse());
        with("weights", &|s| s.weights = weights(2));
        with("proxy_protocol", &|s| {
            s.proxy_protocol = Some(ProxyProtocolOutVersion::V1)
        });
        with("sticky_ip", &|s| s.sticky_ip = true);
        with("router_name", &|s| s.router_name = None);
        with("entrypoint", &|s| s.entrypoint = None);
        with("routes", &|s| s.routes[0].priority = 2);
        for (field, other) in &changed {
            assert!(set() != *other, "target set {field}");
        }
    }

    #[cfg(feature = "pangolin")]
    #[tokio::test]
    async fn tcp_route_recovers_from_a_temporarily_missing_client_ca_file() {
        use rustls::pki_types::pem::PemObject;
        let identity = rcgen::generate_simple_self_signed(vec!["db.example.com".into()]).unwrap();
        let (cert_pem, key_pem) = (identity.cert.pem(), identity.signing_key.serialize_pem());
        let path = std::env::temp_dir().join(format!("axle_tcp_ca_{}.pem", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let route = TcpRoute::new(TcpRouteSpec {
            router_name: "r".into(),
            entrypoint: "tcp-1".into(),
            rule: crate::pangolin::tcp_rule::TraefikTcpRule::parse("HostSNI(`*`)")
                .unwrap()
                .into(),
            priority: 1,
            servers: ["127.0.0.1:1".into()].into(),
            proxy_protocol: None,
            sticky_ip: false,
            tls_mode: TcpTlsMode::Terminate,
            tls_auth: crate::tls::TcpRouteTlsAuth::ClientAuth {
                ca_entries: Arc::new([path.to_str().unwrap().to_string()]),
                require: true,
                verifier: Arc::default(),
            },
            middlewares: Arc::default(),
            transport: None,
            weights: None,
        })
        .with_tls_options(Some(Arc::default()));
        let resolver = crate::tls::SniCertResolver::from_pem_entries(&[crate::tls::PemCertEntry {
            hosts: vec!["db.example.com".into()],
            cert_pem: cert_pem.clone().into_bytes(),
            key_pem: key_pem.clone().into_bytes(),
            default: true,
        }])
        .unwrap();
        let runtime = L4RuntimeContext {
            tcp_cert_resolver: Some(Arc::new(ArcSwap::from_pointee(resolver))),
            ..Default::default()
        };
        let client_cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::tls::NoCertificateVerification))
            .with_client_auth_cert(
                vec![
                    rustls::pki_types::CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap(),
                ],
                rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap(),
            )
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let accepts = || async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let connect = TcpStream::connect(listener.local_addr().unwrap());
            let (client, accepted) = tokio::join!(connect, listener.accept());
            let (client, server) = (client.unwrap(), accepted.unwrap().0);
            let (_stop_tx, mut stop_rx) = watch::channel(false);
            let name = rustls::pki_types::ServerName::try_from("db.example.com").unwrap();
            let (_client, accepted) = tokio::join!(
                connector.connect(name, client),
                terminate_tcp_tls(
                    server,
                    "127.0.0.1:1".parse().unwrap(),
                    &route,
                    &runtime,
                    &mut stop_rx
                )
            );
            accepted.is_some()
        };
        let retry_at = || route.tls_acceptor_cache.lock().as_ref().unwrap().retry_at;

        assert!(!accepts().await);
        let first_retry = retry_at().expect("the rejecting acceptor expires");
        assert!(!accepts().await);
        assert_eq!(
            retry_at(),
            Some(first_retry),
            "connections before that reuse it"
        );
        std::fs::write(&path, &cert_pem).unwrap();
        tokio::time::sleep_until(first_retry.into()).await;
        assert!(accepts().await, "same TLS generation, readable file");
        assert!(retry_at().is_none());
        let _ = std::fs::remove_file(&path);
    }
}
