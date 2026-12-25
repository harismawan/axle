//! Direct thread-local HTTP/2 (`h2c`) upstream pool & fast-path transport.
//!
//! Bypasses `hyper_util::client::legacy::Client`'s `Mutex` pool, `(Scheme, Authority)` key
//! cloning, and `ResponseFuture` boxing for plain `http://` prior-knowledge HTTP/2 (`http2_only`)
//! upstreams (such as gRPC `h2c`):
//! - On thread-per-core workers, stores direct `hyper::client::conn::http2::SendRequest` handles
//!   in a `thread_local! RefCell` map keyed by `&str` authority (zero locks, zero heap allocation
//!   on lookup, zero `Instant::now()` calls on steady traffic).
//! - Maintains up to `H2_CONNS_PER_WORKER` (`2` on thread-per-core workers) parallel local H2
//!   connections per upstream authority so concurrent streams on a worker spread across multiple
//!   `h2` stream stores and TCP sockets without cross-core contention.
//! - Uses `SendRequest::try_send_request` directly on the pooled handle (zero `SendRequest` /
//!   `Authority` cloning) so a concurrently closed idle connection returns the untouched request
//!   for a single transparent reconnect (safe even for non-idempotent gRPC POSTs).
//! - Enforces `pool_idle_timeout` and drop-based `SIGHUP` teardown via a lazy per-pool idle
//!   reaper task that exits automatically when the pool empties or when the last
//!   `FastHttp2PoolHandle` clone drops.

use crate::proxy::l7::client::UpstreamBody;
use crate::proxy::l7::fast_http1::{connect_tcp_stream, is_thread_per_core_mode, TcpConnectConfig};
use crate::sharded_map::SeededFastBuildHasher;
use http::uri::Authority;
use http::{Request, Response, StatusCode, Uri};
use hyper::body::Incoming;
use hyper::client::conn::http2::{self, SendRequest};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::Mutex;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::watch;

const MAX_POOLED_H2_HOSTS: usize = 256;
const H2_CONNS_PER_WORKER: usize = 2;

type FastMap<K, V> = HashMap<K, V, SeededFastBuildHasher>;
type FastHttp2SendOutput =
    Result<Response<Incoming>, (Option<Request<UpstreamBody>>, hyper::Error)>;

pub enum FastHttp2SendOutcome {
    Handled(Result<Response<Incoming>, (StatusCode, String)>),
    Fallback(Box<Request<UpstreamBody>>),
}

#[derive(Clone, Copy)]
pub struct FastHttp2Config {
    pub max_idle_per_host: usize,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub tcp_nodelay: bool,
    pub tcp_keepalive: Option<Duration>,
    pub http2_keep_alive_interval: Option<Duration>,
    pub http2_keep_alive_timeout: Duration,
    pub http2_windows: Option<[u32; 2]>,
}

impl FastHttp2Config {
    #[inline]
    fn tcp_connect_cfg(&self) -> TcpConnectConfig {
        TcpConnectConfig {
            connect_timeout: self.connect_timeout,
            tcp_nodelay: self.tcp_nodelay,
            tcp_keepalive: self.tcp_keepalive,
        }
    }
}

static NEXT_H2_POOL_ID: AtomicU64 = AtomicU64::new(1);

struct PooledH2Conn {
    id: u64,
    sr: SendRequest<UpstreamBody>,
    uses: u64,
    last_reaper_uses: u64,
    quiet_ticks: u8,
}

struct FastHttp2Host {
    conns: SmallVec<[PooledH2Conn; H2_CONNS_PER_WORKER]>,
    next_idx: usize,
    dialing: usize,
    last_touch: u64,
}

impl FastHttp2Host {
    fn new(touch: u64) -> Self {
        Self {
            conns: SmallVec::new(),
            next_idx: 0,
            dialing: 0,
            last_touch: touch,
        }
    }
}

struct FastHttp2Pool {
    pool_id: u64,
    touch_seq: u64,
    next_conn_id: u64,
    next_reaper_id: u64,
    active_reaper_id: Option<u64>,
    hosts: FastMap<String, FastHttp2Host>,
}

impl FastHttp2Pool {
    fn new(pool_id: u64) -> Self {
        Self {
            pool_id,
            touch_seq: 0,
            next_conn_id: 1,
            next_reaper_id: 1,
            active_reaper_id: None,
            hosts: HashMap::with_hasher(SeededFastBuildHasher::new()),
        }
    }

    /// Monotonic generation guard: stale pre-reload handles (`pool_id < self.pool_id`) never
    /// downgrade generation or wipe newer pooled connections.
    #[inline]
    fn check_generation(&mut self, pool_id: u64) -> bool {
        if pool_id < self.pool_id {
            return false;
        }
        if pool_id > self.pool_id {
            self.hosts.clear();
            self.pool_id = pool_id;
            self.touch_seq = 0;
            self.active_reaper_id = None;
        }
        true
    }

    #[inline]
    fn next_touch(&mut self) -> u64 {
        self.touch_seq = self.touch_seq.wrapping_add(1);
        self.touch_seq
    }

    /// Evict dead and least-recently-used idle hosts until `hosts.len() < MAX_POOLED_H2_HOSTS`.
    /// Returns `false` if every slot is currently occupied by an active dial.
    fn evict_if_full(&mut self) -> bool {
        if self.hosts.len() < MAX_POOLED_H2_HOSTS {
            return true;
        }
        self.hosts.retain(|_, h| {
            h.conns.retain(|c| !c.sr.is_closed());
            !h.conns.is_empty() || h.dialing > 0
        });
        while self.hosts.len() >= MAX_POOLED_H2_HOSTS {
            let Some(victim) = self
                .hosts
                .iter()
                .filter(|(_, h)| h.dialing == 0)
                .min_by_key(|(_, h)| h.last_touch)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.hosts.remove(&victim);
        }
        self.hosts.len() < MAX_POOLED_H2_HOSTS
    }

    fn acquire_or_send(
        &mut self,
        pool_id: u64,
        req: Request<UpstreamBody>,
        target_conns: usize,
    ) -> AcquireOutcome<impl std::future::Future<Output = FastHttp2SendOutput>> {
        if !self.check_generation(pool_id) {
            return AcquireOutcome::Fallback(req);
        }
        let Some(authority) = req.uri().authority().map(|a| a.as_str()) else {
            return AcquireOutcome::Fallback(req);
        };
        let touch = self.next_touch();
        if let Some(host) = self.hosts.get_mut(authority) {
            host.last_touch = touch;
            let mut i = 0;
            while i < host.conns.len() {
                if host.conns[i].sr.is_closed() {
                    host.conns.swap_remove(i);
                } else {
                    i += 1;
                }
            }
            if host.conns.len() + host.dialing < target_conns {
                host.dialing += 1;
                let authority_owned = req
                    .uri()
                    .authority()
                    .cloned()
                    .expect("authority checked above");
                return AcquireOutcome::Dial(req, authority_owned);
            }
            if !host.conns.is_empty() {
                let idx = if host.conns.len() == 1 {
                    0
                } else {
                    let i = host.next_idx % host.conns.len();
                    host.next_idx = host.next_idx.wrapping_add(1);
                    i
                };
                let entry = &mut host.conns[idx];
                entry.uses = entry.uses.wrapping_add(1);
                let conn_id = entry.id;
                // Dispatch synchronously without cloning `SendRequest` or `Authority` and without boxing.
                let fut = entry.sr.try_send_request(req);
                return AcquireOutcome::Sent(conn_id, async move {
                    fut.await
                        .map_err(|mut e| (e.take_message(), e.into_error()))
                });
            }
            // Another task is already dialing the first connection for this authority.
            return AcquireOutcome::Fallback(req);
        }

        if !self.evict_if_full() {
            return AcquireOutcome::Fallback(req);
        }
        let authority_owned = req
            .uri()
            .authority()
            .cloned()
            .expect("authority checked above");
        let mut host = FastHttp2Host::new(touch);
        host.dialing = 1;
        self.hosts
            .insert(authority_owned.as_str().to_string(), host);
        AcquireOutcome::Dial(req, authority_owned)
    }

    fn finish_dial(
        &mut self,
        pool_id: u64,
        authority: &str,
        conn: Option<SendRequest<UpstreamBody>>,
        target_conns: usize,
    ) -> (Option<u64>, Option<u64>) {
        if self.pool_id != pool_id {
            return (None, None);
        }
        let touch = self.next_touch();
        let mut assigned_id = None;
        let mut new_reaper_id = None;
        if let Some(host) = self.hosts.get_mut(authority) {
            host.dialing = host.dialing.saturating_sub(1);
            host.last_touch = touch;
            if let Some(sr) = conn {
                host.conns.retain(|c| !c.sr.is_closed());
                if host.conns.len() < target_conns {
                    let conn_id = self.next_conn_id;
                    self.next_conn_id = self.next_conn_id.wrapping_add(1);
                    host.conns.push(PooledH2Conn {
                        id: conn_id,
                        sr,
                        uses: 1,
                        last_reaper_uses: 0,
                        quiet_ticks: 0,
                    });
                    assigned_id = Some(conn_id);
                    if self.active_reaper_id.is_none() {
                        let rid = self.next_reaper_id;
                        self.next_reaper_id = self.next_reaper_id.wrapping_add(1);
                        self.active_reaper_id = Some(rid);
                        new_reaper_id = Some(rid);
                    }
                }
            }
            if host.conns.is_empty() && host.dialing == 0 {
                self.hosts.remove(authority);
            }
        }
        (assigned_id, new_reaper_id)
    }

    fn evict_conn(&mut self, pool_id: u64, authority: &str, conn_id: Option<u64>) {
        if self.pool_id != pool_id {
            return;
        }
        if let Some(host) = self.hosts.get_mut(authority) {
            host.conns
                .retain(|c| !c.sr.is_closed() && conn_id != Some(c.id));
            if host.conns.is_empty() && host.dialing == 0 {
                self.hosts.remove(authority);
            }
        }
    }

    /// Reap closed or idle connections (quiet across 2 consecutive half-`idle_timeout` ticks).
    /// Returns `true` if the reaper should keep running, or `false` if the pool is empty or
    /// superseded by a newer `pool_id` / `reaper_id`.
    fn reap_idle(&mut self, pool_id: u64, reaper_id: u64) -> bool {
        if self.pool_id != pool_id || self.active_reaper_id != Some(reaper_id) {
            return false;
        }
        self.hosts.retain(|_, host| {
            host.conns.retain_mut(|c| {
                if c.sr.is_closed() {
                    return false;
                }
                if c.uses != c.last_reaper_uses {
                    c.last_reaper_uses = c.uses;
                    c.quiet_ticks = 0;
                    true
                } else {
                    c.quiet_ticks = c.quiet_ticks.saturating_add(1);
                    c.quiet_ticks < 2
                }
            });
            !host.conns.is_empty() || host.dialing > 0
        });
        if self.hosts.is_empty() {
            self.active_reaper_id = None;
            false
        } else {
            true
        }
    }

    /// Clear all connections belonging to `pool_id` when its last `FastHttp2PoolHandle` drops.
    fn teardown_pool(&mut self, pool_id: u64) {
        if self.pool_id == pool_id {
            self.hosts.clear();
            self.active_reaper_id = None;
        }
    }

    fn clear_reaper_if_active(&mut self, pool_id: u64, reaper_id: u64) {
        if self.pool_id == pool_id && self.active_reaper_id == Some(reaper_id) {
            self.active_reaper_id = None;
        }
    }
}

enum AcquireOutcome<F> {
    Sent(u64, F),
    Dial(Request<UpstreamBody>, Authority),
    Fallback(Request<UpstreamBody>),
}

thread_local! {
    static LOCAL_H2_POOL: RefCell<FastHttp2Pool> = RefCell::new(FastHttp2Pool::new(0));
}

/// Signals active per-worker/shared idle reapers to immediately drop pooled connections once the
/// last `FastHttp2PoolHandle` clone is dropped (e.g. after SIGHUP pool reset or shutdown).
struct FastHttp2PoolDropToken(watch::Sender<bool>);

impl Drop for FastHttp2PoolDropToken {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

#[derive(Clone)]
pub struct FastHttp2PoolHandle {
    id: u64,
    pub cfg: FastHttp2Config,
    shared: Arc<Mutex<FastHttp2Pool>>,
    drop_token: Arc<FastHttp2PoolDropToken>,
}

impl FastHttp2PoolHandle {
    pub fn new(cfg: FastHttp2Config) -> Self {
        let id = NEXT_H2_POOL_ID.fetch_add(1, Ordering::Relaxed);
        let (tx, _) = watch::channel(false);
        Self {
            id,
            cfg,
            shared: Arc::new(Mutex::new(FastHttp2Pool::new(id))),
            drop_token: Arc::new(FastHttp2PoolDropToken(tx)),
        }
    }

    #[inline]
    fn with_pool<R>(&self, f: impl FnOnce(&mut FastHttp2Pool) -> R) -> R {
        if is_thread_per_core_mode() {
            LOCAL_H2_POOL.with(|cell| f(&mut cell.borrow_mut()))
        } else {
            f(&mut self.shared.lock())
        }
    }

    #[inline]
    fn target_conns(&self) -> usize {
        let base = if is_thread_per_core_mode() {
            H2_CONNS_PER_WORKER
        } else {
            1
        };
        base.min(self.cfg.max_idle_per_host)
    }

    fn spawn_idle_reaper(&self, reaper_id: u64) {
        let pool_id = self.id;
        let is_local = is_thread_per_core_mode();
        let shared_weak: Option<Weak<Mutex<FastHttp2Pool>>> =
            (!is_local).then(|| Arc::downgrade(&self.shared));
        let mut stop_rx = self.drop_token.0.subscribe();
        let tick = (self
            .cfg
            .idle_timeout
            .min(crate::config::duration::MAX_SAFE_DURATION)
            / 2)
        .max(Duration::from_millis(25));

        struct ReaperGuard {
            pool_id: u64,
            reaper_id: u64,
            is_local: bool,
            shared_weak: Option<Weak<Mutex<FastHttp2Pool>>>,
        }
        impl Drop for ReaperGuard {
            fn drop(&mut self) {
                if self.is_local {
                    let _ = LOCAL_H2_POOL.try_with(|cell| {
                        if let Ok(mut p) = cell.try_borrow_mut() {
                            p.clear_reaper_if_active(self.pool_id, self.reaper_id);
                        }
                    });
                } else if let Some(weak) = &self.shared_weak {
                    if let Some(shared) = weak.upgrade() {
                        shared
                            .lock()
                            .clear_reaper_if_active(self.pool_id, self.reaper_id);
                    }
                }
            }
        }

        // Construct guard synchronously before spawning so `active_reaper_id` is cleared even
        // if the runtime drops the task before its first poll.
        let guard = ReaperGuard {
            pool_id,
            reaper_id,
            is_local,
            shared_weak: shared_weak.clone(),
        };

        tokio::spawn(async move {
            let _guard = guard;

            loop {
                if *stop_rx.borrow() {
                    if is_local {
                        let _ = LOCAL_H2_POOL.try_with(|cell| {
                            cell.borrow_mut().teardown_pool(pool_id);
                        });
                    } else if let Some(weak) = &shared_weak {
                        if let Some(shared) = weak.upgrade() {
                            shared.lock().teardown_pool(pool_id);
                        }
                    }
                    break;
                }
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if is_local {
                            let _ = LOCAL_H2_POOL.try_with(|cell| {
                                cell.borrow_mut().teardown_pool(pool_id);
                            });
                        } else if let Some(weak) = &shared_weak {
                            if let Some(shared) = weak.upgrade() {
                                shared.lock().teardown_pool(pool_id);
                            }
                        }
                        break;
                    }
                    _ = tokio::time::sleep(tick) => {
                        let keep_going = if is_local {
                            LOCAL_H2_POOL
                                .try_with(|cell| cell.borrow_mut().reap_idle(pool_id, reaper_id))
                                .unwrap_or(false)
                        } else if let Some(weak) = &shared_weak {
                            match weak.upgrade() {
                                Some(shared) => shared.lock().reap_idle(pool_id, reaper_id),
                                None => false,
                            }
                        } else {
                            false
                        };
                        if !keep_going {
                            break;
                        }
                    }
                }
            }
        });
    }

    /// Attempt to send an `http://` prior-knowledge HTTP/2 request via the lock-free pool.
    /// Returns `FastHttp2SendOutcome::Handled` when completed (or failed) on the pool, or
    /// `FastHttp2SendOutcome::Fallback` when the request should fall back to `UpstreamClient`
    /// (e.g. non-`http` scheme, pooling disabled, or cold-start dial in progress on another task).
    pub async fn try_send(
        &self,
        mut req: Request<UpstreamBody>,
        need_inner_timeout: bool,
        attempt_deadline: tokio::time::Instant,
    ) -> FastHttp2SendOutcome {
        let target_conns = self.target_conns();
        if target_conns == 0
            || self.cfg.idle_timeout.is_zero()
            || req.uri().scheme_str() != Some("http")
        {
            return FastHttp2SendOutcome::Fallback(Box::new(req));
        }
        let deadline_opt = need_inner_timeout.then_some(attempt_deadline);

        let mut retry = 0u8;
        loop {
            let outcome = self.with_pool(|p| p.acquire_or_send(self.id, req, target_conns));
            match outcome {
                AcquireOutcome::Fallback(unsent) => {
                    return FastHttp2SendOutcome::Fallback(Box::new(unsent));
                }
                AcquireOutcome::Sent(conn_id, send_fut) => {
                    let send_res = if need_inner_timeout {
                        match tokio::time::timeout_at(attempt_deadline, send_fut).await {
                            Ok(r) => r,
                            Err(_) => {
                                return FastHttp2SendOutcome::Handled(Err((
                                    StatusCode::GATEWAY_TIMEOUT,
                                    "upstream HTTP/2 request timed out".into(),
                                )));
                            }
                        }
                    } else {
                        send_fut.await
                    };
                    match send_res {
                        Ok(resp) => return FastHttp2SendOutcome::Handled(Ok(resp)),
                        Err((unsent_opt, err)) => {
                            if let Some(unsent_req) = unsent_opt {
                                if let Some(auth) = unsent_req.uri().authority().map(|a| a.as_str())
                                {
                                    self.with_pool(|p| p.evict_conn(self.id, auth, Some(conn_id)));
                                }
                                if retry == 0 {
                                    retry = 1;
                                    req = unsent_req;
                                    continue;
                                }
                            }
                            return FastHttp2SendOutcome::Handled(Err((
                                StatusCode::BAD_GATEWAY,
                                format!("upstream HTTP/2 request failed: {err}"),
                            )));
                        }
                    }
                }
                AcquireOutcome::Dial(dial_req, authority_owned) => {
                    let authority = authority_owned.as_str();
                    // Guard ensures `dialing` is decremented even if this future is cancelled.
                    struct DialGuard<'a> {
                        handle: &'a FastHttp2PoolHandle,
                        authority: &'a str,
                        target_conns: usize,
                        committed: bool,
                    }
                    impl Drop for DialGuard<'_> {
                        fn drop(&mut self) {
                            if !self.committed {
                                self.handle.with_pool(|p| {
                                    let _ = p.finish_dial(
                                        self.handle.id,
                                        self.authority,
                                        None,
                                        self.target_conns,
                                    );
                                });
                            }
                        }
                    }

                    let mut guard = DialGuard {
                        handle: self,
                        authority,
                        target_conns,
                        committed: false,
                    };
                    let mut sr = match dial_h2c(dial_req.uri(), &self.cfg, deadline_opt).await {
                        Ok(sr) => sr,
                        Err(e) => return FastHttp2SendOutcome::Handled(Err(e)),
                    };
                    let send_fut = sr.try_send_request(dial_req);
                    guard.committed = true;
                    let (conn_id, new_reaper_id) = self
                        .with_pool(|p| p.finish_dial(self.id, authority, Some(sr), target_conns));
                    drop(guard);
                    if let Some(reaper_id) = new_reaper_id {
                        self.spawn_idle_reaper(reaper_id);
                    }

                    let send_res = if need_inner_timeout {
                        match tokio::time::timeout_at(attempt_deadline, send_fut).await {
                            Ok(r) => r,
                            Err(_) => {
                                return FastHttp2SendOutcome::Handled(Err((
                                    StatusCode::GATEWAY_TIMEOUT,
                                    "upstream HTTP/2 request timed out".into(),
                                )));
                            }
                        }
                    } else {
                        send_fut.await
                    };
                    match send_res {
                        Ok(resp) => return FastHttp2SendOutcome::Handled(Ok(resp)),
                        Err(mut try_err) => {
                            let unsent_req = try_err.take_message();
                            // Evict the specific freshly-dialed connection only when the request
                            // failed before dispatch; for mid-stream errors only prune closed ones
                            // so healthy sibling multiplexed streams keep sharing the connection.
                            self.with_pool(|p| {
                                p.evict_conn(self.id, authority, unsent_req.as_ref().and(conn_id))
                            });
                            if retry == 0 {
                                if let Some(unsent) = unsent_req {
                                    retry = 1;
                                    req = unsent;
                                    continue;
                                }
                            }
                            return FastHttp2SendOutcome::Handled(Err((
                                StatusCode::BAD_GATEWAY,
                                format!("upstream HTTP/2 request failed: {}", try_err.into_error()),
                            )));
                        }
                    }
                }
            }
        }
    }
}

async fn dial_h2c(
    target_uri: &Uri,
    cfg: &FastHttp2Config,
    deadline: Option<tokio::time::Instant>,
) -> Result<SendRequest<UpstreamBody>, (StatusCode, String)> {
    // Share a single `connect_timeout` budget across TCP connect and HTTP/2 handshake.
    let conn_deadline = crate::proxy::l7::upstream::deadline_after(
        tokio::time::Instant::now(),
        cfg.connect_timeout,
    );
    let eff_deadline = match deadline {
        Some(dl) => dl.min(conn_deadline),
        None => conn_deadline,
    };

    let tcp_cfg = cfg.tcp_connect_cfg();
    let stream = connect_tcp_stream(target_uri, &tcp_cfg, Some(eff_deadline)).await?;

    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder.timer(TokioTimer::new());
    if let Some([stream, connection]) = cfg.http2_windows {
        builder
            .initial_stream_window_size(stream)
            .initial_connection_window_size(connection);
    }
    if let Some(h2_ka) = cfg.http2_keep_alive_interval.filter(|d| !d.is_zero()) {
        builder
            .keep_alive_interval(h2_ka)
            .keep_alive_timeout(cfg.http2_keep_alive_timeout)
            .keep_alive_while_idle(true);
    }

    let (sender, conn) = match tokio::time::timeout_at(
        eff_deadline,
        builder.handshake(TokioIo::new(stream)),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("upstream HTTP/2 handshake failed: {e}"),
            ));
        }
        Err(_) => {
            return Err((
                StatusCode::GATEWAY_TIMEOUT,
                "upstream HTTP/2 handshake timed out".into(),
            ));
        }
    };

    tokio::spawn(async move {
        let _ = conn.await;
    });

    Ok(sender)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::server::conn::http2 as server_h2;
    use hyper::service::service_fn;
    use std::convert::Infallible;
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn fast_http2_reuses_connection_and_recovers_after_peer_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let (close_tx, close_rx) = tokio::sync::watch::channel(false);

        let accepted_srv = Arc::clone(&accepted);
        let srv = tokio::spawn(async move {
            for conn_idx in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                let mut rx = close_rx.clone();
                let svc = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                        "conn-{conn_idx}"
                    )))))
                });
                let conn = server_h2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc);
                if conn_idx == 0 {
                    tokio::spawn(async move {
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = &mut conn => {}
                            _ = rx.changed() => {}
                        }
                    });
                } else {
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                }
            }
        });

        let pool = FastHttp2PoolHandle::new(FastHttp2Config {
            max_idle_per_host: 8,
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(30),
            tcp_nodelay: true,
            tcp_keepalive: None,
            http2_keep_alive_interval: None,
            http2_keep_alive_timeout: Duration::from_secs(20),
            http2_windows: None,
        });
        let uri: Uri = format!("http://{addr}/grpc.Test/Call").parse().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        // First two requests must reuse the single established h2c connection.
        for _ in 0..2 {
            let req = Request::builder()
                .method(http::Method::POST)
                .uri(uri.clone())
                .body(UpstreamBody::empty())
                .unwrap();
            let FastHttp2SendOutcome::Handled(res) = pool.try_send(req, false, deadline).await
            else {
                panic!("pool should handle h2c");
            };
            let resp = res.expect("request should succeed");
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"conn-0");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        // Close first upstream connection and verify transparent reconnect on next POST.
        let _ = close_tx.send(true);
        tokio::time::sleep(Duration::from_millis(30)).await;

        let req = Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .body(UpstreamBody::empty())
            .unwrap();
        let FastHttp2SendOutcome::Handled(res) = pool.try_send(req, false, deadline).await else {
            panic!("pool should reconnect");
        };
        let resp = res.expect("retry after peer close should succeed");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"conn-1");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        srv.abort();
    }

    #[tokio::test]
    async fn fast_http2_reaper_evicts_idle_connection_after_idle_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let srv = tokio::spawn(async move {
            for conn_idx in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                let svc = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                        "conn-{conn_idx}"
                    )))))
                });
                let conn = server_h2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc);
                tokio::spawn(async move {
                    let _ = conn.await;
                });
            }
        });

        let pool = FastHttp2PoolHandle::new(FastHttp2Config {
            max_idle_per_host: 4,
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_millis(80),
            tcp_nodelay: true,
            tcp_keepalive: None,
            http2_keep_alive_interval: None,
            http2_keep_alive_timeout: Duration::from_secs(20),
            http2_windows: None,
        });
        let uri: Uri = format!("http://{addr}/grpc.Test/Idle").parse().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        let req = Request::builder()
            .method(http::Method::POST)
            .uri(uri.clone())
            .body(UpstreamBody::empty())
            .unwrap();
        let FastHttp2SendOutcome::Handled(Ok(resp)) = pool.try_send(req, false, deadline).await
        else {
            panic!("first request should succeed");
        };
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"conn-0");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        // Eviction occurs after 3 half-ticks (~120ms for idle_timeout=80ms: snapshot + 2 quiet ticks).
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while !pool.shared.lock().hosts.is_empty() && tokio::time::Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(pool.shared.lock().hosts.is_empty());

        let req2 = Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .body(UpstreamBody::empty())
            .unwrap();
        let FastHttp2SendOutcome::Handled(Ok(resp2)) = pool.try_send(req2, false, deadline).await
        else {
            panic!("post-idle request should redial cleanly");
        };
        let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body2[..], b"conn-1");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        srv.abort();
    }

    #[test]
    fn fast_http2_pool_bounds_hosts_under_dial_saturation_and_monotonic_generation() {
        let mut pool = FastHttp2Pool::new(2);

        // Stale pre-reload pool_id must fall back without downgrading or wiping generation 2.
        let req = Request::builder()
            .uri("http://127.0.0.1:9001/")
            .body(UpstreamBody::empty())
            .unwrap();
        assert!(matches!(
            pool.acquire_or_send(1, req, 2),
            AcquireOutcome::Fallback(_)
        ));
        assert_eq!(pool.pool_id, 2);

        // Fill all MAX_POOLED_H2_HOSTS slots with active dials; the next host must fall back
        // without exceeding MAX_POOLED_H2_HOSTS.
        for i in 0..MAX_POOLED_H2_HOSTS {
            let r = Request::builder()
                .uri(format!("http://127.0.0.1:{}/", 10000 + i))
                .body(UpstreamBody::empty())
                .unwrap();
            assert!(matches!(
                pool.acquire_or_send(2, r, 1),
                AcquireOutcome::Dial(_, _)
            ));
        }
        assert_eq!(pool.hosts.len(), MAX_POOLED_H2_HOSTS);

        let overflow = Request::builder()
            .uri("http://127.0.0.1:29999/")
            .body(UpstreamBody::empty())
            .unwrap();
        assert!(matches!(
            pool.acquire_or_send(2, overflow, 1),
            AcquireOutcome::Fallback(_)
        ));
        assert_eq!(pool.hosts.len(), MAX_POOLED_H2_HOSTS);

        // Advancing to pool_id 3 clears older generation entries and resets active_reaper_id.
        pool.active_reaper_id = Some(99);
        let newer = Request::builder()
            .uri("http://127.0.0.1:30000/")
            .body(UpstreamBody::empty())
            .unwrap();
        assert!(matches!(
            pool.acquire_or_send(3, newer, 1),
            AcquireOutcome::Dial(_, _)
        ));
        assert_eq!(pool.pool_id, 3);
        assert_eq!(pool.hosts.len(), 1);
        assert_eq!(pool.active_reaper_id, None);

        // Stale reaper_id must never clear or reap a newer active reaper on the same pool.
        pool.active_reaper_id = Some(2);
        assert!(!pool.reap_idle(3, 1));
        assert_eq!(pool.active_reaper_id, Some(2));
        pool.clear_reaper_if_active(3, 1);
        assert_eq!(pool.active_reaper_id, Some(2));
        pool.clear_reaper_if_active(3, 2);
        assert_eq!(pool.active_reaper_id, None);
    }
}
