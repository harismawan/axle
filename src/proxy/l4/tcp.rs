use crate::proxy::l4::proxy_protocol::{encode_proxy_header, ProxyProtocolOutVersion};
use arc_swap::ArcSwap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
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
/// Idle timeout check interval (30s) and threshold (20 ticks = 600s).
const TCP_IDLE_TICK: Duration = Duration::from_secs(30);
const TCP_IDLE_MAX_TICKS: u32 = 20;
/// Copy buffer size per direction (32 KiB cuts syscalls 4x vs Tokio's 8 KiB default on bulk streams).
const TCP_COPY_BUF_BYTES: usize = 32 * 1024;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpTargetSet {
    pub servers: Vec<String>,
    pub proxy_protocol: Option<ProxyProtocolOutVersion>,
    pub sticky_ip: bool,
}

impl TcpTargetSet {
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
    serve_tcp_proxy_listener(listener, targets, conn_sem, shutdown).await
}

/// Serve an already-bound `TcpListener` (either single-listener fallback or a per-core
/// `SO_REUSEPORT` worker socket) until `shutdown` fires.
pub async fn serve_tcp_proxy_listener(
    listener: TcpListener,
    targets: Arc<ArcSwap<TcpTargetSet>>,
    conn_sem: Arc<Semaphore>,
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
                    debug!(peer = %peer_addr, listen = %local_addr, "L4 TCP max concurrent connections reached; dropping");
                    continue;
                };
                let _ = inbound.set_nodelay(true);
                let snap = targets.load_full();
                let rr = Arc::clone(&rr);
                let mut conn_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _conn_permit = _permit;
                    let Some(target_addr) = snap.select(peer_addr, &rr) else {
                        debug!(peer = %peer_addr, listen = %local_addr, "L4 TCP: no upstream targets");
                        return;
                    };
                    let upstream_res = tokio::select! {
                        _ = conn_shutdown.changed() => return,
                        res = tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(target_addr)) => res,
                    };
                    let mut outbound = match upstream_res {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            debug!(target = target_addr, error = %e, "L4 TCP upstream connect failed");
                            return;
                        }
                        Err(_) => {
                            debug!(target = target_addr, "L4 TCP upstream connect timed out");
                            return;
                        }
                    };
                    let _ = outbound.set_nodelay(true);

                    if let Some(pp_ver) = snap.proxy_protocol {
                        let dst = inbound.local_addr().unwrap_or(local_addr);
                        let hdr = encode_proxy_header(pp_ver, peer_addr, dst);
                        let write_res = tokio::select! {
                            _ = conn_shutdown.changed() => return,
                            res = tokio::time::timeout(TCP_CONNECT_TIMEOUT, outbound.write_all(&hdr)) => res,
                        };
                        match write_res {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => {
                                debug!(target = target_addr, error = %e, "L4 TCP PROXY protocol write failed");
                                return;
                            }
                            Err(_) => {
                                debug!(
                                    target = target_addr,
                                    "L4 TCP PROXY protocol write timed out"
                                );
                                return;
                            }
                        }
                    }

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
