//! Direct thread-local HTTP/1.1 keep-alive upstream pool & fast-path transport.
//!
//! Bypasses `hyper_util::client::legacy::Client`'s global `Mutex` pool, per-connection
//! background `tokio::spawn` task, and `mpsc`/`oneshot` channels for plain `http://`
//! HTTP/1.1 upstreams:
//! - Drives `TcpStream` writes and reads directly inside the request future on the same task.
//! - Pools idle connections + reusable `BytesMut` read/write buffers in a `thread_local!`
//!   map keyed by `authority` (zero locks, zero cross-core cache bouncing, zero alloc lookup).
//! - Serializes common upstream requests directly into `write_buf` without allocating a
//!   `HeaderMap` (and reuses a thread-local scratch `HeaderMap` when full header rules apply).
//! - Parses response headers with SIMD-accelerated `httparse` and strips hop-by-hop headers
//!   in a single pass.
//! - Supports `Content-Length` (inline buffered fast path <= 256 KiB and streaming > 256 KiB),
//!   `Transfer-Encoding: chunked` (with trailer forwarding), close-delimited streams (SSE),
//!   `1xx` interim responses, and transparent single-retry on stale keep-alive sockets.

use crate::config::compiled::HostOverride;
use crate::middleware::health::HostInFlightGuard;
use crate::proxy::l7::client::is_hop_by_hop_header;
use crate::proxy::l7::upstream::{populate_upstream_headers, UpstreamHeaderCtx};
use bytes::{BufMut, Bytes, BytesMut};
use http::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_LENGTH, HOST};
use http::{Method, StatusCode, Uri};
use hyper::body::{Body, Frame, SizeHint};
use parking_lot::Mutex;
use smallvec::SmallVec;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::net::TcpStream;

const MAX_RESP_HEADER_BYTES: usize = 64 * 1024;
const INLINE_BODY_MAX_BYTES: usize = 256 * 1024;
/// Request bodies up to 16 KiB are appended inline into `conn.write_buf` for single-syscall
/// writes; larger bodies are written directly alongside `conn.write_buf` via `writev` without
/// copying multi-MiB payloads into the pooled write buffer.
const INLINE_REQ_BODY_COPY_MAX: usize = 16 * 1024;
const INITIAL_WRITE_CAP: usize = 4096;
const INITIAL_READ_CAP: usize = 8192;
const MAX_RETAINED_BUF_CAP: usize = 64 * 1024;
const MAX_POOLED_HOSTS: usize = 256;

#[derive(Debug)]
pub enum ProxyBodyError {
    Hyper(hyper::Error),
    Io(io::Error),
}

impl fmt::Display for ProxyBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hyper(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ProxyBodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Hyper(e) => Some(e),
            Self::Io(e) => Some(e),
        }
    }
}

impl From<hyper::Error> for ProxyBodyError {
    #[inline]
    fn from(e: hyper::Error) -> Self {
        Self::Hyper(e)
    }
}

impl From<io::Error> for ProxyBodyError {
    #[inline]
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Minimal TCP connect settings shared between `fast_http1` and `fast_http2`.
#[derive(Clone, Copy)]
pub(super) struct TcpConnectConfig {
    pub connect_timeout: Duration,
    pub tcp_nodelay: bool,
    pub tcp_keepalive: Option<Duration>,
}

/// Runtime pool settings passed from `CompiledGateway` to `fast_http1`.
#[derive(Clone, Copy)]
pub struct FastPoolConfig {
    pub max_idle_per_host: usize,
    pub idle_timeout: Duration,
    pub connect_timeout: Duration,
    pub write_timeout: Duration,
    pub tcp_nodelay: bool,
    pub tcp_keepalive: Option<Duration>,
}

impl FastPoolConfig {
    #[inline]
    fn tcp_connect_cfg(&self) -> TcpConnectConfig {
        TcpConnectConfig {
            connect_timeout: self.connect_timeout,
            tcp_nodelay: self.tcp_nodelay,
            tcp_keepalive: self.tcp_keepalive,
        }
    }
}

static NEXT_POOL_ID: AtomicU64 = AtomicU64::new(1);

/// Shareable handle to the fast HTTP/1.1 connection pool (preserved across SIGHUP reload
/// whenever pool settings are unchanged).
///
/// - On thread-per-core worker threads (`set_thread_per_core_mode(true)`), uses a pure
///   `thread_local! RefCell` pool with zero locks and zero atomic RMWs.
/// - On multi-thread Tokio runtimes (e.g. integration tests), uses a lightweight
///   `parking_lot::Mutex` pool so idle connections are shared across worker threads.
#[derive(Clone)]
pub struct FastPoolHandle {
    id: u64,
    pub cfg: FastPoolConfig,
    shared: Arc<Mutex<FastH1Pool>>,
}

impl FastPoolHandle {
    pub fn new(cfg: FastPoolConfig) -> Self {
        Self {
            id: NEXT_POOL_ID.fetch_add(1, Ordering::Relaxed),
            cfg,
            shared: Arc::new(Mutex::new(FastH1Pool::new())),
        }
    }

    #[inline]
    fn pop(&self, authority: &str) -> Option<(PooledH1Conn, Duration)> {
        if is_thread_per_core_mode() {
            FAST_H1_POOL.with(|p| {
                let mut pool = p.borrow_mut();
                if self.id < pool.generation {
                    // Stale pre-reload handle: never downgrade generation or wipe newer pooled conns.
                    return None;
                }
                if self.id > pool.generation {
                    pool.hosts.clear();
                    pool.generation = self.id;
                    return None;
                }
                pool.pop(authority, self.cfg.idle_timeout)
            })
        } else {
            self.shared.lock().pop(authority, self.cfg.idle_timeout)
        }
    }

    #[inline]
    fn push(&self, authority: &str, conn: PooledH1Conn) {
        if self.cfg.max_idle_per_host == 0 {
            return;
        }
        if is_thread_per_core_mode() {
            FAST_H1_POOL.with(|p| {
                let mut pool = p.borrow_mut();
                if self.id < pool.generation {
                    // Stale pre-reload handle: drop connection instead of thrashing newer pool.
                    return;
                }
                if self.id > pool.generation {
                    pool.hosts.clear();
                    pool.generation = self.id;
                }
                pool.push(
                    authority,
                    conn,
                    self.cfg.max_idle_per_host,
                    self.cfg.idle_timeout,
                );
            });
        } else {
            self.shared.lock().push(
                authority,
                conn,
                self.cfg.max_idle_per_host,
                self.cfg.idle_timeout,
            );
        }
    }
}

struct PooledH1Conn {
    stream: TcpStream,
    write_buf: BytesMut,
    read_buf: BytesMut,
    idle_since: Instant,
}

impl PooledH1Conn {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            write_buf: BytesMut::with_capacity(INITIAL_WRITE_CAP),
            read_buf: BytesMut::with_capacity(INITIAL_READ_CAP),
            idle_since: Instant::now(),
        }
    }

    #[inline]
    fn reset_for_pool(&mut self) {
        self.write_buf.clear();
        if self.write_buf.capacity() > MAX_RETAINED_BUF_CAP {
            self.write_buf = BytesMut::with_capacity(INITIAL_WRITE_CAP);
        }
        self.read_buf.clear();
        if self.read_buf.capacity() > MAX_RETAINED_BUF_CAP {
            self.read_buf = BytesMut::with_capacity(INITIAL_READ_CAP);
        }
        self.idle_since = Instant::now();
    }
}

struct FastH1Pool {
    generation: u64,
    push_ops: u32,
    hosts: HashMap<Box<str>, std::collections::VecDeque<PooledH1Conn>>,
}

impl FastH1Pool {
    fn new() -> Self {
        Self {
            generation: 0,
            push_ops: 0,
            hosts: HashMap::with_capacity(16),
        }
    }

    fn sweep_expired(&mut self, now: Instant, idle_timeout: Duration) {
        self.hosts.retain(|_, bucket| {
            while let Some(front) = bucket.front() {
                if now.saturating_duration_since(front.idle_since) > idle_timeout {
                    bucket.pop_front();
                } else {
                    break;
                }
            }
            !bucket.is_empty()
        });
    }

    #[inline]
    fn pop(&mut self, authority: &str, idle_timeout: Duration) -> Option<(PooledH1Conn, Duration)> {
        let bucket = self.hosts.get_mut(authority)?;
        // LIFO pop keeps the warmest socket in CPU/kernel cache.
        while let Some(conn) = bucket.pop_back() {
            let idle = conn.idle_since.elapsed();
            if idle <= idle_timeout {
                return Some((conn, idle));
            }
        }
        None
    }

    #[inline]
    fn push(
        &mut self,
        authority: &str,
        mut conn: PooledH1Conn,
        max_idle_per_host: usize,
        idle_timeout: Duration,
    ) {
        if max_idle_per_host == 0 {
            return;
        }
        conn.reset_for_pool();
        let now = conn.idle_since;
        // Periodically reclaim expired sockets from retired host buckets (e.g. rolling K8s pods)
        // so untouched authorities never leak FDs/buffers indefinitely.
        self.push_ops = self.push_ops.wrapping_add(1);
        if self.push_ops & 0x3ff == 0 && self.hosts.len() > 1 {
            self.sweep_expired(now, idle_timeout);
        }
        if let Some(bucket) = self.hosts.get_mut(authority) {
            // Because we push/pop at the back, the front is always the oldest idle socket:
            // evict expired front entries in O(1) amortized reusing `conn.idle_since` (avoids a
            // second `Instant::now()` per keep-alive return).
            while let Some(front) = bucket.front() {
                if now.saturating_duration_since(front.idle_since) > idle_timeout {
                    bucket.pop_front();
                } else {
                    break;
                }
            }
            if bucket.len() < max_idle_per_host {
                bucket.push_back(conn);
            }
            return;
        }
        if self.hosts.len() >= MAX_POOLED_HOSTS {
            // First drain expired sockets across all buckets and drop empty buckets.
            self.sweep_expired(now, idle_timeout);
            // If still at capacity, evict the least-recently-used host bucket (oldest newest conn)
            // so newly scaled/rotated authorities always get pooled rather than permanently failing.
            if self.hosts.len() >= MAX_POOLED_HOSTS {
                if let Some(oldest_key) = self
                    .hosts
                    .iter()
                    .filter_map(|(k, v)| v.back().map(|c| (k, c.idle_since)))
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
                {
                    self.hosts.remove(&oldest_key);
                } else {
                    return;
                }
            }
        }
        let mut v = std::collections::VecDeque::with_capacity(max_idle_per_host.min(16));
        v.push_back(conn);
        self.hosts.insert(authority.into(), v);
    }
}

thread_local! {
    static THREAD_PER_CORE: Cell<bool> = const { Cell::new(false) };
    static FAST_H1_POOL: RefCell<FastH1Pool> = RefCell::new(FastH1Pool::new());
    static SCRATCH_REQ_HEADERS: RefCell<HeaderMap> = RefCell::new(HeaderMap::with_capacity(16));
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[inline]
pub(crate) fn set_thread_per_core_mode(enabled: bool) {
    THREAD_PER_CORE.with(|c| c.set(enabled));
}

#[inline]
pub(super) fn is_thread_per_core_mode() -> bool {
    THREAD_PER_CORE.with(Cell::get)
}

fn resolve_connect_target(target_uri: &Uri) -> Result<(&str, u16), (StatusCode, String)> {
    let host_raw = target_uri.host().ok_or_else(|| {
        (
            StatusCode::BAD_GATEWAY,
            "missing host in upstream URI".into(),
        )
    })?;
    let host = host_raw.trim_start_matches('[').trim_end_matches(']');
    let port = target_uri.port_u16().unwrap_or(80);
    Ok((host, port))
}

pub(super) async fn connect_tcp_stream(
    target_uri: &Uri,
    cfg: &TcpConnectConfig,
    deadline: Option<tokio::time::Instant>,
) -> Result<TcpStream, (StatusCode, String)> {
    let (host, port) = resolve_connect_target(target_uri)?;
    let connect_fut = async {
        // Fast path: numeric IPv4 or IPv6 literal (avoids DNS resolver threadpool hop completely)
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            TcpStream::connect(SocketAddr::new(ip, port)).await
        } else {
            TcpStream::connect((host, port)).await
        }
    };

    let now = tokio::time::Instant::now();
    let conn_deadline = crate::proxy::l7::upstream::deadline_after(now, cfg.connect_timeout);
    let eff_deadline = match deadline {
        Some(dl) => dl.min(conn_deadline),
        None => conn_deadline,
    };

    let stream = match tokio::time::timeout_at(eff_deadline, connect_fut).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("upstream connect failed: {e}"),
            ));
        }
        Err(_) => {
            return Err((
                StatusCode::GATEWAY_TIMEOUT,
                "upstream connect timed out".into(),
            ));
        }
    };

    let _ = stream.set_nodelay(cfg.tcp_nodelay);
    if let Some(ka) = cfg.tcp_keepalive.filter(|d| !d.is_zero()) {
        let sock_ref = socket2::SockRef::from(&stream);
        let tcp_ka = socket2::TcpKeepalive::new().with_time(ka);
        let _ = sock_ref.set_tcp_keepalive(&tcp_ka);
    }

    Ok(stream)
}

async fn connect_fresh(
    target_uri: &Uri,
    cfg: &FastPoolConfig,
    deadline: Option<tokio::time::Instant>,
) -> Result<PooledH1Conn, (StatusCode, String)> {
    let tcp_cfg = cfg.tcp_connect_cfg();
    Ok(PooledH1Conn::new(
        connect_tcp_stream(target_uri, &tcp_cfg, deadline).await?,
    ))
}

#[inline]
fn write_header_line(buf: &mut BytesMut, name: &[u8], val: &[u8]) {
    buf.put_slice(name);
    buf.put_slice(b": ");
    buf.put_slice(val);
    buf.put_slice(b"\r\n");
}

#[inline]
fn write_usize_ascii(buf: &mut BytesMut, mut n: usize) {
    if n == 0 {
        buf.put_u8(b'0');
        return;
    }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while n > 0 {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    buf.put_slice(&tmp[i..]);
}

/// Borrowed request attempt metadata for direct thread-local HTTP/1.1 upstream transport.
#[derive(Clone, Copy)]
pub(crate) struct FastHttp1Attempt<'a> {
    pub authority: &'a str,
    pub method: &'a Method,
    pub target_uri: &'a Uri,
    pub header_ctx: &'a UpstreamHeaderCtx<'a>,
    pub req_body: Option<&'a Bytes>,
    pub trace_headers: Option<&'a crate::telemetry::TraceHeaders>,
    pub buffer_for_cache: bool,
    pub preserve_content_length: bool,
    pub strip_accept_encoding: bool,
    pub max_body_bytes: usize,
}

/// Serialize HTTP/1.1 request line, headers, and optional small buffered body (`<= 16 KiB`)
/// into `buf`. Larger request bodies are returned as a zero-copy slice to be written via
/// vectored I/O without inflating `conn.write_buf`.
fn serialize_request<'a>(buf: &mut BytesMut, attempt: &FastHttp1Attempt<'a>) -> &'a [u8] {
    let method = attempt.method;
    let target_uri = attempt.target_uri;
    let authority = attempt.authority;
    let ctx = attempt.header_ctx;
    let body = attempt.req_body;
    let strip_accept_encoding = attempt.strip_accept_encoding;
    let trace_headers = attempt.trace_headers;
    buf.clear();

    // Request line: `METHOD /path?query HTTP/1.1\r\n`
    buf.put_slice(method.as_str().as_bytes());
    buf.put_u8(b' ');
    let pq = target_uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    buf.put_slice(pq.as_bytes());
    buf.put_slice(b" HTTP/1.1\r\n");

    let body_len = body.map_or(0, Bytes::len);
    let need_cl = body_len > 0 || matches!(*method, Method::POST | Method::PUT | Method::PATCH);

    let host_without_userinfo = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);

    let scan_req_headers = !ctx.endpoint.input_headers.is_none();
    let simple_fast = !scan_req_headers
        && !ctx.has_body
        && ctx.backend.extra_headers.is_empty()
        && ctx.backend.add_headers.is_empty()
        && ctx.propagated_headers.len() <= 1
        && ctx.propagated_headers.iter().all(|(n, _)| {
            let lower = n.as_str();
            lower != "host" && !is_framing_or_hop_header(lower.as_bytes())
        });

    if simple_fast {
        // Ultra-fast path: zero HeaderMap allocation!
        // Emit Host header according to backend.host_override
        match &ctx.backend.host_override {
            HostOverride::Default => {
                write_header_line(buf, b"host", host_without_userinfo.as_bytes())
            }
            HostOverride::Fixed(hv) => write_header_line(buf, b"host", hv.as_bytes()),
            HostOverride::Preserve => {
                if let Some(hv) = ctx.req_headers.get(HOST) {
                    write_header_line(buf, b"host", hv.as_bytes());
                } else if let Some(auth) = ctx.req_authority {
                    write_header_line(buf, b"host", auth.as_str().as_bytes());
                } else {
                    write_header_line(buf, b"host", host_without_userinfo.as_bytes());
                }
            }
        }

        // Emit forwarding headers (skip any overridden by propagated_headers)
        for (name, val) in ctx.forwarding_headers {
            if !ctx.propagated_headers.iter().any(|(pn, _)| pn == name) {
                write_header_line(buf, name.as_str().as_bytes(), val.as_bytes());
            }
        }
        for (name, val) in ctx.propagated_headers {
            if trace_headers.is_some()
                && (name.as_str() == "traceparent" || name.as_str() == "tracestate")
            {
                continue;
            }
            write_header_line(buf, name.as_str().as_bytes(), val.as_bytes());
        }
    } else {
        // General path: reuse thread-local HeaderMap with exact `populate_upstream_headers` semantics
        SCRATCH_REQ_HEADERS.with(|cell| {
            let mut hdrs = cell.borrow_mut();
            hdrs.clear();
            if strip_accept_encoding {
                populate_upstream_headers::<false, true, false>(&mut hdrs, ctx);
            } else {
                // Plain HTTP/1.1 fast path must not forward `TE: trailers` without `Connection: TE`.
                populate_upstream_headers::<false, false, false>(&mut hdrs, ctx);
            }
            if !hdrs.contains_key(HOST) {
                write_header_line(buf, b"host", host_without_userinfo.as_bytes());
            }
            for (name, val) in hdrs.iter() {
                let lower = name.as_str();
                if is_framing_or_hop_header(lower.as_bytes()) {
                    continue;
                }
                if trace_headers.is_some() && (lower == "traceparent" || lower == "tracestate") {
                    continue;
                }
                write_header_line(buf, lower.as_bytes(), val.as_bytes());
            }
            hdrs.clear();
        });
    }

    if let Some(th) = trace_headers {
        if let Some(tp) = &th.traceparent {
            write_header_line(buf, b"traceparent", tp.as_bytes());
        }
        if let Some(ts) = &th.tracestate {
            write_header_line(buf, b"tracestate", ts.as_bytes());
        }
    }
    if need_cl {
        buf.put_slice(b"content-length: ");
        write_usize_ascii(buf, body_len);
        buf.put_slice(b"\r\n");
    }
    buf.put_slice(b"\r\n");

    if let Some(b) = body {
        if !b.is_empty() {
            if b.len() <= INLINE_REQ_BODY_COPY_MAX {
                buf.put_slice(b);
            } else {
                return b.as_ref();
            }
        }
    }
    &[]
}

enum WriteReqError {
    Io(io::Error),
    TimedOut,
}

/// Write serialized HTTP/1.1 request headers plus an optional separate large body slice.
/// Uses a non-blocking `try_write`/`try_write_vectored` fast path with zero timer-wheel overhead
/// when the kernel send buffer is ready, and lazily arms a per-stall `write_timeout` watchdog
/// (reset on every forward progress `n > 0` and clamped to `deadline`) only on `WouldBlock`.
async fn write_request_with_timeout(
    stream: &mut TcpStream,
    mut head: &[u8],
    mut body: &[u8],
    write_timeout: Duration,
    deadline: Option<tokio::time::Instant>,
) -> Result<(), WriteReqError> {
    let mut stall_deadline: Option<tokio::time::Instant> = None;
    while !head.is_empty() || !body.is_empty() {
        let write_res = if !head.is_empty() && !body.is_empty() {
            let bufs = [io::IoSlice::new(head), io::IoSlice::new(body)];
            stream.try_write_vectored(&bufs)
        } else if !head.is_empty() {
            stream.try_write(head)
        } else {
            stream.try_write(body)
        };

        match write_res {
            Ok(0) => {
                return Err(WriteReqError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole request to upstream",
                )));
            }
            Ok(n) => {
                stall_deadline = None;
                if n < head.len() {
                    head = &head[n..];
                } else {
                    let body_adv = (n - head.len()).min(body.len());
                    head = &[];
                    body = &body[body_adv..];
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let wait_until_opt = if !write_timeout.is_zero() || deadline.is_some() {
                    let now = tokio::time::Instant::now();
                    let wait_until = *stall_deadline.get_or_insert_with(|| {
                        let stall = if write_timeout.is_zero() {
                            deadline.unwrap()
                        } else {
                            crate::proxy::l7::upstream::deadline_after(now, write_timeout)
                        };
                        match deadline {
                            Some(dl) => stall.min(dl),
                            None => stall,
                        }
                    });
                    if wait_until <= now {
                        return Err(WriteReqError::TimedOut);
                    }
                    Some(wait_until)
                } else {
                    None
                };
                let res = match wait_until_opt {
                    Some(wait_until) => {
                        match tokio::time::timeout_at(wait_until, stream.writable()).await {
                            Ok(r) => r,
                            Err(_) => return Err(WriteReqError::TimedOut),
                        }
                    }
                    None => stream.writable().await,
                };
                if let Err(e) = res {
                    return Err(WriteReqError::Io(e));
                }
            }
            Err(e) => return Err(WriteReqError::Io(e)),
        }
    }
    Ok(())
}

/// Parsed HTTP/1.1 response header metadata.
#[derive(Debug)]
struct ParsedRespHead {
    status: StatusCode,
    headers: HeaderMap,
    content_length: Option<usize>,
    is_chunked: bool,
    conn_close: bool,
}

fn parse_response_head(
    raw_headers: &[httparse::Header<'_>],
    code: u16,
    version: u8,
    preserve_content_length: bool,
) -> Result<ParsedRespHead, (StatusCode, String)> {
    let status = StatusCode::from_u16(code).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            format!("invalid upstream status code: {code}"),
        )
    })?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut saw_transfer_encoding = false;
    let mut saw_conn_close = false;
    let mut saw_conn_keep_alive = false;
    let mut nominated: SmallVec<[HeaderName; 4]> = SmallVec::new();

    // Pass 1: inspect framing and Connection-nominated hop-by-hop headers (zero alloc for common case)
    for h in raw_headers {
        let name_bytes = h.name.as_bytes();
        if name_bytes.eq_ignore_ascii_case(b"content-length") {
            let s = std::str::from_utf8(h.value)
                .map_err(|_| {
                    (
                        StatusCode::BAD_GATEWAY,
                        "invalid upstream content-length".into(),
                    )
                })?
                .trim();
            // RFC 9112 §6.3: comma-separated identical values or multiple identical headers (1*DIGIT only)
            for part in s.split(',') {
                let p = part.trim();
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        "invalid upstream content-length".into(),
                    ));
                }
                let parsed: usize = p.parse().map_err(|_| {
                    (
                        StatusCode::BAD_GATEWAY,
                        "invalid upstream content-length".into(),
                    )
                })?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err((
                            StatusCode::BAD_GATEWAY,
                            "conflicting upstream content-length headers".into(),
                        ));
                    }
                } else {
                    content_length = Some(parsed);
                }
            }
        } else if name_bytes.eq_ignore_ascii_case(b"transfer-encoding") {
            saw_transfer_encoding = true;
            let s = std::str::from_utf8(h.value).map_err(|_| {
                (
                    StatusCode::BAD_GATEWAY,
                    "invalid upstream transfer-encoding header".into(),
                )
            })?;
            for tok in s.split(',') {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                if t.eq_ignore_ascii_case("chunked") {
                    if is_chunked {
                        return Err((
                            StatusCode::BAD_GATEWAY,
                            "duplicate chunked transfer-encoding from upstream".into(),
                        ));
                    }
                    is_chunked = true;
                } else {
                    // RFC 9112 §6.3: reject unsupported / non-final transfer-codings to prevent framing desync
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        format!("unsupported upstream transfer-encoding: {t}"),
                    ));
                }
            }
        } else if name_bytes.eq_ignore_ascii_case(b"connection") {
            // Byte-level split so a single `obs-text` byte cannot bypass `close` detection or
            // hop-by-hop stripping for other valid tokens in the same `Connection` header.
            for raw_tok in h.value.split(|&b| b == b',') {
                let tok = raw_tok.trim_ascii();
                if tok.is_empty() {
                    continue;
                }
                if tok.eq_ignore_ascii_case(b"close") {
                    saw_conn_close = true;
                } else if tok.eq_ignore_ascii_case(b"keep-alive") {
                    saw_conn_keep_alive = true;
                } else if let Ok(hn) = HeaderName::from_bytes(tok) {
                    nominated.push(hn);
                } else {
                    // Conservatively refuse keep-alive reuse on invalid/non-ASCII Connection token.
                    saw_conn_close = true;
                }
            }
        }
    }

    if saw_transfer_encoding && !is_chunked {
        return Err((
            StatusCode::BAD_GATEWAY,
            "invalid empty upstream transfer-encoding header".into(),
        ));
    }

    // `fast_http1` never performs WebSocket/protocol upgrades: reject unsolicited 101 responses.
    if status == StatusCode::SWITCHING_PROTOCOLS {
        return Err((
            StatusCode::BAD_GATEWAY,
            "unexpected 101 Switching Protocols response from upstream".into(),
        ));
    }

    // RFC 9112 §6.3: Transfer-Encoding overrides Content-Length; do not reuse a connection that
    // sent both TE and CL (potential upstream framing ambiguity).
    if is_chunked {
        if content_length.is_some() {
            saw_conn_close = true;
        }
        content_length = None;
    }

    let conn_close = if version == 0 {
        !saw_conn_keep_alive || saw_conn_close
    } else {
        saw_conn_close
    };

    // Pass 2: copy kept response headers directly into pre-sized HeaderMap.
    // Always strip raw `content-length` and emit a single canonical `Content-Length` when `keep_cl`.
    let mut headers = HeaderMap::with_capacity(raw_headers.len() + 2);
    // RFC 9110 §8.6: never emit Content-Length on 204 No Content even for HEAD.
    let keep_cl = preserve_content_length && !is_chunked && status != StatusCode::NO_CONTENT;
    for h in raw_headers {
        let Ok(hn) = HeaderName::from_bytes(h.name.as_bytes()) else {
            continue;
        };
        let name = hn.as_str();
        if is_hop_by_hop_header(name) {
            continue;
        }
        if !nominated.is_empty() && nominated.contains(&hn) {
            continue;
        }
        let hv = HeaderValue::from_bytes(h.value).map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "invalid upstream header value".into(),
            )
        })?;
        headers.append(hn, hv);
    }
    if keep_cl {
        if let Some(cl) = content_length {
            headers.insert(CONTENT_LENGTH, HeaderValue::from(cl));
        }
    }

    Ok(ParsedRespHead {
        status,
        headers,
        content_length,
        is_chunked,
        conn_close,
    })
}

/// Returns `Err((status, msg, is_deterministic_framing))` where `is_deterministic_framing` is
/// `true` for RFC 9112 semantic/validation rejections from `parse_response_head` (must NOT be
/// stale-socket retried) and `false` for raw `httparse` syntax errors on a reused socket.
fn try_parse_head(
    buf: &[u8],
    preserve_content_length: bool,
) -> Result<Option<(usize, ParsedRespHead)>, (StatusCode, String, bool)> {
    let mut stack_hdrs = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut stack_hdrs);
    match resp.parse(buf) {
        Ok(httparse::Status::Complete(n)) => {
            let code = resp.code.unwrap_or(502);
            let ver = resp.version.unwrap_or(1);
            let parsed = parse_response_head(resp.headers, code, ver, preserve_content_length)
                .map_err(|(s, m)| (s, m, true))?;
            Ok(Some((n, parsed)))
        }
        Ok(httparse::Status::Partial) => Ok(None),
        Err(httparse::Error::TooManyHeaders) => {
            let mut heap_hdrs = vec![httparse::EMPTY_HEADER; 256];
            let mut resp2 = httparse::Response::new(&mut heap_hdrs);
            match resp2.parse(buf) {
                Ok(httparse::Status::Complete(n)) => {
                    let code = resp2.code.unwrap_or(502);
                    let ver = resp2.version.unwrap_or(1);
                    let parsed =
                        parse_response_head(resp2.headers, code, ver, preserve_content_length)
                            .map_err(|(s, m)| (s, m, true))?;
                    Ok(Some((n, parsed)))
                }
                Ok(httparse::Status::Partial) => Ok(None),
                Err(e) => Err((
                    StatusCode::BAD_GATEWAY,
                    format!("malformed upstream HTTP response: {e}"),
                    false,
                )),
            }
        }
        Err(e) => Err((
            StatusCode::BAD_GATEWAY,
            format!("malformed upstream HTTP response: {e}"),
            false,
        )),
    }
}

/// Output of `execute_fast_http1`: either an inline buffered body (pooled socket already
/// returned!) or a streaming `FastHttp1Stream` that returns the socket to the pool on EOF.
pub(crate) enum FastH1Body {
    Buffered(Bytes),
    Stream(Box<FastHttp1Stream>),
}

pub(crate) struct FastH1Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: FastH1Body,
}

#[inline]
fn status_has_no_body(method: &Method, status: StatusCode) -> bool {
    *method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status.is_informational()
}

/// Execute a single HTTP/1.1 upstream attempt directly on a pooled socket.
pub(crate) async fn execute_fast_http1_attempt(
    attempt: &FastHttp1Attempt<'_>,
    pool: &FastPoolHandle,
    host_in_flight: Option<HostInFlightGuard>,
    inner_deadline: Option<tokio::time::Instant>,
) -> Result<FastH1Response, (StatusCode, String, bool)> {
    // Result Err third bool = `is_backend_fault` (false when local max_body_bytes exceeded)
    let fut = execute_fast_http1_inner(attempt, pool, host_in_flight, inner_deadline);

    if let Some(attempt_deadline) = inner_deadline {
        match tokio::time::timeout_at(attempt_deadline, fut).await {
            Ok(res) => res,
            Err(_) => Err((
                StatusCode::GATEWAY_TIMEOUT,
                "upstream request timed out".into(),
                true,
            )),
        }
    } else {
        fut.await
    }
}

async fn execute_fast_http1_inner(
    attempt: &FastHttp1Attempt<'_>,
    pool: &FastPoolHandle,
    host_in_flight: Option<HostInFlightGuard>,
    deadline: Option<tokio::time::Instant>,
) -> Result<FastH1Response, (StatusCode, String, bool)> {
    // Allow at most 1 transparent reconnect on stale keep-alive sockets for idempotent methods.
    // Non-idempotent methods (POST/PATCH) probe pooled sockets for EOF before writing and never
    // silently re-send after `write_all` succeeds.
    let is_idempotent = attempt.method.is_idempotent();
    let mut allow_stale_retry = is_idempotent;
    let mut is_retry = false;

    let (mut conn, mut head) = loop {
        // Probe idle/dirty sockets (FIN, idle 408, or unsolicited trailing bytes) before writing:
        // - On a stale-socket retry (`is_retry`), bypass the pool and dial a fresh connection so
        //   multiple dead pooled sockets (e.g. rolling deploy) cannot cause a deterministic 502.
        // - Always probe non-idempotent requests (cannot safely retry after write).
        // - For idempotent requests, probe any socket idle >= 20ms while letting hot LIFO sockets
        //   reused under active load (< 20ms) skip the extra `read(2)` syscall (clean EOFs or
        //   corrupt stray bytes still transparently reconnect via `allow_stale_retry`).
        const IDEMPOTENT_IDLE_PROBE_THRESHOLD: Duration = Duration::from_millis(20);
        let popped = if is_retry {
            None
        } else {
            let mut healthy = None;
            while let Some((candidate, idle)) = pool.pop(attempt.authority) {
                if is_idempotent && idle < IDEMPOTENT_IDLE_PROBE_THRESHOLD {
                    healthy = Some(candidate);
                    break;
                }
                let mut probe = [0u8; 1];
                match candidate.stream.try_read(&mut probe) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        healthy = Some(candidate);
                        break;
                    }
                    _ => {
                        // Peer sent FIN, unsolicited bytes, or error: drop and check next idle conn
                    }
                }
            }
            healthy
        };

        let (mut conn, reused) = match popped {
            Some(c) => (c, true),
            None => (
                connect_fresh(attempt.target_uri, &pool.cfg, deadline)
                    .await
                    .map_err(|(s, m)| (s, m, true))?,
                false,
            ),
        };

        let separate_body = serialize_request(&mut conn.write_buf, attempt);

        match write_request_with_timeout(
            &mut conn.stream,
            &conn.write_buf,
            separate_body,
            pool.cfg.write_timeout,
            deadline,
        )
        .await
        {
            Ok(()) => {}
            Err(WriteReqError::TimedOut) => {
                return Err((
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream request write timed out".into(),
                    true,
                ));
            }
            Err(WriteReqError::Io(e)) => {
                if reused && allow_stale_retry {
                    allow_stale_retry = false;
                    is_retry = true;
                    continue;
                }
                return Err((
                    StatusCode::BAD_GATEWAY,
                    format!("upstream write failed: {e}"),
                    true,
                ));
            }
        }

        // Read response headers (skipping up to 8 1xx interim responses)
        const MAX_INTERIM_1XX_RESPONSES: u8 = 8;
        conn.read_buf.clear();
        let mut stale_eof = false;
        let mut interim_1xx_count: u8 = 0;
        let head = loop {
            if !conn.read_buf.is_empty() {
                match try_parse_head(&conn.read_buf, attempt.preserve_content_length) {
                    Ok(Some((header_len, parsed))) => {
                        let _ = conn.read_buf.split_to(header_len);
                        if parsed.status.is_informational()
                            && parsed.status != StatusCode::SWITCHING_PROTOCOLS
                        {
                            // Upstream already acknowledged this request: never stale-retry after 1xx.
                            allow_stale_retry = false;
                            interim_1xx_count = interim_1xx_count.saturating_add(1);
                            if interim_1xx_count > MAX_INTERIM_1XX_RESPONSES {
                                return Err((
                                    StatusCode::BAD_GATEWAY,
                                    "upstream sent too many 1xx interim responses".into(),
                                    true,
                                ));
                            }
                            // Skip 100 Continue / 103 Early Hints and parse next response head
                            continue;
                        }
                        break parsed;
                    }
                    Ok(None) => {
                        if conn.read_buf.len() >= MAX_RESP_HEADER_BYTES {
                            return Err((
                                StatusCode::BAD_GATEWAY,
                                "upstream response headers exceeded 64 KiB".into(),
                                true,
                            ));
                        }
                    }
                    Err((s, m, is_deterministic_framing)) => {
                        // Do not stale-retry deterministic RFC 9112 smuggling/framing/validation errors.
                        if reused && allow_stale_retry && !is_deterministic_framing {
                            stale_eof = true;
                            break ParsedRespHead {
                                status: StatusCode::BAD_GATEWAY,
                                headers: HeaderMap::new(),
                                content_length: None,
                                is_chunked: false,
                                conn_close: true,
                            };
                        }
                        return Err((s, m, true));
                    }
                }
            }

            if conn.read_buf.capacity() - conn.read_buf.len() < 4096 {
                conn.read_buf.reserve(8192);
            }
            match conn.stream.read_buf(&mut conn.read_buf).await {
                Ok(0) => {
                    if conn.read_buf.is_empty() && reused && allow_stale_retry {
                        stale_eof = true;
                        break ParsedRespHead {
                            status: StatusCode::BAD_GATEWAY,
                            headers: HeaderMap::new(),
                            content_length: None,
                            is_chunked: false,
                            conn_close: true,
                        };
                    }
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        "upstream closed connection before sending response".into(),
                        true,
                    ));
                }
                Ok(_) => {}
                Err(e) => {
                    if conn.read_buf.is_empty() && reused && allow_stale_retry {
                        stale_eof = true;
                        break ParsedRespHead {
                            status: StatusCode::BAD_GATEWAY,
                            headers: HeaderMap::new(),
                            content_length: None,
                            is_chunked: false,
                            conn_close: true,
                        };
                    }
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        format!("upstream read failed: {e}"),
                        true,
                    ));
                }
            }
        };

        if stale_eof {
            allow_stale_retry = false;
            is_retry = true;
            continue;
        }
        break (conn, head);
    };

    // Never re-pool a connection after an HTTP 408 Request Timeout (RFC 9110 §15.5.9).
    if head.status == StatusCode::REQUEST_TIMEOUT {
        head.conn_close = true;
    }

    // Case 1: Responses with no body (HEAD, 204, 304, Content-Length: 0)
    if status_has_no_body(attempt.method, head.status) || head.content_length == Some(0) {
        if !head.conn_close && conn.read_buf.is_empty() {
            pool.push(attempt.authority, conn);
        }
        drop(host_in_flight);
        return Ok(FastH1Response {
            status: head.status,
            headers: head.headers,
            body: FastH1Body::Buffered(Bytes::new()),
        });
    }

    #[cfg(feature = "pangolin")]
    let compress_eligible = head.status != StatusCode::PARTIAL_CONTENT
        && head.status != StatusCode::RANGE_NOT_SATISFIABLE
        && attempt.header_ctx.endpoint.pangolin.is_some()
        && attempt
            .header_ctx
            .endpoint
            .compression
            .as_ref()
            .is_some_and(|c| c.enabled && c.could_compress_headers(&head.headers));
    #[cfg(not(feature = "pangolin"))]
    let compress_eligible = false;
    #[cfg(feature = "pangolin")]
    let auto_detect_eligible = attempt
        .header_ctx
        .endpoint
        .pangolin
        .as_ref()
        .is_some_and(|p| p.content_type_auto_detect == Some(true))
        && !head.headers.contains_key(http::header::CONTENT_TYPE);
    #[cfg(not(feature = "pangolin"))]
    let auto_detect_eligible = false;
    let inspect_buffer_eligible = compress_eligible || auto_detect_eligible;

    let is_long_lived_stream = crate::proxy::l7::is_grpc_content_type(&head.headers)
        || head
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                let t = ct.trim();
                t.len() >= 17 && t[..17].eq_ignore_ascii_case("text/event-stream")
            });
    let stream_idle_timeout = if is_long_lived_stream {
        None
    } else {
        Some(pool.cfg.idle_timeout.max(Duration::from_secs(60)))
    };

    // Case 2: Known Content-Length fitting inline fast path (<= 256 KiB) or buffering for cache/compression/autoDetect
    if let Some(cl) = head.content_length {
        if attempt.buffer_for_cache && cl > attempt.max_body_bytes {
            return Err((
                StatusCode::BAD_GATEWAY,
                "upstream response exceeded max_body_bytes".into(),
                false,
            ));
        }
        if attempt.buffer_for_cache
            || cl <= INLINE_BODY_MAX_BYTES
            || (inspect_buffer_eligible && cl <= attempt.max_body_bytes)
        {
            if conn.read_buf.len() < cl {
                // Cap initial pre-allocation to 64 KiB so slow/malicious upstreams advertising huge
                // Content-Length cannot force immediate multi-MiB heap allocation per request.
                conn.read_buf
                    .reserve((cl - conn.read_buf.len()).min(64 * 1024));
                while conn.read_buf.len() < cl {
                    let rem = cl - conn.read_buf.len();
                    if conn.read_buf.capacity() - conn.read_buf.len() < 4096 {
                        conn.read_buf.reserve(rem.clamp(4096, 64 * 1024));
                    }
                    match conn.stream.read_buf(&mut conn.read_buf).await {
                        Ok(0) => {
                            return Err((
                                StatusCode::BAD_GATEWAY,
                                "upstream closed connection prematurely".into(),
                                true,
                            ));
                        }
                        Ok(_) => {}
                        Err(e) => {
                            return Err((
                                StatusCode::BAD_GATEWAY,
                                format!("upstream body read failed: {e}"),
                                true,
                            ));
                        }
                    }
                }
            }
            let body = conn.read_buf.split_to(cl).freeze();
            if !head.conn_close && conn.read_buf.is_empty() {
                pool.push(attempt.authority, conn);
            }
            drop(host_in_flight);
            return Ok(FastH1Response {
                status: head.status,
                headers: head.headers,
                body: FastH1Body::Buffered(body),
            });
        }

        // Large Content-Length streaming (> 256 KiB, !buffer_for_cache)
        return Ok(FastH1Response {
            status: head.status,
            headers: head.headers,
            body: FastH1Body::Stream(Box::new(FastHttp1Stream {
                conn: Some(conn),
                authority: attempt.authority.into(),
                pool: pool.clone(),
                conn_close: head.conn_close,
                mode: StreamMode::Fixed { remaining: cl },
                prefix: [None, None],
                idle_timeout: stream_idle_timeout,
                idle_sleep: None,
                _host_in_flight: host_in_flight,
            })),
        });
    }

    // Case 3: Chunked response
    if head.is_chunked {
        if attempt.buffer_for_cache || inspect_buffer_eligible {
            match read_chunked_buffered_or_spill(&mut conn, attempt.max_body_bytes).await? {
                ChunkedBufferOutcome::Buffered(body) => {
                    if !head.conn_close && conn.read_buf.is_empty() {
                        pool.push(attempt.authority, conn);
                    }
                    drop(host_in_flight);
                    return Ok(FastH1Response {
                        status: head.status,
                        headers: head.headers,
                        body: FastH1Body::Buffered(body),
                    });
                }
                ChunkedBufferOutcome::Spilled {
                    prefix,
                    tail,
                    state,
                } => {
                    if attempt.buffer_for_cache {
                        return Err((
                            StatusCode::BAD_GATEWAY,
                            "upstream response exceeded max_body_bytes".into(),
                            false,
                        ));
                    }
                    #[cfg(feature = "pangolin")]
                    if auto_detect_eligible {
                        let sample = if !prefix.is_empty() {
                            &prefix[..]
                        } else {
                            &tail[..]
                        };
                        let sniffed = crate::proxy::l7::detect_basic_content_type(sample);
                        head.headers.insert(
                            http::header::CONTENT_TYPE,
                            HeaderValue::from_static(sniffed),
                        );
                    }
                    return Ok(FastH1Response {
                        status: head.status,
                        headers: head.headers,
                        body: FastH1Body::Stream(Box::new(FastHttp1Stream {
                            conn: Some(conn),
                            authority: attempt.authority.into(),
                            pool: pool.clone(),
                            conn_close: head.conn_close,
                            mode: StreamMode::Chunked(state),
                            prefix: [
                                (!prefix.is_empty()).then_some(prefix),
                                (!tail.is_empty()).then_some(tail),
                            ],
                            idle_timeout: stream_idle_timeout,
                            idle_sleep: None,
                            _host_in_flight: host_in_flight,
                        })),
                    });
                }
            }
        }

        return Ok(FastH1Response {
            status: head.status,
            headers: head.headers,
            body: FastH1Body::Stream(Box::new(FastHttp1Stream {
                conn: Some(conn),
                authority: attempt.authority.into(),
                pool: pool.clone(),
                conn_close: head.conn_close,
                mode: StreamMode::Chunked(ChunkState::SizeLine),
                prefix: [None, None],
                idle_timeout: stream_idle_timeout,
                idle_sleep: None,
                _host_in_flight: host_in_flight,
            })),
        });
    }

    // Case 4: Close-delimited response (no Content-Length and not chunked)
    if attempt.buffer_for_cache || inspect_buffer_eligible {
        let mut out = BytesMut::new();
        let mut spilled_tail: Option<Bytes> = None;
        if !conn.read_buf.is_empty() {
            if conn.read_buf.len() > attempt.max_body_bytes {
                if attempt.buffer_for_cache {
                    return Err((
                        StatusCode::BAD_GATEWAY,
                        "upstream response exceeded max_body_bytes".into(),
                        false,
                    ));
                }
                spilled_tail = Some(conn.read_buf.split().freeze());
            } else {
                out.extend_from_slice(&conn.read_buf);
                conn.read_buf.clear();
            }
        }
        if spilled_tail.is_none() {
            loop {
                if conn.read_buf.capacity() - conn.read_buf.len() < 4096 {
                    conn.read_buf.reserve(8192);
                }
                match conn.stream.read_buf(&mut conn.read_buf).await {
                    Ok(0) => break,
                    Ok(_) => {
                        if out.len().saturating_add(conn.read_buf.len()) > attempt.max_body_bytes {
                            if attempt.buffer_for_cache {
                                return Err((
                                    StatusCode::BAD_GATEWAY,
                                    "upstream response exceeded max_body_bytes".into(),
                                    false,
                                ));
                            }
                            spilled_tail = Some(conn.read_buf.split().freeze());
                            break;
                        }
                        out.extend_from_slice(&conn.read_buf);
                        conn.read_buf.clear();
                    }
                    Err(e) => {
                        return Err((
                            StatusCode::BAD_GATEWAY,
                            format!("upstream body read failed: {e}"),
                            true,
                        ));
                    }
                }
            }
        }
        if let Some(tail) = spilled_tail {
            let prefix = out.freeze();
            #[cfg(feature = "pangolin")]
            if auto_detect_eligible {
                let sample = if !prefix.is_empty() {
                    &prefix[..]
                } else {
                    &tail[..]
                };
                let sniffed = crate::proxy::l7::detect_basic_content_type(sample);
                head.headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static(sniffed),
                );
            }
            return Ok(FastH1Response {
                status: head.status,
                headers: head.headers,
                body: FastH1Body::Stream(Box::new(FastHttp1Stream {
                    conn: Some(conn),
                    authority: attempt.authority.into(),
                    pool: pool.clone(),
                    conn_close: true,
                    mode: StreamMode::UntilEof,
                    prefix: [
                        (!prefix.is_empty()).then_some(prefix),
                        (!tail.is_empty()).then_some(tail),
                    ],
                    idle_timeout: stream_idle_timeout,
                    idle_sleep: None,
                    _host_in_flight: host_in_flight,
                })),
            });
        }
        drop(host_in_flight);
        return Ok(FastH1Response {
            status: head.status,
            headers: head.headers,
            body: FastH1Body::Buffered(out.freeze()),
        });
    }

    Ok(FastH1Response {
        status: head.status,
        headers: head.headers,
        body: FastH1Body::Stream(Box::new(FastHttp1Stream {
            conn: Some(conn),
            authority: attempt.authority.into(),
            pool: pool.clone(),
            conn_close: true,
            mode: StreamMode::UntilEof,
            prefix: [None, None],
            idle_timeout: stream_idle_timeout,
            idle_sleep: None,
            _host_in_flight: host_in_flight,
        })),
    })
}

#[derive(Debug)]
enum ChunkState {
    SizeLine,
    Data { remaining: usize },
    DataCrlf,
    Trailers,
    Done,
}

enum ChunkStep {
    Data(Bytes),
    Eof(Option<HeaderMap>),
    NeedMore,
    Err(&'static str),
}

fn step_chunked(buf: &mut BytesMut, state: &mut ChunkState) -> ChunkStep {
    loop {
        match state {
            ChunkState::SizeLine => {
                let Some(pos) = crate::util::find_crlf(buf) else {
                    if buf.len() > 4096 {
                        return ChunkStep::Err("chunk size line too long");
                    }
                    return ChunkStep::NeedMore;
                };
                if pos > 4096 {
                    return ChunkStep::Err("chunk size line too long");
                }
                let line = buf.split_to(pos + 2);
                let line_bytes = &line[..pos];
                // RFC 9112 §7.1: reject bare CR/LF and other control characters anywhere in chunk-size / chunk-ext.
                if line_bytes
                    .iter()
                    .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
                {
                    return ChunkStep::Err("invalid control byte in chunk size line");
                }
                let size_part = match line_bytes.iter().position(|&b| b == b';') {
                    Some(semi) => &line_bytes[..semi],
                    None => line_bytes,
                };
                // Only optional trailing BWS (SP/HTAB) before `;` is permitted; reject leading whitespace.
                let mut trimmed = size_part;
                while let Some(&last) = trimmed.last() {
                    if last == b' ' || last == b'\t' {
                        trimmed = &trimmed[..trimmed.len() - 1];
                    } else {
                        break;
                    }
                }
                if trimmed.is_empty() || !trimmed.iter().all(|b| b.is_ascii_hexdigit()) {
                    return ChunkStep::Err("invalid hex chunk size");
                }
                let size_str = std::str::from_utf8(trimmed).unwrap_or("");
                let Ok(size) = usize::from_str_radix(size_str, 16) else {
                    return ChunkStep::Err("invalid hex chunk size");
                };
                if size == 0 {
                    *state = ChunkState::Trailers;
                } else {
                    *state = ChunkState::Data { remaining: size };
                }
            }
            ChunkState::Data { remaining } => {
                if buf.is_empty() {
                    return ChunkStep::NeedMore;
                }
                let take = (*remaining).min(buf.len());
                let chunk = buf.split_to(take).freeze();
                *remaining -= take;
                if *remaining == 0 {
                    *state = ChunkState::DataCrlf;
                }
                return ChunkStep::Data(chunk);
            }
            ChunkState::DataCrlf => {
                if buf.len() < 2 {
                    return ChunkStep::NeedMore;
                }
                if &buf[..2] != b"\r\n" {
                    return ChunkStep::Err("missing CRLF after chunk data");
                }
                let _ = buf.split_to(2);
                *state = ChunkState::SizeLine;
            }
            ChunkState::Trailers => {
                // Empty trailer section: immediate `\r\n`
                if buf.len() < 2 {
                    return ChunkStep::NeedMore;
                }
                if &buf[..2] == b"\r\n" {
                    let _ = buf.split_to(2);
                    *state = ChunkState::Done;
                    return ChunkStep::Eof(None);
                }
                // Non-empty trailers end with `\r\n\r\n`
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    if buf.len() > MAX_RESP_HEADER_BYTES {
                        return ChunkStep::Err("chunk trailers exceeded limit");
                    }
                    return ChunkStep::NeedMore;
                };
                if end + 4 > MAX_RESP_HEADER_BYTES {
                    return ChunkStep::Err("chunk trailers exceeded limit");
                }
                let raw = buf.split_to(end + 4);
                let trailers = match parse_chunk_trailers(&raw) {
                    Ok(t) => t,
                    Err(msg) => return ChunkStep::Err(msg),
                };
                *state = ChunkState::Done;
                return ChunkStep::Eof(trailers);
            }
            ChunkState::Done => return ChunkStep::Eof(None),
        }
    }
}

#[inline]
fn is_framing_or_hop_header(lower: &[u8]) -> bool {
    matches!(
        lower,
        b"content-length"
            | b"transfer-encoding"
            | b"connection"
            | b"keep-alive"
            | b"upgrade"
            | b"te"
            | b"trailers"
            | b"proxy-connection"
            | b"proxy-authenticate"
            | b"proxy-authorization"
    )
}

#[inline]
fn is_forbidden_trailer_header(lower: &[u8]) -> bool {
    is_framing_or_hop_header(lower)
        || matches!(lower, b"host" | b"trailer")
        || lower.starts_with(b"proxy-")
}

fn parse_chunk_trailers(raw: &[u8]) -> Result<Option<HeaderMap>, &'static str> {
    let mut stack_hdrs = [httparse::EMPTY_HEADER; 32];
    match httparse::parse_headers(raw, &mut stack_hdrs) {
        Ok(httparse::Status::Complete((consumed, parsed))) if consumed == raw.len() => {
            build_filtered_trailers(parsed)
        }
        Err(httparse::Error::TooManyHeaders) => {
            let mut heap_hdrs = vec![httparse::EMPTY_HEADER; 128];
            match httparse::parse_headers(raw, &mut heap_hdrs) {
                Ok(httparse::Status::Complete((consumed, parsed))) if consumed == raw.len() => {
                    build_filtered_trailers(parsed)
                }
                _ => Err("malformed or oversized chunk trailers"),
            }
        }
        _ => Err("malformed chunk trailers"),
    }
}

fn build_filtered_trailers(
    parsed: &[httparse::Header<'_>],
) -> Result<Option<HeaderMap>, &'static str> {
    if parsed.is_empty() {
        return Ok(None);
    }
    let mut map = HeaderMap::with_capacity(parsed.len());
    for h in parsed {
        let n =
            HeaderName::from_bytes(h.name.as_bytes()).map_err(|_| "invalid chunk trailer name")?;
        let v = HeaderValue::from_bytes(h.value).map_err(|_| "invalid chunk trailer value")?;
        if is_forbidden_trailer_header(n.as_str().as_bytes()) {
            continue;
        }
        map.try_append(n, v)
            .map_err(|_| "too many chunk trailers")?;
    }
    if map.is_empty() {
        Ok(None)
    } else {
        Ok(Some(map))
    }
}

enum StreamMode {
    Fixed { remaining: usize },
    Chunked(ChunkState),
    UntilEof,
    Done,
}

enum ChunkedBufferOutcome {
    Buffered(Bytes),
    Spilled {
        prefix: Bytes,
        tail: Bytes,
        state: ChunkState,
    },
}

/// Decode a chunked HTTP/1.1 response body into a single buffer up to `max_bytes`.
/// When the body exceeds `max_bytes` (for optional inspection like compression or
/// `contentType.autoDetect` when caching is off), gracefully spills to streaming with the
/// already-decoded prefix and spilling chunk kept separate (avoiding a ~2x `BytesMut`
/// reallocation on spill).
async fn read_chunked_buffered_or_spill(
    conn: &mut PooledH1Conn,
    max_bytes: usize,
) -> Result<ChunkedBufferOutcome, (StatusCode, String, bool)> {
    let mut out = BytesMut::new();
    let mut state = ChunkState::SizeLine;
    loop {
        match step_chunked(&mut conn.read_buf, &mut state) {
            ChunkStep::Data(chunk) => {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Ok(ChunkedBufferOutcome::Spilled {
                        prefix: out.freeze(),
                        tail: chunk,
                        state,
                    });
                }
                out.extend_from_slice(&chunk);
            }
            ChunkStep::Eof(_) => return Ok(ChunkedBufferOutcome::Buffered(out.freeze())),
            ChunkStep::NeedMore => {
                if conn.read_buf.capacity() - conn.read_buf.len() < 4096 {
                    conn.read_buf.reserve(8192);
                }
                match conn.stream.read_buf(&mut conn.read_buf).await {
                    Ok(0) => {
                        return Err((
                            StatusCode::BAD_GATEWAY,
                            "upstream closed connection mid-chunk".into(),
                            true,
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        return Err((
                            StatusCode::BAD_GATEWAY,
                            format!("upstream chunked read failed: {e}"),
                            true,
                        ));
                    }
                }
            }
            ChunkStep::Err(msg) => {
                return Err((StatusCode::BAD_GATEWAY, msg.into(), true));
            }
        }
    }
}

/// Zero-spawn streaming response body backed directly by a `PooledH1Conn`.
/// Returns the socket to the thread-local pool cleanly upon reaching EOF.
pub struct FastHttp1Stream {
    conn: Option<PooledH1Conn>,
    authority: Box<str>,
    pool: FastPoolHandle,
    conn_close: bool,
    mode: StreamMode,
    prefix: [Option<Bytes>; 2],
    idle_timeout: Option<Duration>,
    idle_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    _host_in_flight: Option<HostInFlightGuard>,
}

impl FastHttp1Stream {
    fn finish_and_recycle(&mut self) {
        self.mode = StreamMode::Done;
        self.idle_sleep = None;
        if let Some(conn) = self.conn.take() {
            if !self.conn_close && conn.read_buf.is_empty() {
                self.pool.push(&self.authority, conn);
            }
        }
        self._host_in_flight = None;
    }

    fn finish_with_error(&mut self) {
        self.conn = None;
        self.mode = StreamMode::Done;
        self.idle_sleep = None;
        self._host_in_flight = None;
    }

    fn poll_read_more(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let Some(conn) = self.conn.as_mut() else {
            return Poll::Ready(Ok(0));
        };
        if conn.read_buf.capacity() - conn.read_buf.len() < 4096 {
            conn.read_buf.reserve(8192);
        }
        let spare = conn.read_buf.spare_capacity_mut();
        let max_len = spare.len().min(16384);
        let mut rbuf = ReadBuf::uninit(&mut spare[..max_len]);
        match Pin::new(&mut conn.stream).poll_read(cx, &mut rbuf) {
            Poll::Pending => {
                // Lazily arm the upstream idle timer ONLY when the socket actually returns Pending
                // (zero timer-wheel / `clock_gettime` cost on ready/buffered responses).
                if let Some(dur) = self.idle_timeout {
                    let sleep = self.idle_sleep.get_or_insert_with(|| {
                        Box::pin(tokio::time::sleep_until(
                            crate::proxy::l7::upstream::deadline_after(
                                tokio::time::Instant::now(),
                                dur,
                            ),
                        ))
                    });
                    if std::future::Future::poll(sleep.as_mut(), cx).is_ready() {
                        self.idle_sleep = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "upstream response body read idle timeout",
                        )));
                    }
                }
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                self.idle_sleep = None;
                let n = rbuf.filled().len();
                // SAFETY: `poll_read` initialized `n` bytes of `spare`.
                unsafe {
                    let new_len = conn.read_buf.len() + n;
                    conn.read_buf.set_len(new_len);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                self.idle_sleep = None;
                Poll::Ready(Err(e))
            }
        }
    }
}

impl Body for FastHttp1Stream {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(prefix) = this.prefix[0].take().or_else(|| this.prefix[1].take()) {
            return Poll::Ready(Some(Ok(Frame::data(prefix))));
        }
        loop {
            match &mut this.mode {
                StreamMode::Done => return Poll::Ready(None),
                StreamMode::Fixed { remaining } => {
                    if *remaining == 0 {
                        this.finish_and_recycle();
                        return Poll::Ready(None);
                    }
                    if let Some(conn) = this.conn.as_mut() {
                        if !conn.read_buf.is_empty() {
                            let take = (*remaining).min(conn.read_buf.len());
                            let data = conn.read_buf.split_to(take).freeze();
                            *remaining -= take;
                            if *remaining == 0 {
                                this.finish_and_recycle();
                            }
                            return Poll::Ready(Some(Ok(Frame::data(data))));
                        }
                    }
                    match this.poll_read_more(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => {
                            this.finish_with_error();
                            return Poll::Ready(Some(Err(ProxyBodyError::Io(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "upstream closed before content-length",
                            )))));
                        }
                        Poll::Ready(Ok(_)) => continue,
                        Poll::Ready(Err(e)) => {
                            this.finish_with_error();
                            return Poll::Ready(Some(Err(ProxyBodyError::Io(e))));
                        }
                    }
                }
                StreamMode::Chunked(cstate) => {
                    let step = match this.conn.as_mut() {
                        Some(conn) => step_chunked(&mut conn.read_buf, cstate),
                        None => ChunkStep::Eof(None),
                    };
                    match step {
                        ChunkStep::Data(data) => {
                            return Poll::Ready(Some(Ok(Frame::data(data))));
                        }
                        ChunkStep::Eof(trailers) => {
                            this.finish_and_recycle();
                            if let Some(t) = trailers {
                                return Poll::Ready(Some(Ok(Frame::trailers(t))));
                            }
                            return Poll::Ready(None);
                        }
                        ChunkStep::NeedMore => match this.poll_read_more(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(0)) => {
                                this.finish_with_error();
                                return Poll::Ready(Some(Err(ProxyBodyError::Io(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "upstream closed mid-chunk",
                                )))));
                            }
                            Poll::Ready(Ok(_)) => continue,
                            Poll::Ready(Err(e)) => {
                                this.finish_with_error();
                                return Poll::Ready(Some(Err(ProxyBodyError::Io(e))));
                            }
                        },
                        ChunkStep::Err(msg) => {
                            this.finish_with_error();
                            return Poll::Ready(Some(Err(ProxyBodyError::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                msg,
                            )))));
                        }
                    }
                }
                StreamMode::UntilEof => {
                    if let Some(conn) = this.conn.as_mut() {
                        if !conn.read_buf.is_empty() {
                            let data = conn.read_buf.split().freeze();
                            return Poll::Ready(Some(Ok(Frame::data(data))));
                        }
                    }
                    match this.poll_read_more(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => {
                            this.finish_and_recycle();
                            return Poll::Ready(None);
                        }
                        Poll::Ready(Ok(_)) => continue,
                        Poll::Ready(Err(e)) => {
                            this.finish_with_error();
                            return Poll::Ready(Some(Err(ProxyBodyError::Io(e))));
                        }
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.prefix[0].is_none()
            && self.prefix[1].is_none()
            && matches!(self.mode, StreamMode::Done)
    }

    fn size_hint(&self) -> SizeHint {
        let prefix_len: u64 = self.prefix.iter().flatten().map(|b| b.len() as u64).sum();
        match self.mode {
            StreamMode::Done => SizeHint::with_exact(prefix_len),
            StreamMode::Fixed { remaining } => {
                SizeHint::with_exact(prefix_len.saturating_add(remaining as u64))
            }
            StreamMode::Chunked(_) | StreamMode::UntilEof => SizeHint::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::compiled::CompiledGateway;
    use crate::config::GatewayConfig;
    use crate::metrics::Metrics;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn resolve_connect_target_handles_ipv6_ipv4_and_hostnames() {
        let u1: Uri = "http://[::1]/ping".parse().unwrap();
        assert_eq!(resolve_connect_target(&u1).unwrap(), ("::1", 80));

        let u2: Uri = "http://[::1]:8080/ping".parse().unwrap();
        assert_eq!(resolve_connect_target(&u2).unwrap(), ("::1", 8080));

        let u3: Uri = "http://127.0.0.1:9001/v1".parse().unwrap();
        assert_eq!(resolve_connect_target(&u3).unwrap(), ("127.0.0.1", 9001));

        let u4: Uri = "http://backend.internal/health".parse().unwrap();
        assert_eq!(
            resolve_connect_target(&u4).unwrap(),
            ("backend.internal", 80)
        );
    }

    #[test]
    fn parse_response_head_enforces_rfc9112_framing() {
        // Unsupported Transfer-Encoding must fail with 502
        let raw_gzip = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 4\r\n\r\n";
        let err = try_parse_head(raw_gzip, false).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);

        // Non-final chunked Transfer-Encoding must fail with 502
        let raw_nonfinal = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n";
        let err = try_parse_head(raw_nonfinal, false).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);

        // Duplicate chunked Transfer-Encoding must fail with 502
        let raw_dup = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n";
        let err = try_parse_head(raw_dup, false).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);

        // Empty Transfer-Encoding must fail with 502
        let raw_empty_te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding:   \r\n\r\n";
        let err = try_parse_head(raw_empty_te, false).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);

        // Signed Content-Length (+5) must fail with 502
        let raw_plus_cl = b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n";
        let err = try_parse_head(raw_plus_cl, false).unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);

        // Both Transfer-Encoding: chunked and Content-Length -> chunked wins and conn_close = true
        let raw_both =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n";
        let (_, head) = try_parse_head(raw_both, false).unwrap().unwrap();
        assert!(head.is_chunked);
        assert_eq!(head.content_length, None);
        assert!(head.conn_close);

        // Unsolicited 101 Switching Protocols on non-upgrade fast_http1 path must fail closed with 502
        let raw_101 = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        let err_101 = try_parse_head(raw_101, false).unwrap_err();
        assert_eq!(err_101.0, StatusCode::BAD_GATEWAY);

        // Signed hex chunk size (+5) must be rejected per RFC 9112 §7.1.1
        let mut bad_chunk = BytesMut::from(&b"+5\r\nhello\r\n0\r\n\r\n"[..]);
        let mut st = ChunkState::SizeLine;
        assert!(matches!(
            step_chunked(&mut bad_chunk, &mut st),
            ChunkStep::Err(_)
        ));

        // Valid hex chunk size succeeds
        let mut ok_chunk = BytesMut::from(&b"5\r\nhello\r\n0\r\n\r\n"[..]);
        let mut st_ok = ChunkState::SizeLine;
        match step_chunked(&mut ok_chunk, &mut st_ok) {
            ChunkStep::Data(b) => assert_eq!(&b[..], b"hello"),
            _ => panic!("expected chunk data"),
        }
        assert!(matches!(
            step_chunked(&mut ok_chunk, &mut st_ok),
            ChunkStep::Eof(None)
        ));
    }

    #[tokio::test]
    async fn non_idempotent_post_probes_stale_socket_and_does_not_duplicate_on_post_write_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_count = Arc::new(AtomicUsize::new(0));
        let post_count_srv = Arc::clone(&post_count);

        // Mock upstream:
        // Conn 1: answers GET /warm with 200 OK (keep-alive), then reads POST /crash and closes WITHOUT replying.
        // Conn 2: answers POST /ok with 200 OK.
        let srv = tokio::spawn(async move {
            // Connection 1
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s1.read(&mut buf).await.unwrap();
            assert!(n > 0);
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();

            // Wait for POST on reused connection, count it, and abruptly close without response
            let n2 = s1.read(&mut buf).await.unwrap();
            if n2 > 0 {
                post_count_srv.fetch_add(1, Ordering::SeqCst);
            }
            drop(s1);

            // Connection 2: if client sends another POST, answer 200 OK and count it
            if let Ok(Ok((mut s2, _))) =
                tokio::time::timeout(Duration::from_secs(1), listener.accept()).await
            {
                let n3 = s2.read(&mut buf).await.unwrap();
                if n3 > 0 {
                    post_count_srv.fetch_add(1, Ordering::SeqCst);
                }
                s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
        });

        let yaml = format!(
            r#"
name: test-fast-h1
endpoints:
  - path: /api
    method: ANY
    output_encoding: no-op
    backends:
      - hosts: ["http://{addr}"]
        url_pattern: "/api"
"#
        );
        let cfg: GatewayConfig = serde_saphyr::from_str(&yaml).unwrap();
        let metrics = Metrics::new();
        let compiled = CompiledGateway::compile(&cfg, &metrics).unwrap();
        let ep = &compiled.endpoints[0];
        let be = &ep.backends[0];

        let pool = FastPoolHandle::new(FastPoolConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            max_idle_per_host: 4,
            tcp_nodelay: true,
            tcp_keepalive: None,
        });
        let authority = addr.to_string();
        let uri: Uri = format!("http://{addr}/api").parse().unwrap();
        let empty_hdrs = HeaderMap::new();
        let ctx = UpstreamHeaderCtx {
            req_headers: &empty_hdrs,
            req_authority: None,
            endpoint: ep,
            backend: be,
            forwarding_headers: &[],
            propagated_headers: &[],
            claim_headers: &[],
            conn_nominated: &[],
            has_body: false,
            forward_ws_headers: false,
            emit_h1_upgrade: false,
        };
        let dl = tokio::time::Instant::now() + Duration::from_secs(2);

        // 1. Warm pool with GET
        let resp = execute_fast_http1_attempt(
            &FastHttp1Attempt {
                authority: &authority,
                method: &Method::GET,
                target_uri: &uri,
                header_ctx: &ctx,
                req_body: None,
                trace_headers: None,
                buffer_for_cache: false,
                preserve_content_length: false,
                strip_accept_encoding: false,
                max_body_bytes: 1024 * 1024,
            },
            &pool,
            None,
            Some(dl),
        )
        .await
        .unwrap();
        assert_eq!(resp.status, StatusCode::OK);

        // 2. Send POST on reused socket; upstream receives it and closes without response ->
        // must return 502 and must NOT retry/duplicate the POST!
        let body = Bytes::from_static(b"payload");
        let ctx_post = UpstreamHeaderCtx {
            has_body: true,
            ..ctx
        };
        let err = execute_fast_http1_attempt(
            &FastHttp1Attempt {
                authority: &authority,
                method: &Method::POST,
                target_uri: &uri,
                header_ctx: &ctx_post,
                req_body: Some(&body),
                trace_headers: None,
                buffer_for_cache: false,
                preserve_content_length: false,
                strip_accept_encoding: false,
                max_body_bytes: 1024 * 1024,
            },
            &pool,
            None,
            Some(dl),
        )
        .await
        .err()
        .expect("POST after upstream crash must return 502");
        assert_eq!(err.0, StatusCode::BAD_GATEWAY);

        // Upstream must have seen exactly 1 POST (no silent duplicate retry)
        assert_eq!(post_count.load(Ordering::SeqCst), 1);
        srv.abort();
    }

    #[tokio::test]
    async fn fast_h1_pool_evicts_expired_and_lru_hosts_at_capacity() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                conns.push(s);
            }
        });

        let mut pool = FastH1Pool::new();
        let long_ttl = Duration::from_secs(60);

        // Fill pool to MAX_POOLED_HOSTS with distinct authorities.
        for i in 0..MAX_POOLED_HOSTS {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            pool.push(
                &format!("10.0.{}.{}:80", i / 256, i % 256),
                PooledH1Conn::new(stream),
                4,
                long_ttl,
            );
            if i == 0 {
                // Backdate host-0 so it is guaranteed to be the oldest bucket for LRU eviction.
                if let Some(b) = pool.hosts.get_mut("10.0.0.0:80") {
                    b[0].idle_since = Instant::now() - Duration::from_secs(30);
                }
            }
        }
        assert_eq!(pool.hosts.len(), MAX_POOLED_HOSTS);

        // 1. Pushing a new host when all buckets are unexpired must evict the LRU host (10.0.0.0:80)
        //    and successfully pool the new authority instead of permanently dropping it.
        let s_new = tokio::net::TcpStream::connect(addr).await.unwrap();
        pool.push("10.99.0.1:80", PooledH1Conn::new(s_new), 4, long_ttl);
        assert_eq!(pool.hosts.len(), MAX_POOLED_HOSTS);
        assert!(
            pool.pop("10.99.0.1:80", long_ttl).is_some(),
            "new authority must be pooled via LRU host eviction"
        );
        assert!(
            pool.pop("10.0.0.0:80", long_ttl).is_none(),
            "oldest LRU host bucket must have been evicted"
        );

        // 2. Backdate all remaining buckets past idle_timeout; pushing a new authority must sweep
        //    all retired expired buckets immediately.
        let expired_ts = Instant::now() - Duration::from_secs(120);
        for bucket in pool.hosts.values_mut() {
            for c in bucket.iter_mut() {
                c.idle_since = expired_ts;
            }
        }
        let s_fresh = tokio::net::TcpStream::connect(addr).await.unwrap();
        pool.push("10.99.0.2:80", PooledH1Conn::new(s_fresh), 4, long_ttl);
        assert_eq!(
            pool.hosts.len(),
            1,
            "expired retired host buckets must be swept when hitting capacity"
        );
        assert!(pool.pop("10.99.0.2:80", long_ttl).is_some());

        // 3. Periodic sweep (`push_ops & 0x3ff == 0` with `hosts.len() > 1`) reclaims retired
        //    expired buckets even on small 2-host deployments.
        let s_retired = tokio::net::TcpStream::connect(addr).await.unwrap();
        pool.push("10.99.0.3:80", PooledH1Conn::new(s_retired), 4, long_ttl);
        pool.hosts.get_mut("10.99.0.3:80").unwrap()[0].idle_since =
            Instant::now() - Duration::from_secs(120);
        pool.push_ops = 1023;
        let s_active = tokio::net::TcpStream::connect(addr).await.unwrap();
        pool.push("10.99.0.4:80", PooledH1Conn::new(s_active), 4, long_ttl);
        assert_eq!(
            pool.hosts.len(),
            1,
            "periodic sweep must reclaim expired retired bucket in a 2-host pool"
        );
        assert!(pool.pop("10.99.0.4:80", long_ttl).is_some());

        accept_task.abort();
    }

    #[tokio::test]
    async fn large_request_body_uses_vectored_write_without_inflating_write_buf() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let large_payload: Vec<u8> = (0..(256 * 1024)).map(|i| b'a' + (i % 26) as u8).collect();
        let small_payload: Vec<u8> = (0..4096).map(|i| b'A' + (i % 26) as u8).collect();
        let expected_large = large_payload.clone();
        let expected_small = small_payload.clone();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut acc = Vec::new();
            let mut tmp = [0u8; 16384];
            for expected in [&expected_large, &expected_small] {
                let header_end = loop {
                    if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = s.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "unexpected EOF reading headers");
                    acc.extend_from_slice(&tmp[..n]);
                };
                let head_str = std::str::from_utf8(&acc[..header_end]).unwrap();
                let cl: usize = head_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().unwrap())
                    })
                    .expect("content-length header");
                assert_eq!(cl, expected.len());
                while acc.len() < header_end + cl {
                    let n = s.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "unexpected EOF reading body");
                    acc.extend_from_slice(&tmp[..n]);
                }
                assert_eq!(&acc[header_end..header_end + cl], expected.as_slice());
                acc.drain(..header_end + cl);
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
        });

        let yaml = format!(
            r#"
name: test-fast-h1-large-body
endpoints:
  - path: /upload
    method: ANY
    output_encoding: no-op
    backends:
      - hosts: ["http://{addr}"]
        url_pattern: "/upload"
"#
        );
        let cfg: GatewayConfig = serde_saphyr::from_str(&yaml).unwrap();
        let metrics = Metrics::new();
        let compiled = CompiledGateway::compile(&cfg, &metrics).unwrap();
        let ep = &compiled.endpoints[0];
        let be = &ep.backends[0];

        let pool = FastPoolHandle::new(FastPoolConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(5),
            max_idle_per_host: 1,
            tcp_nodelay: true,
            tcp_keepalive: None,
        });
        let authority = addr.to_string();
        let uri: Uri = format!("http://{addr}/upload").parse().unwrap();
        let empty_hdrs = HeaderMap::new();
        let ctx = UpstreamHeaderCtx {
            req_headers: &empty_hdrs,
            req_authority: None,
            endpoint: ep,
            backend: be,
            forwarding_headers: &[],
            propagated_headers: &[],
            claim_headers: &[],
            conn_nominated: &[],
            has_body: true,
            forward_ws_headers: false,
            emit_h1_upgrade: false,
        };
        let dl = tokio::time::Instant::now() + Duration::from_secs(5);

        let large_bytes = Bytes::from(large_payload);
        let resp1 = execute_fast_http1_attempt(
            &FastHttp1Attempt {
                authority: &authority,
                method: &Method::POST,
                target_uri: &uri,
                header_ctx: &ctx,
                req_body: Some(&large_bytes),
                trace_headers: None,
                buffer_for_cache: false,
                preserve_content_length: false,
                strip_accept_encoding: false,
                max_body_bytes: 1024 * 1024,
            },
            &pool,
            None,
            Some(dl),
        )
        .await
        .unwrap();
        assert_eq!(resp1.status, StatusCode::OK);

        // Verify the recycled pooled connection's `write_buf` stayed at initial capacity
        // (the 256 KiB payload was written directly via vectored I/O, never copied into `write_buf`).
        {
            let guard = pool.shared.lock();
            let bucket = guard
                .hosts
                .get(authority.as_str())
                .expect("connection recycled into pool");
            assert_eq!(bucket.len(), 1);
            assert!(
                bucket[0].write_buf.capacity() <= INITIAL_WRITE_CAP,
                "large body should not inflate write_buf (got capacity {})",
                bucket[0].write_buf.capacity()
            );
        }

        // Small body (<= 16 KiB) still succeeds cleanly on the reused keep-alive socket.
        let small_bytes = Bytes::from(small_payload);
        let resp2 = execute_fast_http1_attempt(
            &FastHttp1Attempt {
                authority: &authority,
                method: &Method::POST,
                target_uri: &uri,
                header_ctx: &ctx,
                req_body: Some(&small_bytes),
                trace_headers: None,
                buffer_for_cache: false,
                preserve_content_length: false,
                strip_accept_encoding: false,
                max_body_bytes: 1024 * 1024,
            },
            &pool,
            None,
            Some(dl),
        )
        .await
        .unwrap();
        assert_eq!(resp2.status, StatusCode::OK);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_upstream_write_times_out_within_write_timeout_before_endpoint_deadline() {
        // Bind a listening socket with a tiny SO_RCVBUF before listen() so SYN-ACK advertises
        // a small TCP receive window and the peer never drains it, deterministically filling
        // the client's send buffer to trigger WouldBlock.
        let raw_sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        raw_sock.set_reuse_address(true).unwrap();
        raw_sock.set_recv_buffer_size(4096).unwrap();
        raw_sock
            .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .unwrap();
        raw_sock.listen(16).unwrap();
        raw_sock.set_nonblocking(true).unwrap();
        let std_listener: std::net::TcpListener = raw_sock.into();
        let listener = TcpListener::from_std(std_listener).unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            // Intentionally never read so TCP flow control stalls the writer.
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(sock);
        });

        let yaml = format!(
            r#"
name: test-fast-h1-write-stall
endpoints:
  - path: /stall
    method: ANY
    output_encoding: no-op
    backends:
      - hosts: ["http://{addr}"]
        url_pattern: "/stall"
"#
        );
        let cfg: GatewayConfig = serde_saphyr::from_str(&yaml).unwrap();
        let metrics = Metrics::new();
        let compiled = CompiledGateway::compile(&cfg, &metrics).unwrap();
        let ep = &compiled.endpoints[0];
        let be = &ep.backends[0];

        let pool = FastPoolHandle::new(FastPoolConfig {
            connect_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_millis(200),
            max_idle_per_host: 1,
            tcp_nodelay: true,
            tcp_keepalive: None,
        });
        let authority = addr.to_string();
        let uri: Uri = format!("http://{addr}/stall").parse().unwrap();
        let empty_hdrs = HeaderMap::new();
        let ctx = UpstreamHeaderCtx {
            req_headers: &empty_hdrs,
            req_authority: None,
            endpoint: ep,
            backend: be,
            forwarding_headers: &[],
            propagated_headers: &[],
            claim_headers: &[],
            conn_nominated: &[],
            has_body: true,
            forward_ws_headers: false,
            emit_h1_upgrade: false,
        };
        // Long overall endpoint deadline (30s) proves the 200ms per-write stall timer fires first.
        let dl = tokio::time::Instant::now() + Duration::from_secs(30);
        let huge_body = Bytes::from(vec![b'x'; 8 * 1024 * 1024]);
        let started = Instant::now();
        let err = execute_fast_http1_attempt(
            &FastHttp1Attempt {
                authority: &authority,
                method: &Method::POST,
                target_uri: &uri,
                header_ctx: &ctx,
                req_body: Some(&huge_body),
                trace_headers: None,
                buffer_for_cache: false,
                preserve_content_length: false,
                strip_accept_encoding: false,
                max_body_bytes: 1024 * 1024,
            },
            &pool,
            None,
            Some(dl),
        )
        .await
        .err()
        .expect("stalled upstream write must time out");

        assert_eq!(err.0, StatusCode::GATEWAY_TIMEOUT);
        assert!(
            err.1.contains("write timed out"),
            "unexpected timeout message: {}",
            err.1
        );
        assert!(
            err.2,
            "upstream write stall must be counted as backend fault"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "expected write_timeout (~200ms) instead of 30s endpoint deadline, elapsed={:?}",
            started.elapsed()
        );
        srv.abort();
    }
}
