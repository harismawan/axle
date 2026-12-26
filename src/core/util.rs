//! Shared low-level utilities used across gateway, TLS, ACME, and middleware modules.

use crate::core::storage::{self, Progress};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 64-byte cache-line-aligned wrapper preventing false sharing across hot atomics and sharded locks.
#[repr(align(64))]
pub(crate) struct CachePadded<T>(pub(crate) T);

/// Scrub secret bytes in memory using volatile writes via `zeroize`.
#[inline]
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    #[cfg(test)]
    CLEARED_BYTES.set(CLEARED_BYTES.get() + buf.len());
    zeroize::Zeroize::zeroize(buf);
}

#[cfg(test)]
thread_local! {
    /// Bytes scrubbed on this thread by [`zeroize_bytes`].
    pub(crate) static CLEARED_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Drop guard that scrubs secret bytes in memory using volatile writes.
#[derive(Default)]
pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Append, and scrub the bytes that were there if they move to a larger allocation.
    #[cfg(feature = "k8s")]
    pub(crate) fn extend(&mut self, bytes: &[u8]) {
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let mut larger = Vec::with_capacity(needed.max(self.0.capacity() * 2));
            larger.extend_from_slice(&self.0);
            zeroize_bytes(&mut self.0);
            self.0 = larger;
        }
        self.0.extend_from_slice(bytes);
    }

    /// Decode standard base64. What was decoded of invalid text is cleared as well.
    #[cfg(feature = "k8s")]
    pub(crate) fn from_base64(encoded: &str) -> Option<Self> {
        use base64::Engine as _;
        let mut bytes = Self(vec![0; base64::decoded_len_estimate(encoded.len())]);
        let engine = base64::engine::general_purpose::STANDARD;
        let len = engine.decode_slice(encoded, &mut bytes.0).ok()?;
        bytes.0.truncate(len);
        Some(bytes)
    }
}

impl std::ops::Deref for ZeroizingBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for ZeroizingBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Return safe `serde_saphyr` YAML options (no secret-leaking source snippets, YAML 1.2 booleans).
pub(crate) fn safe_yaml_options() -> serde_saphyr::Options {
    let mut opts = serde_saphyr::Options::default();
    opts.with_snippet = false;
    opts.strict_booleans = true;
    opts
}

/// Open and read a regular file up to `max_bytes` using `O_NONBLOCK` on Unix (preventing hangs
/// on FIFOs or device nodes like `/dev/zero`). When `follow_symlinks` is `false`, `O_NOFOLLOW`
/// is also set on Unix so symlink targets are rejected immediately.
///
/// Fails if the storage does not answer, see [`storage::with_timeout`].
pub(crate) fn read_bounded_regular_file(
    path: &Path,
    label: &str,
    max_bytes: u64,
    follow_symlinks: bool,
) -> io::Result<Vec<u8>> {
    let (owned_path, owned_label) = (path.to_path_buf(), label.to_string());
    let read = move |progress: &Progress| {
        read_regular_file(
            &owned_path,
            &owned_label,
            max_bytes,
            follow_symlinks,
            progress,
        )
        .map(ZeroizingBytes::new)
    };
    let contents = storage::with_timeout(path, read);
    storage::record_contents(path, contents.as_deref().ok());
    contents.map(|mut contents| std::mem::take(&mut contents.0))
}

fn read_regular_file(
    path: &Path,
    label: &str,
    max_bytes: u64,
    follow_symlinks: bool,
    progress: &Progress,
) -> io::Result<Vec<u8>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = if follow_symlinks {
            libc::O_NONBLOCK
        } else {
            libc::O_NOFOLLOW | libc::O_NONBLOCK
        };
        opts.custom_flags(flags);
    }
    #[cfg(not(unix))]
    if !follow_symlinks {
        let sym_meta = std::fs::symlink_metadata(path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to stat {label} '{}': {e}", path.display()),
            )
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} '{}' must not be a symbolic link", path.display()),
            ));
        }
    }
    let file = opts.open(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to open {label} '{}': {e}", path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to stat {label} '{}': {e}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} '{}' must be a regular file", path.display()),
        ));
    }
    progress.step();
    let contents = match meta.len() <= max_bytes {
        true => read_clearing(progress.reader(file), meta.len(), max_bytes),
        false => Ok(None),
    };
    let contents = contents.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to read {label} '{}': {e}", path.display()),
        )
    })?;
    contents.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{label} '{}' exceeds maximum size ({max_bytes} bytes)",
                path.display()
            ),
        )
    })
}

/// Read everything, or `None` if that is more than `max_bytes`. What was read is cleared from memory
/// if it is not returned, and so are buffers that turn out to be too small.
fn read_clearing(
    mut source: impl io::Read,
    expected_len: u64,
    max_bytes: u64,
) -> io::Result<Option<Vec<u8>>> {
    let max_len = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    // One byte more shows whether there is more.
    let max_buffer = max_len.saturating_add(1);
    let expected_len = usize::try_from(expected_len).unwrap_or(usize::MAX);
    let mut buf = ZeroizingBytes::new(vec![0; expected_len.saturating_add(1).min(max_buffer)]);
    let mut len = 0;
    while len <= max_len {
        if len == buf.0.len() {
            let size = len.saturating_mul(2).max(4096).min(max_buffer);
            let mut larger = Vec::with_capacity(size);
            larger.extend_from_slice(&buf);
            larger.resize(size, 0);
            buf = ZeroizingBytes::new(larger);
        }
        match source.read(&mut buf.0[len..]) {
            Ok(0) => {
                let mut contents = std::mem::take(&mut buf.0);
                contents.truncate(len);
                return Ok(Some(contents));
            }
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// Decode a single ASCII hexadecimal nibble (`0-9`, `a-f`, `A-F`).
#[inline]
pub(crate) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encode raw bytes as lowercase hexadecimal characters.
#[inline]
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute lowercase hexadecimal SHA-256 digest of `data`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&Sha256::digest(data))
}

/// Stack-allocated fixed-capacity `fmt::Write` buffer for zero-allocation formatting on hot paths.
pub(crate) struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> fmt::Write for StackBuf<N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return Err(fmt::Error);
        };
        if end > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// Lock-free bounded atomic addition (`counter + amount <= max`).
#[inline]
pub(crate) fn atomic_try_add_bounded(counter: &AtomicUsize, amount: usize, max: usize) -> bool {
    if amount == 0 {
        return counter.load(Ordering::Relaxed) <= max;
    }
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(amount) else {
            return false;
        };
        if next > max {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

/// Lock-free saturating atomic subtraction.
#[inline]
pub(crate) fn atomic_sub_saturating(counter: &AtomicUsize, amount: usize) {
    if amount == 0 {
        return;
    }
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(amount);
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

/// Return `true` if `host` is `localhost` or a loopback IP (supporting paired `[::1]` brackets).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    stripped.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Strip optional `:port` (requiring numeric ASCII port digits) and trailing FQDN dot
/// (`app.example.com.:443` -> `app.example.com`; `[::1]:443` -> `[::1]`).
/// Bare IPv6 literals (containing multiple `:`) and malformed suffixes after `]` are returned
/// untouched.
#[inline]
pub(crate) fn strip_host_port(host: &str) -> &str {
    let trimmed = host.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            let rest = &trimmed[end + 1..];
            if rest.is_empty()
                || rest
                    .strip_prefix(':')
                    .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            {
                return &trimmed[..=end];
            }
        }
        return trimmed;
    }
    let without_port = match trimmed.rsplit_once(':') {
        Some((h, port))
            if !h.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => trimmed,
    };
    without_port.strip_suffix('.').unwrap_or(without_port)
}

/// Stack-allocated ASCII-lowercasing helper (zero heap allocation).
/// Borrows `s` directly for any length when already ASCII-lowercase; returns `None` only when `s`
/// contains ASCII uppercase bytes and `s.len() > 253`.
#[inline]
pub(crate) fn with_ascii_lowercased_253<R>(s: &str, f: impl FnOnce(&str) -> R) -> Option<R> {
    if !s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(f(s));
    }
    if s.len() > 253 {
        return None;
    }
    let mut buf = [0u8; 253];
    for (dst, &src) in buf.iter_mut().zip(s.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    let lower = std::str::from_utf8(&buf[..s.len()]).unwrap_or(s);
    Some(f(lower))
}

/// Find the byte index of the first `\r\n` sequence in `buf`.
#[inline]
pub(crate) fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Returns `true` for hop-by-hop or framing headers that must not be copied across hops.
#[inline]
pub(crate) fn is_hop_by_hop_or_framing(lower: &str) -> bool {
    matches!(
        lower,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "host"
    )
}

/// Parse an IP address or CIDR string into a canonicalized `IpNet` (collapsing IPv4-mapped IPv6
/// addresses/CIDRs into native IPv4).
pub(crate) fn parse_canonical_ip_net(raw: &str) -> Option<IpNet> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        Some(canonicalize_ip_net(net))
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        Some(IpNet::from(ip.to_canonical()))
    } else {
        None
    }
}

/// Activity notification hook for [`ActivityTrackedIo`].
pub(crate) trait ActivityHook: Unpin {
    fn touch(&self);
}

/// Zero-overhead `AsyncRead`/`AsyncWrite` wrapper that invokes `hook.touch()` whenever bytes flow.
pub(crate) struct ActivityTrackedIo<T, H> {
    inner: T,
    hook: H,
}

impl<T, H> ActivityTrackedIo<T, H> {
    #[inline]
    pub(crate) fn new(inner: T, hook: H) -> Self {
        Self { inner, hook }
    }
}

impl<T: AsyncRead + Unpin, H: ActivityHook> AsyncRead for ActivityTrackedIo<T, H> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.hook.touch();
        }
        res
    }
}

impl<T: AsyncWrite + Unpin, H: ActivityHook> AsyncWrite for ActivityTrackedIo<T, H> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.hook.touch();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Bind a non-blocking Linux `SO_REUSEPORT` TCP listener socket.
#[cfg(target_os = "linux")]
pub(crate) fn bind_reuseport_tcp_socket(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = Domain::for_address(addr);
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    Ok(sock.into())
}

/// Bind a non-blocking Linux `SO_REUSEPORT` UDP socket with 2 MiB send/receive buffers.
#[cfg(target_os = "linux")]
pub(crate) fn bind_reuseport_udp_socket(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = Domain::for_address(addr);
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

/// Retry a socket bind on transient `AddrInUse` (up to 10 attempts with `50ms * attempt` backoff),
/// aborting early and returning `Ok(None)` if `shutdown` fires.
pub(crate) async fn bind_with_addr_in_use_retry<T, F, Fut>(
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    mut bind_fn: F,
) -> io::Result<Option<T>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let mut attempts = 0u32;
    loop {
        match bind_fn().await {
            Ok(val) => return Ok(Some(val)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempts < 10 => {
                attempts += 1;
                let delay = Duration::from_millis(50 * u64::from(attempts));
                tokio::select! {
                    _ = shutdown.changed() => return Ok(None),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(feature = "pangolin")]
#[inline]
pub(crate) fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

#[cfg(feature = "pangolin")]
#[inline]
pub(crate) fn lcm_u128(a: u128, b: u128) -> Option<u128> {
    if a == 0 || b == 0 {
        return Some(1);
    }
    let g = gcd_u128(a, b);
    (a / g).checked_mul(b)
}

static LOG_THROTTLE_EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[inline]
fn monotonic_log_secs() -> u64 {
    LOG_THROTTLE_EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
        .saturating_add(1)
}

/// Lock-free atomic warning rate-limiter that allows at most one log emission per `interval_secs`
/// and reports how many occurrences were suppressed since the previous emission.
/// Uses a process-wide monotonic clock (immune to backward NTP/wall-clock jumps) and only queries
/// time on the cold error path (zero hot-path cost on healthy traffic).
#[derive(Debug)]
pub(crate) struct LogThrottle {
    interval_secs: u64,
    last_emit_secs: std::sync::atomic::AtomicU64,
    suppressed: std::sync::atomic::AtomicU64,
}

impl LogThrottle {
    pub(crate) const fn new(interval_secs: u64) -> Self {
        Self {
            interval_secs,
            last_emit_secs: std::sync::atomic::AtomicU64::new(0),
            suppressed: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Returns `Some(suppressed_since_last)` when the caller should emit a warning log, or `None`
    /// when the warning was suppressed inside the active throttle window.
    #[inline]
    pub(crate) fn should_log(&self) -> Option<u64> {
        use std::sync::atomic::Ordering;
        if self.interval_secs == 0 {
            return Some(0);
        }
        let now = monotonic_log_secs();
        let prev = self.last_emit_secs.load(Ordering::Relaxed);
        if prev != 0 && now.saturating_sub(prev) < self.interval_secs {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if self
            .last_emit_secs
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            Some(self.suppressed.swap(0, Ordering::Relaxed))
        } else {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

/// Escape HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS injection.
#[cfg(feature = "pangolin")]
pub(crate) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn percent_encode_inner(input: &str, space_as_plus: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else if space_as_plus && b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// RFC 3986 percent-encode a URL path segment or query/form component (leaving only unreserved
/// `ALPHA / DIGIT / "-" / "." / "_" / "~"` characters unencoded).
pub(crate) fn percent_encode_unreserved(input: &str) -> String {
    percent_encode_inner(input, false)
}

/// HTML `application/x-www-form-urlencoded` encoder (`' '` -> `'+'`).
#[cfg(feature = "pangolin")]
pub(crate) fn form_urlencode(input: &str) -> String {
    percent_encode_inner(input, true)
}

/// Canonicalize IPv4-mapped IPv6 CIDRs (`::ffff:a.b.c.d/96..=128`) into truncated native IPv4
/// CIDRs so membership checks match canonicalized client IPs consistently.
pub(crate) fn canonicalize_ip_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6) => {
            if v6.prefix_len() >= 96 {
                if let Some(v4) = v6.network().to_ipv4_mapped() {
                    if let Ok(v4_net) = ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96) {
                        return IpNet::V4(v4_net.trunc());
                    }
                }
            }
            IpNet::V6(v6.trunc())
        }
        IpNet::V4(v4) => IpNet::V4(v4.trunc()),
    }
}

/// IP networks with a lookup that takes logarithmic time. As with `IpNet`, IPv4 networks contain only
/// IPv4 addresses and IPv6 networks only IPv6 addresses, so canonicalize both before.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpSet {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl FromIterator<IpNet> for IpSet {
    fn from_iter<I: IntoIterator<Item = IpNet>>(nets: I) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for net in nets {
            match net {
                IpNet::V4(net) => v4.push((net.network().into(), net.broadcast().into())),
                IpNet::V6(net) => v6.push((net.network().into(), net.broadcast().into())),
            }
        }
        Self {
            v4: join_ranges(v4),
            v6: join_ranges(v6),
        }
    }
}

impl IpSet {
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => ranges_contain(&self.v4, ip.into()),
            IpAddr::V6(ip) => ranges_contain(&self.v6, ip.into()),
        }
    }
}

/// Sort ranges and join those that overlap.
fn join_ranges<T: Ord + Copy>(mut ranges: Vec<(T, T)>) -> Box<[(T, T)]> {
    ranges.sort_unstable();
    let mut joined: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match joined.last_mut() {
            Some((_, end)) if first <= *end => *end = last.max(*end),
            _ => joined.push((first, last)),
        }
    }
    joined.into()
}

#[inline]
fn ranges_contain<T: Ord + Copy>(ranges: &[(T, T)], value: T) -> bool {
    // Faster than a binary search for a few entries.
    if ranges.len() <= 8 {
        return ranges
            .iter()
            .any(|&(first, last)| first <= value && value <= last);
    }
    let after = ranges.partition_point(|&(first, _)| first <= value);
    after > 0 && value <= ranges[after - 1].1
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 -> `(year, 1..=12, 1..=31)`).
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Convert Unix epoch seconds to UTC `(year, month, day, hour, minute, second)`.
pub(crate) fn unix_to_utc_ymdhms(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    (year, month, day, hour, minute, second)
}

/// Parse a non-empty string consisting solely of ASCII digits (`0-9`) into `T`.
#[inline]
pub(crate) fn parse_ascii_digits<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<T>().ok()
}

/// Howard Hinnant's civil-to-days algorithm (inverse of [`civil_from_days`]), validating calendar
/// dates (including Gregorian leap years) and returning Unix seconds.
pub(crate) fn civil_utc_to_unix(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<u64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day == 0 || day > max_day || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    (days as u64)
        .checked_mul(86_400)?
        .checked_add(u64::from(hour) * 3_600 + u64::from(min) * 60 + u64::from(sec.min(59)))
}

/// Parse RFC 7231 IMF-fixdate (e.g. `Fri, 18 Dec 2026 07:12:08 GMT`) into Unix seconds.
pub(crate) fn parse_imf_fixdate_unix(raw: &str) -> Option<u64> {
    let (_, rest) = raw.trim().split_once(',')?;
    let mut parts = rest.split_whitespace();
    let day = parse_ascii_digits::<u32>(parts.next()?)?;
    let month: u32 = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year = parse_ascii_digits::<i64>(parts.next()?)?;
    let time_str = parts.next()?;
    let tz = parts.next()?;
    if !tz.eq_ignore_ascii_case("GMT") || parts.next().is_some() {
        return None;
    }
    let mut hms = time_str.split(':');
    let hour = parse_ascii_digits::<u32>(hms.next()?)?;
    let min = parse_ascii_digits::<u32>(hms.next()?)?;
    let sec = parse_ascii_digits::<u32>(hms.next()?)?;
    if hms.next().is_some() {
        return None;
    }
    civil_utc_to_unix(year, month, day, hour, min, sec)
}

/// Decode `application/x-www-form-urlencoded` bytes (`+` -> space, `%HH` -> byte).
#[cfg(feature = "pangolin")]
pub(crate) fn form_urldecode(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < raw.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Compares values shared through `Arc` by many owners, looking inside each distinct pair of
/// allocations only once. Every compared `Arc` must outlive this memo.
#[derive(Default)]
pub(crate) struct SharedEq(std::collections::HashMap<(usize, usize), bool>);

impl SharedEq {
    pub(crate) fn eq<T: PartialEq + ?Sized>(
        &mut self,
        a: &std::sync::Arc<T>,
        b: &std::sync::Arc<T>,
    ) -> bool {
        self.eq_with(a, b, |a, b, _| a == b)
    }

    /// Like [`Self::eq`], for values that contain further shared parts.
    pub(crate) fn eq_with<T: ?Sized>(
        &mut self,
        a: &std::sync::Arc<T>,
        b: &std::sync::Arc<T>,
        same: impl FnOnce(&T, &T, &mut Self) -> bool,
    ) -> bool {
        if std::sync::Arc::ptr_eq(a, b) {
            return true;
        }
        let addr = |v: &std::sync::Arc<T>| std::sync::Arc::as_ptr(v).cast::<()>().addr();
        let key = (addr(a), addr(b));
        if let Some(&known) = self.0.get(&key) {
            return known;
        }
        let result = same(a, b, self);
        self.0.insert(key, result);
        result
    }

    pub(crate) fn eq_option<T: PartialEq + ?Sized>(
        &mut self,
        a: &Option<std::sync::Arc<T>>,
        b: &Option<std::sync::Arc<T>>,
    ) -> bool {
        match (a, b) {
            (Some(a), Some(b)) => self.eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
}

/// Run `f` and return everything it logged at the default level.
#[cfg(test)]
pub(crate) fn captured_logs(f: impl FnOnce()) -> String {
    // With a single dispatcher, tracing lets the thread that reaches a log statement first decide
    // whether it is enabled, even if that is another test without a subscriber. Hence a second one.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        )
    });
    std::sync::LazyLock::force(&SECOND);
    #[derive(Clone, Default)]
    struct Sink(std::sync::Arc<parking_lot::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let logs = sink.0.lock().clone();
    String::from_utf8(logs).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_throttle_emits_once_per_window_and_tracks_suppressed() {
        let t = LogThrottle::new(60);
        // First call emits with 0 suppressed
        assert_eq!(t.should_log(), Some(0));
        // Subsequent calls inside window are suppressed
        assert_eq!(t.should_log(), None);
        assert_eq!(t.should_log(), None);
        assert_eq!(t.suppressed.load(std::sync::atomic::Ordering::Relaxed), 2);
        // Resetting `last_emit_secs` to 0 simulates an elapsed window and drains suppressed count
        t.last_emit_secs
            .store(0, std::sync::atomic::Ordering::Release);
        assert_eq!(t.should_log(), Some(2));
        assert_eq!(t.suppressed.load(std::sync::atomic::Ordering::Relaxed), 0);
        // Zero interval never suppresses
        let t0 = LogThrottle::new(0);
        assert_eq!(t0.should_log(), Some(0));
        assert_eq!(t0.should_log(), Some(0));
    }

    #[test]
    fn hex_percent_encode_and_ip_net_canonicalization() {
        assert_eq!(hex_nibble(b'0'), Some(0));
        assert_eq!(hex_nibble(b'a'), Some(10));
        assert_eq!(hex_nibble(b'F'), Some(15));
        assert_eq!(hex_nibble(b'g'), None);

        assert_eq!(
            percent_encode_unreserved("a-Z_0.9~ /?&=%"),
            "a-Z_0.9~%20%2F%3F%26%3D%25"
        );

        let mapped: IpNet = "::ffff:10.20.30.40/120".parse().unwrap();
        assert_eq!(canonicalize_ip_net(mapped).to_string(), "10.20.30.0/24");

        let host_v4: IpNet = "192.168.1.99/24".parse().unwrap();
        assert_eq!(canonicalize_ip_net(host_v4).to_string(), "192.168.1.0/24");

        let v6: IpNet = "2001:db8::1234/64".parse().unwrap();
        assert_eq!(canonicalize_ip_net(v6).to_string(), "2001:db8::/64");

        // strip_host_port: DNS, trailing dot, bracketed IPv6, bare IPv6, and malformed bracket suffix
        assert_eq!(strip_host_port("Example.COM.:443"), "Example.COM");
        assert_eq!(strip_host_port("[::1]:8443"), "[::1]");
        assert_eq!(strip_host_port("[::1]"), "[::1]");
        assert_eq!(strip_host_port("::1"), "::1");
        assert_eq!(strip_host_port("2001:db8::8080"), "2001:db8::8080");
        assert_eq!(strip_host_port("[::1]evil.com"), "[::1]evil.com");
        assert_eq!(strip_host_port("[::1]:notaport"), "[::1]:notaport");
        assert_eq!(strip_host_port("[::1]:"), "[::1]:");

        // atomic_try_add_bounded / atomic_sub_saturating zero-delta behavior
        let ctr = AtomicUsize::new(10);
        assert!(atomic_try_add_bounded(&ctr, 0, 10));
        assert!(!atomic_try_add_bounded(&ctr, 0, 5));
        atomic_sub_saturating(&ctr, 0);
        assert_eq!(ctr.load(Ordering::Relaxed), 10);
    }

    #[test]
    fn date_math_leap_years_and_imf_fixdate_validation() {
        // Leap day 2024-02-29 round-trips; non-leap 2025-02-29 is rejected
        let leap = civil_utc_to_unix(2024, 2, 29, 12, 34, 56).expect("2024 is leap");
        assert_eq!(unix_to_utc_ymdhms(leap), (2024, 2, 29, 12, 34, 56));
        assert_eq!(civil_utc_to_unix(2025, 2, 29, 0, 0, 0), None);
        assert!(civil_utc_to_unix(2000, 2, 29, 0, 0, 0).is_some());
        assert_eq!(civil_utc_to_unix(2100, 2, 29, 0, 0, 0), None);

        let ts = parse_imf_fixdate_unix("Fri, 18 Dec 2026 07:12:08 GMT").unwrap();
        assert_eq!(unix_to_utc_ymdhms(ts), (2026, 12, 18, 7, 12, 8));
        assert_eq!(
            parse_imf_fixdate_unix("Fri, 18 Dec 2026 07:12:08 UTC"),
            None
        );
        assert_eq!(
            parse_imf_fixdate_unix("Fri, 32 Dec 2026 07:12:08 GMT"),
            None
        );
    }

    #[test]
    fn read_bounded_regular_file_enforces_limit_regular_type_and_symlink_policy() {
        let dir = std::env::temp_dir().join(format!(
            "axle-util-read-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.txt");
        std::fs::write(&file, b"0123456789").unwrap();

        assert_eq!(
            read_bounded_regular_file(&file, "sample", 10, false).unwrap(),
            b"0123456789"
        );
        // Exceeding max_bytes fails closed with InvalidData
        let err = read_bounded_regular_file(&file, "sample", 9, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Directory is rejected as non-regular file
        assert!(read_bounded_regular_file(&dir, "dir", 1024, false).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(
                read_bounded_regular_file(&link, "link", 64, false).is_err(),
                "symlink must be rejected when follow_symlinks=false"
            );
            assert_eq!(
                read_bounded_regular_file(&link, "link", 64, true).unwrap(),
                b"0123456789"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn shared_eq_compares_each_pair_of_allocations_once() {
        use std::sync::Arc;
        struct Counted<'a>(u8, &'a AtomicUsize);
        impl PartialEq for Counted<'_> {
            fn eq(&self, other: &Self) -> bool {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0 == other.0
            }
        }
        let count = AtomicUsize::new(0);
        let [a, b, c] = [1, 1, 2].map(|v| Arc::new(Counted(v, &count)));
        let mut shared = SharedEq::default();
        for _ in 0..10 {
            assert!(shared.eq(&a, &a));
            assert!(shared.eq(&a, &b));
            assert!(!shared.eq(&a, &c));
        }
        assert_eq!(count.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn contents_that_are_not_returned_are_cleared() {
        /// Returns up to three bytes at a time, then an error if there is one.
        struct Source<'a>(&'a [u8], Option<io::ErrorKind>);
        impl io::Read for Source<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    if let Some(kind) = self.1.take() {
                        return Err(kind.into());
                    }
                }
                let n = self.0.len().min(buf.len()).min(3);
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let read = |contents: &[u8], error, expected_len, max| {
            let before = CLEARED_BYTES.get();
            let result = read_clearing(Source(contents, error), expected_len, max);
            (result, CLEARED_BYTES.get() - before)
        };
        let secret = &b"secret".repeat(2000)[..];
        let len = secret.len();
        let max = len as u64;

        let (result, cleared) = read(secret, None, max, max);
        assert_eq!((result.unwrap().as_deref(), cleared), (Some(secret), 0));
        let (result, _) = read(secret, Some(io::ErrorKind::Interrupted), max, max);
        assert_eq!(result.unwrap().as_deref(), Some(secret));
        // It has grown since its size was read.
        for expected_len in [0, 10, max - 1] {
            let (result, cleared) = read(secret, None, expected_len, 2 * max);
            assert_eq!(result.unwrap().as_deref(), Some(secret));
            assert!(cleared > expected_len as usize, "the smaller buffers");
        }
        let (result, cleared) = read(secret, Some(io::ErrorKind::Other), max, max);
        assert!(result.is_err() && cleared >= len);
        let (result, cleared) = read(secret, None, max, max - 1);
        assert!(result.unwrap().is_none() && cleared >= len);
        assert_eq!(read(b"", None, 0, 0).0.unwrap().as_deref(), Some(&b""[..]));
    }

    #[test]
    fn ip_sets_contain_the_same_addresses_as_their_networks() {
        // Few different bits, so that networks and addresses overlap often.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |below: u32| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u32 % below
        };
        let mut address = move || -> IpAddr {
            let low = random(4) << 30 | random(4) << 15 | random(16);
            let v6 = u128::from(random(4)) << 126 | u128::from(random(4)) << 63 | u128::from(low);
            match random(3) {
                0 => std::net::Ipv4Addr::from(low).into(),
                1 => std::net::Ipv6Addr::from(v6).into(),
                _ => std::net::Ipv4Addr::from(low).to_ipv6_mapped().into(),
            }
        };
        let mut seen = [0usize; 2];
        for size in [0, 1, 2, 5, 8, 9, 10, 30, 200].repeat(20) {
            let nets: Vec<IpNet> = (0..size)
                .map(|i: usize| {
                    let ip = address();
                    let longest = if ip.is_ipv4() { 32 } else { 128 };
                    // Mostly long prefixes, or everything would be covered.
                    let prefix = longest - [0, 1, 3, 4, 16, 31, 0, 2][i % 8].min(longest);
                    canonicalize_ip_net(IpNet::new(ip, prefix).unwrap())
                })
                .collect();
            let set: IpSet = nets.iter().copied().collect();
            assert_eq!(set.is_empty(), nets.is_empty());
            let edges = nets.iter().flat_map(|net| [net.network(), net.broadcast()]);
            let edges: Vec<IpAddr> = edges.collect();
            for ip in edges.into_iter().chain((0..200).map(|_| address())) {
                let neighbors = match ip {
                    IpAddr::V4(ip) => [-1i32, 0, 1]
                        .map(|d| IpAddr::V4(u32::from(ip).wrapping_add_signed(d).into())),
                    IpAddr::V6(ip) => [-1i128, 0, 1]
                        .map(|d| IpAddr::V6(u128::from(ip).wrapping_add_signed(d).into())),
                };
                for ip in neighbors.into_iter().flat_map(|ip| [ip, ip.to_canonical()]) {
                    let expected = nets.iter().any(|net| net.contains(&ip));
                    assert_eq!(set.contains(ip), expected, "{ip} in {nets:?}");
                    seen[usize::from(expected)] += 1;
                }
            }
        }
        assert!(seen.iter().all(|n| *n > 1000), "{seen:?}");

        let all: IpSet = ["0.0.0.0/0", "::/0"]
            .iter()
            .map(|n| n.parse().unwrap())
            .collect();
        for ip in [
            "0.0.0.0",
            "255.255.255.255",
            "::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(all.contains(ip.parse().unwrap()));
        }
    }
}
