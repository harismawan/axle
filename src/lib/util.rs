//! Shared low-level utilities used across gateway, TLS, ACME, and middleware modules.

use ipnet::IpNet;
use sha2::{Digest, Sha256};
use std::io::{self, Read as _};
use std::path::Path;

/// 64-byte cache-line-aligned wrapper preventing false sharing across hot atomics and sharded locks.
#[repr(align(64))]
pub(crate) struct CachePadded<T>(pub(crate) T);

/// Open and read a regular file up to `max_bytes` using `O_NONBLOCK` on Unix (preventing hangs
/// on FIFOs or device nodes like `/dev/zero`). When `follow_symlinks` is `false`, `O_NOFOLLOW`
/// is also set on Unix so symlink targets are rejected immediately.
pub(crate) fn read_bounded_regular_file(
    path: &Path,
    label: &str,
    max_bytes: u64,
    follow_symlinks: bool,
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
    let cap = meta.len().min(max_bytes).min(usize::MAX as u64) as usize;
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to read {label} '{}': {e}", path.display()),
            )
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{label} '{}' exceeds maximum size ({max_bytes} bytes)",
                path.display()
            ),
        ));
    }
    Ok(buf)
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

/// Compute lowercase hexadecimal SHA-256 digest of `data`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    crate::cluster::ids::hex_encode(&Sha256::digest(data))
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

/// RFC 3986 percent-encode a URL path segment or query/form component (leaving only unreserved
/// `ALPHA / DIGIT / "-" / "." / "_" / "~"` characters unencoded).
pub(crate) fn percent_encode_unreserved(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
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

pub(crate) fn parse_ascii_digits_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

pub(crate) fn parse_ascii_digits_i64(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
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
    let day = parse_ascii_digits_u32(parts.next()?)?;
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
    let year = parse_ascii_digits_i64(parts.next()?)?;
    let time_str = parts.next()?;
    let tz = parts.next()?;
    if !tz.eq_ignore_ascii_case("GMT") || parts.next().is_some() {
        return None;
    }
    let mut hms = time_str.split(':');
    let hour = parse_ascii_digits_u32(hms.next()?)?;
    let min = parse_ascii_digits_u32(hms.next()?)?;
    let sec = parse_ascii_digits_u32(hms.next()?)?;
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
}
