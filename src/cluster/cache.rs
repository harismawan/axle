use crate::cluster::{id_hash, ClusterHandle, RedisStore};
use crate::metrics::Metrics;
use crate::middleware::cache::CachedResponse;
use bytes::{BufMut, Bytes, BytesMut};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::StatusCode;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ENTRY_VERSION: u8 = 1;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Decoded L2 response cache entry with relative remaining deadlines.
#[derive(Debug, Clone)]
pub struct L2Entry {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub fresh_for: Duration,
    pub stale_for: Duration,
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

fn system_time_to_unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    system_time_to_unix_ms(SystemTime::now())
}

fn read_u16(cur: &mut &[u8]) -> Option<u16> {
    let (head, rest) = cur.split_at_checked(2)?;
    *cur = rest;
    Some(u16::from_be_bytes([head[0], head[1]]))
}

fn read_u32(cur: &mut &[u8]) -> Option<u32> {
    let (head, rest) = cur.split_at_checked(4)?;
    *cur = rest;
    Some(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
}

fn read_u64(cur: &mut &[u8]) -> Option<u64> {
    let (head, rest) = cur.split_at_checked(8)?;
    *cur = rest;
    Some(u64::from_be_bytes([
        head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7],
    ]))
}

fn read_bytes<'a>(cur: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, rest) = cur.split_at_checked(len)?;
    *cur = rest;
    Some(head)
}

/// Encode a cached response with absolute unix millisecond deadlines and a leading version byte `1`.
pub fn encode_entry(
    status: StatusCode,
    headers: &HeaderMap,
    body: &Bytes,
    expires_at_unix_ms: u64,
    stale_until_unix_ms: u64,
) -> Bytes {
    let headers_wire_bytes: usize = headers
        .iter()
        .map(|(k, v)| 8 + k.as_str().len() + v.as_bytes().len())
        .sum();
    let total_len = 1 + 2 + 8 + 8 + 4 + headers_wire_bytes + 4 + body.len();

    let mut buf = BytesMut::with_capacity(total_len);
    buf.put_u8(ENTRY_VERSION);
    buf.put_u16(status.as_u16());
    buf.put_u64(expires_at_unix_ms);
    buf.put_u64(stale_until_unix_ms);
    buf.put_u32(headers.len() as u32);
    for (name, val) in headers.iter() {
        let name_bytes = name.as_str().as_bytes();
        let val_bytes = val.as_bytes();
        buf.put_u32(name_bytes.len() as u32);
        buf.put_slice(name_bytes);
        buf.put_u32(val_bytes.len() as u32);
        buf.put_slice(val_bytes);
    }
    buf.put_u32(body.len() as u32);
    buf.put_slice(body.as_ref());
    buf.freeze()
}

/// Decode a versioned L2 response cache entry relative to `now_unix_ms`.
/// Returns `None` on unknown version, malformed/truncated input, or entries past `stale_until`.
pub fn decode_entry(raw: &[u8], now_unix_ms: u64) -> Option<L2Entry> {
    let (&version, mut cur) = raw.split_first()?;
    if version != ENTRY_VERSION {
        return None;
    }

    let status = StatusCode::from_u16(read_u16(&mut cur)?).ok()?;
    let expires_at_unix_ms = read_u64(&mut cur)?;
    let stale_until_unix_ms = read_u64(&mut cur)?;

    if stale_until_unix_ms < expires_at_unix_ms || now_unix_ms >= stale_until_unix_ms {
        return None;
    }

    let header_count = read_u32(&mut cur)? as usize;
    if header_count.saturating_mul(8) > cur.len() {
        return None;
    }

    let mut headers = HeaderMap::with_capacity(header_count.min(64));
    for _ in 0..header_count {
        let name_len = read_u32(&mut cur)? as usize;
        let name_bytes = read_bytes(&mut cur, name_len)?;
        let val_len = read_u32(&mut cur)? as usize;
        let val_bytes = read_bytes(&mut cur, val_len)?;

        let name = HeaderName::from_bytes(name_bytes).ok()?;
        let val = HeaderValue::from_bytes(val_bytes).ok()?;
        headers.append(name, val);
    }

    let body_len = read_u32(&mut cur)? as usize;
    let body_bytes = read_bytes(&mut cur, body_len)?;
    if !cur.is_empty() {
        return None;
    }

    let (fresh_for, stale_for) = if expires_at_unix_ms > now_unix_ms {
        (
            Duration::from_millis(expires_at_unix_ms - now_unix_ms),
            Duration::from_millis(stale_until_unix_ms - expires_at_unix_ms),
        )
    } else {
        (
            Duration::ZERO,
            Duration::from_millis(stale_until_unix_ms - now_unix_ms),
        )
    };

    Some(L2Entry {
        status,
        headers,
        body: Bytes::copy_from_slice(body_bytes),
        fresh_for,
        stale_for,
    })
}

/// Shared Redis-backed L2 response cache scoped to an endpoint config fingerprint and Axle version.
pub struct ClusterCache {
    store: Arc<RedisStore>,
    metrics: Arc<Metrics>,
    id: String,
    max_entry_bytes: usize,
}

impl ClusterCache {
    pub fn new(
        handle: &Arc<ClusterHandle>,
        fingerprint_debug: &str,
        max_entry_bytes: usize,
    ) -> Arc<Self> {
        let id = id_hash(&[
            fingerprint_debug.as_bytes(),
            env!("CARGO_PKG_VERSION").as_bytes(),
        ]);
        Arc::new(Self {
            store: Arc::clone(&handle.store),
            metrics: Arc::clone(&handle.metrics),
            id,
            max_entry_bytes,
        })
    }

    fn redis_key(&self, cache_key: &str) -> String {
        let suffix = format!(":{}", sha256_hex(cache_key));
        self.store.key("rc", &self.id, &suffix)
    }

    /// Fetch and decode a cached response from L2. Returns `None` on miss, corruption, expiry,
    /// or Redis unavailability (recording a `cache` fallback metric on unavailability).
    pub async fn get(&self, cache_key: &str) -> Option<L2Entry> {
        if !self.store.is_available() {
            self.metrics.inc_cluster_fallback("cache");
            return None;
        }
        let redis_key = self.redis_key(cache_key);
        let raw = match self.store.get(&redis_key).await {
            Ok(Some(raw)) => raw,
            Ok(None) => return None,
            Err(_) => {
                self.metrics.inc_cluster_fallback("cache");
                return None;
            }
        };
        decode_entry(&raw, now_unix_ms())
    }

    /// Fire-and-forget write of `entry` to L2 with `PX` = remaining TTL + SWR window.
    /// Never blocks the request path; skips bodies larger than `max_entry_bytes`.
    pub fn put_detached(&self, cache_key: &str, entry: &Arc<CachedResponse>) {
        if entry.body.len() > self.max_entry_bytes {
            return;
        }
        let now_inst = Instant::now();
        let total_remaining = entry.stale_until.saturating_duration_since(now_inst);
        if total_remaining.is_zero() {
            return;
        }
        if !self.store.is_available() {
            self.metrics.inc_cluster_fallback("cache");
            return;
        }
        let Some(write_guard) = self.store.try_acquire_detached_write() else {
            return;
        };

        let fresh_remaining = entry.expires_at.saturating_duration_since(now_inst);
        let now_sys = SystemTime::now();
        let expires_at_unix_ms = system_time_to_unix_ms(now_sys + fresh_remaining);
        let stale_until_unix_ms =
            system_time_to_unix_ms(now_sys + total_remaining).max(expires_at_unix_ms);

        let encoded = encode_entry(
            entry.status,
            &entry.headers,
            &entry.body,
            expires_at_unix_ms,
            stale_until_unix_ms,
        );
        let store = Arc::clone(&self.store);
        let metrics = Arc::clone(&self.metrics);
        let redis_key = self.redis_key(cache_key);

        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _write_guard = write_guard;
                if store
                    .set_px(&redis_key, encoded, total_remaining)
                    .await
                    .is_err()
                {
                    metrics.inc_cluster_fallback("cache");
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::{HeaderName, HeaderValue};

    #[test]
    fn entry_codec_roundtrip_and_rejects_garbage() {
        let mut headers = HeaderMap::new();
        headers.append(
            HeaderName::from_static("x-custom"),
            HeaderValue::from_static("a"),
        );
        headers.append(
            HeaderName::from_static("x-custom"),
            HeaderValue::from_static("b"),
        );
        headers.append(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/octet-stream"),
        );

        let body = Bytes::from(vec![0x00, 0xff, 0x80, 0xfe, 0x01, 0x7f, 0xc3, 0x28]);
        let expires_at = 1_700_000_010_000u64;
        let stale_until = 1_700_000_025_000u64;

        let encoded = encode_entry(
            StatusCode::CREATED,
            &headers,
            &body,
            expires_at,
            stale_until,
        );
        assert_eq!(encoded.first().copied(), Some(1), "leading version byte");

        // Fresh decode
        let now_fresh = 1_700_000_004_000u64;
        let decoded = decode_entry(&encoded, now_fresh).expect("fresh entry must decode");
        assert_eq!(decoded.status, StatusCode::CREATED);
        assert_eq!(decoded.body, body);
        let custom_vals: Vec<&[u8]> = decoded
            .headers
            .get_all("x-custom")
            .iter()
            .map(HeaderValue::as_bytes)
            .collect();
        assert_eq!(custom_vals, vec![b"a".as_slice(), b"b".as_slice()]);
        assert_eq!(
            decoded.headers.get("content-type").unwrap().as_bytes(),
            b"application/octet-stream"
        );
        assert_eq!(decoded.fresh_for, Duration::from_secs(6));
        assert_eq!(decoded.stale_for, Duration::from_secs(15));

        // Stale decode (past expires_at, before stale_until)
        let now_stale = 1_700_000_012_500u64;
        let decoded_stale = decode_entry(&encoded, now_stale).expect("stale entry must decode");
        assert_eq!(decoded_stale.fresh_for, Duration::ZERO);
        assert_eq!(decoded_stale.stale_for, Duration::from_millis(12_500));

        // Past stale_until -> None
        assert!(decode_entry(&encoded, stale_until).is_none());
        assert!(decode_entry(&encoded, stale_until + 1).is_none());

        // Wrong version byte -> None
        let mut wrong_ver = encoded.to_vec();
        wrong_ver[0] = 2;
        assert!(decode_entry(&wrong_ver, now_fresh).is_none());
        wrong_ver[0] = 0;
        assert!(decode_entry(&wrong_ver, now_fresh).is_none());

        // Every truncated prefix -> None
        for cut in 0..encoded.len() {
            assert!(
                decode_entry(&encoded[..cut], now_fresh).is_none(),
                "truncated buffer of len {cut} must return None"
            );
        }

        // Trailing garbage -> None
        let mut extra = encoded.to_vec();
        extra.push(0x42);
        assert!(decode_entry(&extra, now_fresh).is_none());
    }
}
