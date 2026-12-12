use crate::cluster::{id_hash, ClusterHandle, RedisStore};
use crate::metrics::Metrics;
use crate::middleware::cache::CachedResponse;
use bytes::{BufMut, Bytes, BytesMut};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::StatusCode;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};

const ENTRY_VERSION: u8 = 2;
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

/// Encode a cached response with relative stale-while-revalidate duration (ms) and leading version byte `2`.
/// Total remaining lifetime is tracked exclusively by Redis `PX`/`PTTL` so pods never compare wall clocks.
pub fn encode_entry(status: StatusCode, headers: &HeaderMap, body: &Bytes, swr: Duration) -> Bytes {
    let swr_ms = u64::try_from(swr.as_millis()).unwrap_or(u64::MAX);
    let headers_wire_bytes: usize = headers
        .iter()
        .map(|(k, v)| 8 + k.as_str().len() + v.as_bytes().len())
        .sum();
    let total_len = 1 + 2 + 8 + 4 + headers_wire_bytes + 4 + body.len();

    let mut buf = BytesMut::with_capacity(total_len);
    buf.put_u8(ENTRY_VERSION);
    buf.put_u16(status.as_u16());
    buf.put_u64(swr_ms);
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

/// Decode a versioned L2 response cache entry using the key's remaining Redis `PTTL`.
/// Returns `None` on zero `remaining_pttl`, unknown version, or malformed/truncated input.
pub fn decode_entry(raw: &[u8], remaining_pttl: Duration) -> Option<L2Entry> {
    if remaining_pttl.is_zero() {
        return None;
    }
    let (&version, mut cur) = raw.split_first()?;
    if version != ENTRY_VERSION {
        return None;
    }

    let status = StatusCode::from_u16(read_u16(&mut cur)?).ok()?;
    let swr_ms = read_u64(&mut cur)?;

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

    let swr = Duration::from_millis(swr_ms);
    let fresh_for = remaining_pttl.saturating_sub(swr);
    let stale_for = remaining_pttl.min(swr);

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

    /// Fetch and decode a cached response from L2 using pipelined `GET` + `PTTL`.
    /// Returns `None` on miss, corruption, expiry, or Redis unavailability
    /// (recording a `cache` fallback metric on unavailability).
    pub async fn get(&self, cache_key: &str) -> Option<L2Entry> {
        if !self.store.is_available() {
            self.metrics.inc_cluster_fallback("cache");
            return None;
        }
        let redis_key = self.redis_key(cache_key);
        let (raw, remaining_pttl) = match self.store.get_with_pttl(&redis_key).await {
            Ok(Some(pair)) => pair,
            Ok(None) => return None,
            Err(_) => {
                self.metrics.inc_cluster_fallback("cache");
                return None;
            }
        };
        // Guard against oversized/corrupt Redis values on L2 read (allow modest header/framing overhead).
        const MAX_L2_HEADER_OVERHEAD: usize = 64 * 1024;
        if raw.len() > self.max_entry_bytes.saturating_add(MAX_L2_HEADER_OVERHEAD) {
            return None;
        }
        let decoded = decode_entry(&raw, remaining_pttl)?;
        if decoded.body.len() > self.max_entry_bytes {
            return None;
        }
        Some(decoded)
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
            self.metrics.inc_cluster_fallback("cache");
            return;
        };

        let fresh_remaining = entry.expires_at.saturating_duration_since(now_inst);
        let swr_remaining = total_remaining.saturating_sub(fresh_remaining);

        let encoded = encode_entry(entry.status, &entry.headers, &entry.body, swr_remaining);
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
        let swr = Duration::from_secs(15);

        let encoded = encode_entry(StatusCode::CREATED, &headers, &body, swr);
        assert_eq!(encoded.first().copied(), Some(2), "leading version byte 2");

        // Fresh decode: remaining PTTL = 21s, SWR = 15s -> fresh_for = 6s, stale_for = 15s
        let decoded =
            decode_entry(&encoded, Duration::from_secs(21)).expect("fresh entry must decode");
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

        // Stale decode: remaining PTTL = 12.5s <= SWR 15s -> fresh_for = 0, stale_for = 12.5s
        let decoded_stale =
            decode_entry(&encoded, Duration::from_millis(12_500)).expect("stale entry must decode");
        assert_eq!(decoded_stale.fresh_for, Duration::ZERO);
        assert_eq!(decoded_stale.stale_for, Duration::from_millis(12_500));

        // Zero SWR: all remaining PTTL is fresh
        let encoded_no_swr = encode_entry(StatusCode::OK, &headers, &body, Duration::ZERO);
        let decoded_no_swr =
            decode_entry(&encoded_no_swr, Duration::from_secs(7)).expect("zero-swr entry");
        assert_eq!(decoded_no_swr.fresh_for, Duration::from_secs(7));
        assert_eq!(decoded_no_swr.stale_for, Duration::ZERO);

        // Zero remaining PTTL -> None
        assert!(decode_entry(&encoded, Duration::ZERO).is_none());

        // Legacy v1 and other wrong version bytes -> None
        let mut wrong_ver = encoded.to_vec();
        for bad_ver in [0u8, 1, 3, 255] {
            wrong_ver[0] = bad_ver;
            assert!(
                decode_entry(&wrong_ver, Duration::from_secs(21)).is_none(),
                "version byte {bad_ver} must be rejected"
            );
        }

        // Every truncated prefix -> None
        for cut in 0..encoded.len() {
            assert!(
                decode_entry(&encoded[..cut], Duration::from_secs(21)).is_none(),
                "truncated buffer of len {cut} must return None"
            );
        }

        // Trailing garbage -> None
        let mut extra = encoded.to_vec();
        extra.push(0x42);
        assert!(decode_entry(&extra, Duration::from_secs(21)).is_none());
    }
}
