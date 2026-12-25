use crate::cluster::store::L2;
use crate::cluster::{id_hash, ClusterHandle, RedisStore};
use crate::middleware::cache::{CachedResponse, MAX_SINGLE_ENTRY_CAP_BYTES};
use bytes::{BufMut, Bytes, BytesMut};
use http::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_RANGE};
use http::StatusCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ENTRY_VERSION: u8 = 3;
const FLAG_ALLOW_SHARED_WITH_AUTH: u8 = 1 << 0;
const FLAG_MUST_REVALIDATE: u8 = 1 << 1;
const KNOWN_FLAGS_MASK: u8 = FLAG_ALLOW_SHARED_WITH_AUTH | FLAG_MUST_REVALIDATE;

/// Decoded L2 response cache entry with relative remaining deadlines and exact RFC 9111 metadata.
#[derive(Debug, Clone)]
pub struct L2Entry {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub fresh_for: Duration,
    pub stale_for: Duration,
    pub age_secs: u64,
    pub allow_shared_with_auth: bool,
    pub must_revalidate: bool,
}

fn read_u8(cur: &mut &[u8]) -> Option<u8> {
    let (&head, rest) = cur.split_first()?;
    *cur = rest;
    Some(head)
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

/// RFC 9111 metadata serialized alongside a version-3 L2 response cache entry.
#[derive(Debug, Clone, Copy, Default)]
pub struct EncodedCacheMeta {
    pub swr: Duration,
    pub total_px: Duration,
    pub age_at_write_secs: u64,
    pub allow_shared_with_auth: bool,
    pub must_revalidate: bool,
}

/// Encode a cached response with relative stale-while-revalidate duration (ms) and leading version byte `3`.
/// Total remaining lifetime is tracked exclusively by Redis `PX`/`PTTL` so pods never compare wall clocks.
pub fn encode_entry(status: StatusCode, headers: &HeaderMap, body: &Bytes, swr: Duration) -> Bytes {
    encode_entry_with_metadata(
        status,
        headers,
        body,
        EncodedCacheMeta {
            swr,
            ..EncodedCacheMeta::default()
        },
    )
}

/// Encode a version-3 L2 response cache entry preserving exact RFC 9111 metadata (`total_px`,
/// `age_at_write_secs`, `allow_shared_with_auth`, `must_revalidate`) across pods.
pub fn encode_entry_with_metadata(
    status: StatusCode,
    headers: &HeaderMap,
    body: &Bytes,
    meta: EncodedCacheMeta,
) -> Bytes {
    let EncodedCacheMeta {
        swr,
        total_px,
        age_at_write_secs,
        allow_shared_with_auth,
        must_revalidate,
    } = meta;
    let swr_ms = if must_revalidate {
        0u64
    } else {
        u64::try_from(swr.as_millis()).unwrap_or(u64::MAX)
    };
    let total_px_ms = u64::try_from(total_px.as_millis()).unwrap_or(u64::MAX);
    let mut flags = 0u8;
    if allow_shared_with_auth {
        flags |= FLAG_ALLOW_SHARED_WITH_AUTH;
    }
    if must_revalidate {
        flags |= FLAG_MUST_REVALIDATE;
    }
    let headers_wire_bytes: usize = headers
        .iter()
        .map(|(k, v)| 8 + k.as_str().len() + v.as_bytes().len())
        .sum();
    let total_len = 1 + 2 + 8 + 8 + 8 + 1 + 4 + headers_wire_bytes + 4 + body.len();

    let mut buf = BytesMut::with_capacity(total_len);
    buf.put_u8(ENTRY_VERSION);
    buf.put_u16(status.as_u16());
    buf.put_u64(swr_ms);
    buf.put_u64(total_px_ms);
    buf.put_u64(age_at_write_secs);
    buf.put_u8(flags);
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
/// Returns `None` on zero `remaining_pttl`, unknown version/flags, or malformed/truncated input.
pub fn decode_entry(raw: &[u8], remaining_pttl: Duration) -> Option<L2Entry> {
    if remaining_pttl.is_zero() {
        return None;
    }
    let (&version, mut cur) = raw.split_first()?;
    if version != ENTRY_VERSION {
        return None;
    }

    let status = StatusCode::from_u16(read_u16(&mut cur)?).ok()?;
    // RFC 9111 §3.3: L2 response cache only stores full 2xx representations, never 206 Partial Content.
    if !status.is_success() || status == StatusCode::PARTIAL_CONTENT {
        return None;
    }
    let swr_ms = read_u64(&mut cur)?;
    let total_px_ms = read_u64(&mut cur)?;
    let age_at_write_secs = read_u64(&mut cur)?;
    let flags = read_u8(&mut cur)?;
    if flags & !KNOWN_FLAGS_MASK != 0 {
        return None;
    }
    let allow_shared_with_auth = flags & FLAG_ALLOW_SHARED_WITH_AUTH != 0;
    let must_revalidate = flags & FLAG_MUST_REVALIDATE != 0;

    const MAX_L2_HEADERS: usize = 1024;
    let header_count = read_u32(&mut cur)? as usize;
    if header_count > MAX_L2_HEADERS || header_count.saturating_mul(8) > cur.len() {
        return None;
    }

    let mut headers = HeaderMap::with_capacity(header_count.min(64));
    for _ in 0..header_count {
        let name_len = read_u32(&mut cur)? as usize;
        let name_bytes = read_bytes(&mut cur, name_len)?;
        let val_len = read_u32(&mut cur)? as usize;
        let val_bytes = read_bytes(&mut cur, val_len)?;

        let name = HeaderName::from_bytes(name_bytes).ok()?;
        if name == CONTENT_RANGE {
            return None;
        }
        let val = HeaderValue::from_bytes(val_bytes).ok()?;
        headers.try_append(name, val).ok()?;
    }

    let body_len = read_u32(&mut cur)? as usize;
    let body_bytes = read_bytes(&mut cur, body_len)?;
    if !cur.is_empty() {
        return None;
    }

    let swr = if must_revalidate {
        Duration::ZERO
    } else {
        Duration::from_millis(swr_ms)
    };
    let fresh_for = remaining_pttl.saturating_sub(swr);
    let stale_for = remaining_pttl.min(swr);
    let elapsed_in_l2_secs = Duration::from_millis(total_px_ms)
        .saturating_sub(remaining_pttl)
        .as_secs();
    let age_secs = age_at_write_secs.saturating_add(elapsed_in_l2_secs);

    Some(L2Entry {
        status,
        headers,
        body: Bytes::copy_from_slice(body_bytes),
        fresh_for,
        stale_for,
        age_secs,
        allow_shared_with_auth,
        must_revalidate,
    })
}

/// Shared Redis-backed L2 response cache scoped to an endpoint config fingerprint and Axle version.
pub struct ClusterCache {
    store: Arc<RedisStore>,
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
            id,
            // None is larger on any node, as only what the local cache has taken is written.
            max_entry_bytes: max_entry_bytes.min(MAX_SINGLE_ENTRY_CAP_BYTES),
        })
    }

    fn redis_key(&self, cache_key: &str) -> String {
        let suffix = format!(":{}", crate::util::sha256_hex(cache_key.as_bytes()));
        self.store.key("rc", &self.id, &suffix)
    }

    /// With modest room for headers and framing.
    fn max_value_bytes(&self) -> usize {
        self.max_entry_bytes + 64 * 1024
    }

    /// Fetch and decode a cached response from L2 using pipelined `GETRANGE` + `PTTL`.
    /// Returns `None` on miss, corruption, expiry, or Redis unavailability
    /// (recording a `cache` fallback metric on unavailability).
    pub async fn get(&self, cache_key: &str) -> Option<L2Entry> {
        let key = || self.redis_key(cache_key);
        let found = self
            .store
            .get_l2_with_fallback(L2::Responses, key, self.max_value_bytes());
        let (raw, remaining_pttl) = found.await?;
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
        let fresh_remaining = entry.expires_at.saturating_duration_since(now_inst);
        let swr_remaining = if entry.must_revalidate {
            Duration::ZERO
        } else {
            total_remaining.saturating_sub(fresh_remaining)
        };
        let age_at_write = entry.current_age_secs();
        let allow_shared_with_auth = entry.allow_shared_with_auth;
        let must_revalidate = entry.must_revalidate;

        self.store.put_l2_detached(
            L2::Responses,
            || self.redis_key(cache_key),
            || {
                let encoded = encode_entry_with_metadata(
                    entry.status,
                    &entry.headers,
                    &entry.body,
                    EncodedCacheMeta {
                        swr: swr_remaining,
                        total_px: total_remaining,
                        age_at_write_secs: age_at_write,
                        allow_shared_with_auth,
                        must_revalidate,
                    },
                );
                (encoded.len() <= self.max_value_bytes()).then_some(encoded)
            },
            entry.body.len(),
            total_remaining,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::{HeaderName, HeaderValue};

    #[test]
    fn a_large_limit_does_not_reserve_more_than_an_entry_can_have() {
        let cfg = crate::config::ClusterConfig {
            enabled: true,
            redis: crate::config::ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let metrics = Arc::new(crate::metrics::Metrics::new());
        let handle = ClusterHandle::prepare(&cfg, metrics).unwrap();
        const MIB: usize = 1024 * 1024;
        for (configured, expected) in [(MIB, MIB), (100 * MIB, 2 * MIB), (usize::MAX, 2 * MIB)] {
            let cache = ClusterCache::new(&handle, "endpoint", configured);
            assert_eq!(cache.max_value_bytes(), expected + 64 * 1024);
        }
    }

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
        assert_eq!(encoded.first().copied(), Some(3), "leading version byte 3");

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

        // Legacy v1/v2 and other wrong version bytes -> None
        let mut wrong_ver = encoded.to_vec();
        for bad_ver in [0u8, 1, 2, 4, 255] {
            wrong_ver[0] = bad_ver;
            assert!(
                decode_entry(&wrong_ver, Duration::from_secs(21)).is_none(),
                "version byte {bad_ver} must be rejected"
            );
        }

        // Metadata roundtrip: exact Age across both fresh and stale windows + auth/must-revalidate flags
        let meta_enc = encode_entry_with_metadata(
            StatusCode::OK,
            &headers,
            &body,
            EncodedCacheMeta {
                swr: Duration::from_secs(60),
                total_px: Duration::from_secs(70), // 10s fresh + 60s swr
                age_at_write_secs: 5,
                allow_shared_with_auth: true,
                must_revalidate: false,
            },
        );
        // At t=+40s (remaining_pttl = 30s -> inside SWR window): age = 5 + (70 - 30) = 45
        let meta_stale =
            decode_entry(&meta_enc, Duration::from_secs(30)).expect("stale meta entry");
        assert_eq!(meta_stale.fresh_for, Duration::ZERO);
        assert_eq!(meta_stale.stale_for, Duration::from_secs(30));
        assert_eq!(meta_stale.age_secs, 45);
        assert!(meta_stale.allow_shared_with_auth);
        assert!(!meta_stale.must_revalidate);

        // must_revalidate forces swr = 0 even if non-zero swr was passed
        let mr_enc = encode_entry_with_metadata(
            StatusCode::OK,
            &headers,
            &body,
            EncodedCacheMeta {
                swr: Duration::from_secs(60),
                total_px: Duration::from_secs(10),
                age_at_write_secs: 2,
                allow_shared_with_auth: true,
                must_revalidate: true,
            },
        );
        let mr_dec = decode_entry(&mr_enc, Duration::from_secs(9)).expect("must-revalidate entry");
        assert_eq!(mr_dec.fresh_for, Duration::from_secs(9));
        assert_eq!(mr_dec.stale_for, Duration::ZERO);
        assert_eq!(mr_dec.age_secs, 3);
        assert!(mr_dec.must_revalidate);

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

        // RFC 9111 §3.3: 206 Partial Content and Content-Range entries are always rejected on decode
        let partial_status =
            encode_entry(StatusCode::PARTIAL_CONTENT, &headers, &body, Duration::ZERO);
        assert!(decode_entry(&partial_status, Duration::from_secs(21)).is_none());

        let mut cr_headers = headers.clone();
        cr_headers.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 0-7/100"));
        let partial_hdr = encode_entry(StatusCode::OK, &cr_headers, &body, Duration::ZERO);
        assert!(decode_entry(&partial_hdr, Duration::from_secs(21)).is_none());
    }
}
