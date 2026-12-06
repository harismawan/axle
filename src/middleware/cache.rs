use crate::middleware::compression::{
    CompiledCompression, Encoding, COMPRESS_OFFLOAD_THRESHOLD,
};
use bytes::Bytes;
use dashmap::DashMap;
use http::header::HeaderMap;
use http::StatusCode;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const MAX_CACHE_ENTRIES: usize = 10_000;
const MAX_SINGLE_ENTRY_CAP_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard per-entry cap
const FIXED_ENTRY_OVERHEAD_BYTES: usize = 128;

pub struct CachedResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub expires_at: Instant,
    generation: u64,
    base_bytes: usize,
    extra_bytes: AtomicUsize,
    cache_bytes: Arc<AtomicUsize>,
    gzip_body: OnceLock<Option<Bytes>>,
    br_body: OnceLock<Option<Bytes>>,
}

impl CachedResponse {
    #[inline]
    fn total_bytes(&self) -> usize {
        self.base_bytes + self.extra_bytes.load(Ordering::Relaxed)
    }

    /// Lazily compress & memoize this cached response for `enc` so subsequent cache HITs are zero-copy.
    #[inline]
    pub fn get_or_compress(&self, comp: &CompiledCompression, enc: Encoding) -> Option<Bytes> {
        let slot = match enc {
            Encoding::Gzip => &self.gzip_body,
            Encoding::Brotli => &self.br_body,
        };
        slot.get_or_init(|| {
            let compressed = comp.compress_bytes(enc, &self.body);
            if let Some(ref b) = compressed {
                self.extra_bytes.fetch_add(b.len(), Ordering::Relaxed);
                self.cache_bytes.fetch_add(b.len(), Ordering::Relaxed);
            }
            compressed
        })
        .clone()
    }

    /// Async variant of `get_or_compress` that offloads compression to `spawn_blocking`
    /// when the uncached compressed variant is >= `COMPRESS_OFFLOAD_THRESHOLD` (64 KiB).
    pub async fn get_or_compress_async(
        &self,
        comp: &CompiledCompression,
        enc: Encoding,
    ) -> Option<Bytes> {
        let slot = match enc {
            Encoding::Gzip => &self.gzip_body,
            Encoding::Brotli => &self.br_body,
        };
        if let Some(existing) = slot.get() {
            return existing.clone();
        }
        if self.body.len() < COMPRESS_OFFLOAD_THRESHOLD {
            return self.get_or_compress(comp, enc);
        }
        let compressed = CompiledCompression::compress_bytes_async(enc, self.body.clone()).await;
        if slot.set(compressed).is_ok() {
            if let Some(Some(b)) = slot.get() {
                self.extra_bytes.fetch_add(b.len(), Ordering::Relaxed);
                self.cache_bytes.fetch_add(b.len(), Ordering::Relaxed);
            }
        }
        slot.get().cloned().flatten()
    }
}

pub struct ResponseCache {
    ttl: Duration,
    max_entries: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
    current_bytes: Arc<AtomicUsize>,
    next_gen: AtomicU64,
    entries: DashMap<String, Arc<CachedResponse>>,
    /// FIFO insertion order `(key, generation)` for O(1) amortized eviction.
    evict_queue: Mutex<VecDeque<(String, u64)>>,
}

fn estimate_entry_bytes(key: &str, headers: &HeaderMap, body: &Bytes) -> usize {
    let hdr_bytes: usize = headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 16)
        .sum();
    FIXED_ENTRY_OVERHEAD_BYTES + key.len() + hdr_bytes + body.len()
}

impl ResponseCache {
    pub fn new(ttl: Duration, max_bytes: usize) -> Self {
        Self::with_limits(ttl, MAX_CACHE_ENTRIES, max_bytes)
    }

    pub fn with_limits(ttl: Duration, max_entries: usize, max_bytes: usize) -> Self {
        let max_bytes = max_bytes.max(1);
        let max_entries = max_entries.max(1);
        // Single response body must not exceed min(2 MiB, max_bytes / 4) (at least 1 byte)
        let max_entry_bytes = (max_bytes / 4).clamp(1, MAX_SINGLE_ENTRY_CAP_BYTES);
        Self {
            ttl,
            max_entries,
            max_bytes,
            max_entry_bytes,
            current_bytes: Arc::new(AtomicUsize::new(0)),
            next_gen: AtomicU64::new(1),
            entries: DashMap::with_capacity(max_entries.min(256)),
            evict_queue: Mutex::new(VecDeque::with_capacity(max_entries.min(256))),
        }
    }

    #[inline]
    pub fn max_entry_bytes(&self) -> usize {
        self.max_entry_bytes
    }

    #[inline]
    pub fn current_bytes(&self) -> usize {
        self.current_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<Arc<CachedResponse>> {
        let now = Instant::now();
        let expired_gen = {
            let entry = self.entries.get(key)?;
            if entry.expires_at > now {
                return Some(Arc::clone(entry.value()));
            }
            entry.generation
        };
        // Lazily remove expired entry and reclaim its byte accounting
        if let Some((_, old)) = self
            .entries
            .remove_if(key, |_, v| v.generation == expired_gen)
        {
            self.sub_bytes(old.total_bytes());
        }
        None
    }

    pub fn insert(&self, key: String, status: StatusCode, headers: HeaderMap, body: Bytes) {
        if body.len() > self.max_entry_bytes {
            return;
        }
        let base_bytes = estimate_entry_bytes(&key, &headers, &body);
        if base_bytes > self.max_bytes {
            return;
        }

        let now = Instant::now();
        let gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
        let new_entry = Arc::new(CachedResponse {
            status,
            headers,
            body,
            expires_at: now + self.ttl,
            generation: gen,
            base_bytes,
            extra_bytes: AtomicUsize::new(0),
            cache_bytes: Arc::clone(&self.current_bytes),
            gzip_body: OnceLock::new(),
            br_body: OnceLock::new(),
        });

        let mut queue = self.evict_queue.lock();

        // Remove any prior version of the same key so byte accounting stays exact
        if let Some(prev) = self.entries.insert(key.clone(), new_entry) {
            self.sub_bytes(prev.total_bytes());
        }
        self.current_bytes.fetch_add(base_bytes, Ordering::Relaxed);
        queue.push_back((key, gen));

        // O(1) amortized eviction: pop oldest entries until both byte budget and entry cap hold
        while self.current_bytes.load(Ordering::Relaxed) > self.max_bytes
            || self.entries.len() > self.max_entries
        {
            let Some((old_key, old_gen)) = queue.pop_front() else {
                break;
            };
            // Do not evict the entry we just inserted
            if old_gen == gen {
                queue.push_back((old_key, old_gen));
                break;
            }
            if let Some((_, removed)) = self
                .entries
                .remove_if(&old_key, |_, v| v.generation == old_gen)
            {
                self.sub_bytes(removed.total_bytes());
            }
        }

        // Bound stale queue growth from overwritten/expired keys (O(1) amortized)
        while queue.len() > self.max_entries.saturating_mul(2) {
            let Some((old_key, old_gen)) = queue.pop_front() else {
                break;
            };
            if let Some((_, removed)) = self
                .entries
                .remove_if(&old_key, |_, v| v.generation == old_gen)
            {
                self.sub_bytes(removed.total_bytes());
            }
        }
    }

    #[inline]
    fn sub_bytes(&self, amount: usize) {
        let mut cur = self.current_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(amount);
            match self.current_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_entries_exceeding_per_entry_limit() {
        // max_bytes = 4096 => max_entry_bytes = 1024
        let cache = ResponseCache::with_limits(Duration::from_secs(60), 100, 4096);
        assert_eq!(cache.max_entry_bytes(), 1024);

        let too_big = Bytes::from(vec![b'a'; 1025]);
        cache.insert("big".into(), StatusCode::OK, HeaderMap::new(), too_big);
        assert!(cache.get("big").is_none());
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.current_bytes(), 0);

        let fits = Bytes::from(vec![b'b'; 512]);
        cache.insert("ok".into(), StatusCode::OK, HeaderMap::new(), fits);
        assert!(cache.get("ok").is_some());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn evicts_oldest_entries_to_stay_within_byte_budget() {
        // max_bytes = 2000 => max_entry_bytes = 500
        let cache = ResponseCache::with_limits(Duration::from_secs(60), 100, 2000);
        for i in 0..10 {
            let body = Bytes::from(vec![b'x'; 450]);
            cache.insert(format!("k{i}"), StatusCode::OK, HeaderMap::new(), body);
            assert!(
                cache.current_bytes() <= 2000,
                "byte budget exceeded at i={i}: {}",
                cache.current_bytes()
            );
        }
        // Oldest keys evicted, newest key present
        assert!(cache.get("k0").is_none());
        assert!(cache.get("k1").is_none());
        assert!(cache.get("k9").is_some());
    }

    #[test]
    fn respects_max_entries_cap_with_fifo_eviction() {
        let cache = ResponseCache::with_limits(Duration::from_secs(60), 3, 64 * 1024);
        for i in 0..5 {
            cache.insert(
                format!("k{i}"),
                StatusCode::OK,
                HeaderMap::new(),
                Bytes::from_static(b"ok"),
            );
        }
        assert_eq!(cache.len(), 3);
        assert!(cache.get("k0").is_none());
        assert!(cache.get("k1").is_none());
        assert!(cache.get("k2").is_some());
        assert!(cache.get("k4").is_some());
    }
}
