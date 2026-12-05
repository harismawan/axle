use crate::middleware::compression::{CompiledCompression, Encoding};
use bytes::Bytes;
use dashmap::DashMap;
use http::header::HeaderMap;
use http::StatusCode;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const MAX_CACHE_ENTRIES: usize = 10_000;

pub struct CachedResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub expires_at: Instant,
    gzip_body: OnceLock<Option<Bytes>>,
    br_body: OnceLock<Option<Bytes>>,
}

impl CachedResponse {
    /// Lazily compress & memoize this cached response for `enc` so subsequent cache HITs are zero-copy.
    #[inline]
    pub fn get_or_compress(&self, comp: &CompiledCompression, enc: Encoding) -> Option<Bytes> {
        let slot = match enc {
            Encoding::Gzip => &self.gzip_body,
            Encoding::Brotli => &self.br_body,
        };
        slot.get_or_init(|| comp.compress_bytes(enc, &self.body))
            .clone()
    }
}

pub struct ResponseCache {
    ttl: Duration,
    entries: DashMap<String, Arc<CachedResponse>>,
}

impl ResponseCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: DashMap::with_capacity(256),
        }
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<Arc<CachedResponse>> {
        let now = Instant::now();
        if let Some(entry) = self.entries.get(key) {
            if entry.expires_at > now {
                return Some(Arc::clone(entry.value()));
            }
        }
        // Lazily remove expired key
        self.entries.remove(key);
        None
    }

    pub fn insert(&self, key: String, status: StatusCode, headers: HeaderMap, body: Bytes) {
        let now = Instant::now();
        if self.entries.len() >= MAX_CACHE_ENTRIES {
            self.entries.retain(|_, v| v.expires_at > now);
            if self.entries.len() >= MAX_CACHE_ENTRIES {
                return;
            }
        }

        self.entries.insert(
            key,
            Arc::new(CachedResponse {
                status,
                headers,
                body,
                expires_at: now + self.ttl,
                gzip_body: OnceLock::new(),
                br_body: OnceLock::new(),
            }),
        );
    }
}
