//! High-performance, security-hardened static file and SPA server for Axle endpoints.
//!
//! Features:
//! - Strict path normalization, percent-decoding, dotfile blocking (`allow_hidden: false`,
//!   enforced on both URL segments and post-canonicalization symlink targets), and symlink
//!   containment via `canonicalize` against a compile-time canonical `root`.
//! - Optional SPA fallback (`try_files $uri $uri/ /index.html`) that never shadows missing files
//!   under `immutable_prefixes` (e.g. `/assets/`) or hidden/traversal paths.
//! - Strong/weak `ETag` (`"<len>-<secs>-<nanos>"`), RFC 7231 `Last-Modified`, quote-aware
//!   `If-None-Match` / `If-Modified-Since` → `304 Not Modified` conditional responses, and
//!   RFC 9110 single-range HTTP byte ranges (`Accept-Ranges: bytes`, `Range`, `If-Range`,
//!   `206 Partial Content`, `416 Range Not Satisfiable`) across both cached and streamed files.
//! - Ordered `Accept-Encoding` pre-compressed `.br` / `.gz` sidecar support (`precompressed: true`)
//!   with freshness checks and in-memory caching, plus seamless integration with Axle's
//!   `CompiledCompression` (coalesced via `tokio::sync::OnceCell` and strictly charged to the
//!   bounded `max_memory_cache_bytes` budget).
//! - Direct 64 KiB streaming (`StaticFileStream`) for large files (`> 4 MiB`) with exact
//!   `SizeHint` and mid-stream truncation error reporting.

use crate::config::compiled::normalize_k8s_prefix;
use crate::config::{ConfigError, PathType, StaticFilesConfig};
use crate::middleware::compression::{ensure_vary_accept_encoding, CompiledCompression, Encoding};
use crate::proxy::l7::fast_http1::ProxyBodyError;
use crate::proxy::l7::{error_json, full_body, ProxyBody};
use crate::sharded_map::FastShardedMap;
use bytes::{Bytes, BytesMut};
use http::header::{
    HeaderMap, HeaderValue, ACCEPT_RANGES, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, LAST_MODIFIED,
    RANGE, VARY,
};
use http::{Method, Response, StatusCode};
use hyper::body::{Body, Frame, SizeHint};
use smallvec::SmallVec;
use std::collections::hash_map::Entry;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::UNIX_EPOCH;
use tokio::io::{AsyncRead, AsyncSeekExt, ReadBuf};
use tokio::sync::OnceCell;

/// Files up to 4 MiB are read into `Bytes` (eligible for on-the-fly compression); larger files
/// stream directly from disk in 64 KiB chunks.
const MAX_BUFFERED_STATIC_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum single-file size stored inside the bounded in-memory cache (1 MiB).
const MAX_MEM_CACHE_ENTRY_BYTES: usize = 1024 * 1024;
/// Stream chunk size for large static files.
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
/// Hard cap on distinct cached entries to bound map metadata overhead.
const MAX_MEM_CACHE_ENTRIES: usize = 4_096;
/// Maximum normalized URL key length cached in `StaticMemoryCache::routes`.
const MAX_ROUTE_CACHE_KEY_BYTES: usize = 512;
/// Short stat-revalidation window for hot in-memory cached static routes (avoids spawning
/// blocking-pool threads for `canonicalize`/`stat` on every request while still picking up file
/// updates within 1 second; only used when file bytes also hit `mem_cache.entries`, and disabled
/// whenever `max_memory_cache_bytes == 0`).
const STAT_REVALIDATE_TTL: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

impl FileFingerprint {
    fn from_meta(meta: &fs::Metadata) -> Self {
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
        Self {
            len: meta.len(),
            mtime_secs,
            mtime_nanos,
        }
    }

    fn etag_headers(self) -> (HeaderValue, HeaderValue) {
        let mut strong = String::with_capacity(36);
        let _ = write!(
            strong,
            "\"{:x}-{:x}-{:x}\"",
            self.len, self.mtime_secs, self.mtime_nanos
        );
        let mut weak = String::with_capacity(strong.len() + 2);
        weak.push_str("W/");
        weak.push_str(&strong);
        (
            HeaderValue::from_str(&strong).unwrap_or_else(|_| HeaderValue::from_static("\"0\"")),
            HeaderValue::from_str(&weak).unwrap_or_else(|_| HeaderValue::from_static("W/\"0\"")),
        )
    }

    fn last_modified_header(self) -> Option<HeaderValue> {
        if self.mtime_secs == 0 {
            return None;
        }
        HeaderValue::from_str(&format_http_date(self.mtime_secs)).ok()
    }
}

struct CachedStaticFile {
    fp: FileFingerprint,
    bytes: Bytes,
    content_length: HeaderValue,
    etag: HeaderValue,
    weak_etag: HeaderValue,
    last_modified: Option<HeaderValue>,
    gzip: OnceCell<Option<(Bytes, HeaderValue)>>,
    brotli: OnceCell<Option<(Bytes, HeaderValue)>>,
    /// Total bytes charged to `StaticMemoryCache::total_bytes` for this entry (raw + memoized
    /// gzip/brotli). Released atomically in `Drop` so no eviction, replacement, or concurrent race
    /// can ever leak or undercount the cache budget.
    charged_bytes: AtomicUsize,
    budget: Option<Arc<StaticCacheBudget>>,
}

impl Drop for CachedStaticFile {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            let charged = self.charged_bytes.swap(0, Ordering::Relaxed);
            if charged > 0 {
                budget.release(charged);
            }
        }
    }
}

struct StaticCacheBudget {
    total_bytes: AtomicUsize,
    max_bytes: usize,
}

impl StaticCacheBudget {
    fn try_reserve(&self, delta: usize) -> bool {
        if delta == 0 {
            return true;
        }
        let mut cur = self.total_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(delta) else {
                return false;
            };
            if next > self.max_bytes {
                return false;
            }
            match self.total_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self, delta: usize) {
        if delta == 0 {
            return;
        }
        let mut cur = self.total_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(delta);
            match self.total_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

type SidecarEntry = (Encoding, PathBuf, FileFingerprint);
type SidecarList = SmallVec<[SidecarEntry; 2]>;

struct CachedRouteEntry {
    path: PathBuf,
    fp: FileFingerprint,
    is_spa_fallback: bool,
    sidecars: SidecarList,
    content_type: HeaderValue,
    is_immutable: bool,
    orig_last_modified: Option<HeaderValue>,
    checked_at: std::time::Instant,
}

struct StaticMemoryCache {
    /// Only verified existing files inside `canonical_root` (bounded by `MAX_MEM_CACHE_ENTRIES`)
    /// are ever inserted into `entries` and `routes`, so `FastShardedMap` is safe from HashDoS.
    entries: FastShardedMap<PathBuf, Arc<CachedStaticFile>>,
    routes: FastShardedMap<String, Arc<CachedRouteEntry>>,
    budget: Arc<StaticCacheBudget>,
    entry_evict_cursor: AtomicUsize,
    route_evict_cursor: AtomicUsize,
    route_evicting: AtomicBool,
}

impl StaticMemoryCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: FastShardedMap::with_capacity(64),
            routes: FastShardedMap::with_capacity(64),
            budget: Arc::new(StaticCacheBudget {
                total_bytes: AtomicUsize::new(0),
                max_bytes,
            }),
            entry_evict_cursor: AtomicUsize::new(0),
            route_evict_cursor: AtomicUsize::new(0),
            route_evicting: AtomicBool::new(false),
        }
    }

    #[inline]
    fn get_fresh_route(&self, url_key: &str) -> Option<Arc<CachedRouteEntry>> {
        let entry = self.routes.get(url_key)?;
        if entry.checked_at.elapsed() < STAT_REVALIDATE_TTL {
            Some(Arc::clone(&entry))
        } else {
            None
        }
    }

    fn remove_route(&self, url_key: &str) {
        let _ = self.routes.remove(url_key);
    }

    fn insert_route(&self, url_key: String, route: CachedRouteEntry) {
        if route.is_spa_fallback || url_key.len() > MAX_ROUTE_CACHE_KEY_BYTES {
            return;
        }
        if self.routes.len() >= MAX_MEM_CACHE_ENTRIES {
            // Single-flight eviction guard so concurrent bursts never pile up write-locking shards.
            if self
                .route_evicting
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                struct ClearFlag<'a>(&'a AtomicBool);
                impl Drop for ClearFlag<'_> {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::Release);
                    }
                }
                let _guard = ClearFlag(&self.route_evicting);
                let start = self.route_evict_cursor.fetch_add(1, Ordering::Relaxed);
                let removed = std::cell::Cell::new(0usize);
                self.routes.retain_from(
                    start,
                    |_, v| {
                        let cur = removed.get();
                        if v.checked_at.elapsed() >= STAT_REVALIDATE_TTL || cur < 64 {
                            removed.set(cur + 1);
                            false
                        } else {
                            true
                        }
                    },
                    || removed.get() >= 64,
                );
            }
            if self.routes.len() >= MAX_MEM_CACHE_ENTRIES {
                return;
            }
        }
        self.routes.insert(url_key, Arc::new(route));
    }

    fn get_fresh(&self, path: &Path, fp: FileFingerprint) -> Option<Arc<CachedStaticFile>> {
        let entry = self.entries.get(path)?;
        if entry.fp == fp {
            Some(Arc::clone(&entry))
        } else {
            None
        }
    }

    fn remove(&self, path: &Path) {
        let _ = self.entries.remove(path);
    }

    /// Charge `extra_bytes` (e.g. memoized gzip/brotli variant) to `entry`'s tracked budget.
    fn try_charge_variant(&self, entry: &CachedStaticFile, extra_bytes: usize) -> bool {
        if entry.budget.is_none() {
            return false;
        }
        if self.budget.try_reserve(extra_bytes) {
            entry
                .charged_bytes
                .fetch_add(extra_bytes, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Atomically insert or replace `entry` under the shard write lock. Because each
    /// `CachedStaticFile` releases its own `charged_bytes` on `Drop`, budget accounting is exact
    /// even under concurrent replacements and evictions.
    fn insert(&self, path: PathBuf, mut entry: CachedStaticFile) -> Arc<CachedStaticFile> {
        let new_size = entry.bytes.len();
        if new_size > MAX_MEM_CACHE_ENTRY_BYTES || new_size > self.budget.max_bytes {
            return Arc::new(entry);
        }

        // Re-check before evicting so concurrent cold-miss stampedes never evict unrelated hot
        // entries just to allocate a duplicate that `Entry::Occupied` would immediately drop.
        if let Some(hit) = self.get_fresh(&path, entry.fp) {
            return hit;
        }

        // Fast eviction if map or byte budget is saturated so hot bundles can always enter.
        if self.entries.len() >= MAX_MEM_CACHE_ENTRIES
            || self
                .budget
                .total_bytes
                .load(Ordering::Relaxed)
                .saturating_add(new_size)
                > self.budget.max_bytes
        {
            self.evict_for(new_size);
        }

        if !self.budget.try_reserve(new_size) {
            return Arc::new(entry);
        }
        entry.charged_bytes = AtomicUsize::new(new_size);
        entry.budget = Some(Arc::clone(&self.budget));
        let arc = Arc::new(entry);

        // Perform atomic shard-locked check/insert. If an identical fresh entry already won the
        // race, reuse it and drop our duplicate (which immediately releases `new_size`).
        let stored = self.entries.with_entry(path, |map_entry| match map_entry {
            Entry::Occupied(mut occ) => {
                if occ.get().fp == arc.fp {
                    Arc::clone(occ.get())
                } else {
                    let _old = occ.insert(Arc::clone(&arc));
                    Arc::clone(&arc)
                }
            }
            Entry::Vacant(vac) => {
                if self.entries.len() >= MAX_MEM_CACHE_ENTRIES {
                    Arc::clone(&arc)
                } else {
                    vac.insert(Arc::clone(&arc));
                    Arc::clone(&arc)
                }
            }
        });
        stored
    }

    /// Evict entries across rotating shards until at least `needed` bytes and an entry slot are
    /// freed (bounded sweep, tracking freed bytes & entry count locally so eviction never reads
    /// stale shard lengths or starves shard 0).
    fn evict_for(&self, needed: usize) {
        let cur_bytes = self.budget.total_bytes.load(Ordering::Relaxed);
        let needed_bytes = cur_bytes
            .saturating_add(needed)
            .saturating_sub(self.budget.max_bytes);
        let approx_len = std::cell::Cell::new(self.entries.len());
        let freed_bytes = std::cell::Cell::new(0usize);
        let evicted = std::cell::Cell::new(0usize);
        let start = self.entry_evict_cursor.fetch_add(1, Ordering::Relaxed);
        self.entries.retain_from(
            start,
            |_, v| {
                let ev = evicted.get();
                let need_more_bytes = freed_bytes.get() < needed_bytes;
                let need_more_slots = approx_len.get() >= MAX_MEM_CACHE_ENTRIES;
                if (need_more_bytes || need_more_slots) && ev < 64 {
                    freed_bytes.set(
                        freed_bytes
                            .get()
                            .saturating_add(v.charged_bytes.load(Ordering::Relaxed)),
                    );
                    approx_len.set(approx_len.get().saturating_sub(1));
                    evicted.set(ev + 1);
                    false
                } else {
                    true
                }
            },
            || {
                evicted.get() >= 64
                    || (freed_bytes.get() >= needed_bytes
                        && approx_len.get() < MAX_MEM_CACHE_ENTRIES)
            },
        );
    }
}

/// Streaming `hyper::body::Body` for large static files (`> 4 MiB`), reading 64 KiB chunks directly
/// from `tokio::fs::File` with backpressure, exact `SizeHint`, and mid-stream truncation errors.
pub struct StaticFileStream {
    file: tokio::fs::File,
    buf: BytesMut,
    remaining: u64,
}

impl StaticFileStream {
    fn new(file: tokio::fs::File, len: u64) -> Self {
        let init_cap = (STREAM_CHUNK_BYTES as u64).min(len).max(1) as usize;
        Self {
            file,
            buf: BytesMut::with_capacity(init_cap),
            remaining: len,
        }
    }
}

impl Body for StaticFileStream {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let chunk_cap = this.remaining.min(STREAM_CHUNK_BYTES as u64) as usize;
        this.buf.clear();
        if this.buf.capacity() < chunk_cap {
            this.buf.reserve(chunk_cap);
        }
        // SAFETY: `spare_capacity_mut()` is initialized exclusively through `ReadBuf::uninit` and
        // `buf.set_len(n)` only exposes the `n` bytes initialized by `poll_read`.
        let spare = this.buf.spare_capacity_mut();
        let to_read = spare.len().min(chunk_cap);
        let mut read_buf = ReadBuf::uninit(&mut spare[..to_read]);
        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(ProxyBodyError::Io(e)))),
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    // File shrank/truncated mid-stream after Content-Length was committed: signal
                    // an error so HTTP/1.1, HTTP/2, and HTTP/3 abort the stream instead of
                    // delivering a silently truncated body.
                    this.remaining = 0;
                    return Poll::Ready(Some(Err(ProxyBodyError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "static file truncated mid-stream",
                    )))));
                }
                // SAFETY: `poll_read` initialized `n` bytes in `spare[..to_read]`.
                unsafe {
                    this.buf.set_len(n);
                }
                this.remaining = this.remaining.saturating_sub(n as u64);
                let chunk = this.buf.split().freeze();
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

/// Pre-compiled static file / SPA handler attached to a `CompiledEndpoint`.
pub struct CompiledStaticFiles {
    canonical_root: Arc<PathBuf>,
    mount_prefix: String,
    index: Option<Arc<PathBuf>>,
    spa_fallback: Option<Arc<PathBuf>>,
    cache_control: Option<HeaderValue>,
    immutable_cache_control: Option<HeaderValue>,
    immutable_prefixes: Vec<String>,
    immutable_extensions: Vec<String>,
    precompressed: bool,
    allow_hidden: bool,
    mem_cache: Option<StaticMemoryCache>,
}

/// Result of a single `spawn_blocking` filesystem resolution + stat (+ optional precompressed
/// sidecar probe) call, avoiding multiple blocking-pool round trips per request.
struct ResolvedStaticTarget {
    path: PathBuf,
    fp: FileFingerprint,
    is_spa_fallback: bool,
    sidecar: Option<(Encoding, PathBuf, FileFingerprint)>,
}

impl CompiledStaticFiles {
    pub fn compile(
        cfg: &StaticFilesConfig,
        endpoint_path: &str,
        path_type: PathType,
    ) -> Result<Self, ConfigError> {
        let canonical_root = fs::canonicalize(&cfg.root).map_err(|e| {
            ConfigError::Compile(format!(
                "static_files.root '{}' could not be resolved: {e}",
                cfg.root
            ))
        })?;
        if !canonical_root.is_dir() {
            return Err(ConfigError::Compile(format!(
                "static_files.root '{}' is not a directory",
                cfg.root
            )));
        }

        let mount_prefix = if path_type == PathType::Prefix {
            normalize_k8s_prefix(endpoint_path)
        } else {
            "/".to_string()
        };

        let index = if cfg.index.is_empty() {
            None
        } else {
            let rel = parse_safe_relative_path(&cfg.index).ok_or_else(|| {
                ConfigError::Compile(format!("invalid static_files.index '{}'", cfg.index))
            })?;
            Some(Arc::new(rel))
        };

        let spa_fallback = match &cfg.spa_fallback {
            Some(raw) => {
                let rel = parse_safe_relative_path(raw).ok_or_else(|| {
                    ConfigError::Compile(format!("invalid static_files.spa_fallback '{raw}'"))
                })?;
                Some(Arc::new(canonical_root.join(rel)))
            }
            None => None,
        };

        let cache_control = match &cfg.cache_control {
            Some(v) if !v.is_empty() => Some(HeaderValue::from_str(v).map_err(|e| {
                ConfigError::Compile(format!("invalid static_files.cache_control '{v}': {e}"))
            })?),
            Some(_) => {
                return Err(ConfigError::Compile(
                    "static_files.cache_control must not be empty".into(),
                ));
            }
            None => None,
        };

        let immutable_cache_control = match &cfg.immutable_cache_control {
            Some(v) if !v.is_empty() => Some(HeaderValue::from_str(v).map_err(|e| {
                ConfigError::Compile(format!(
                    "invalid static_files.immutable_cache_control '{v}': {e}"
                ))
            })?),
            Some(_) => {
                return Err(ConfigError::Compile(
                    "static_files.immutable_cache_control must not be empty".into(),
                ));
            }
            None => None,
        };

        let immutable_prefixes = cfg.immutable_prefixes.clone();
        let immutable_extensions = cfg
            .immutable_extensions
            .iter()
            .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
            .collect();

        let mem_cache = (cfg.max_memory_cache_bytes > 0)
            .then(|| StaticMemoryCache::new(cfg.max_memory_cache_bytes));

        Ok(Self {
            canonical_root: Arc::new(canonical_root),
            mount_prefix,
            index,
            spa_fallback,
            cache_control,
            immutable_cache_control,
            immutable_prefixes,
            immutable_extensions,
            precompressed: cfg.precompressed,
            allow_hidden: cfg.allow_hidden,
            mem_cache,
        })
    }

    /// Synchronous zero-allocation hot path for warm in-memory static file hits (precompressed
    /// sidecars, uncompressed cached files, memoized gzip/brotli variants, `304 Not Modified`,
    /// and `405 Method Not Allowed`). Returns `None` on cache misses, cold compression init, or
    /// `> 4 MiB` streamed files so the caller falls back to `Box::pin(self.serve(...)).await`
    /// without ever heap-allocating an async Future on warm hits.
    #[inline]
    pub fn try_serve_hot_hit(
        &self,
        method: &Method,
        raw_path: &str,
        req_headers: &HeaderMap,
        compression: Option<&CompiledCompression>,
    ) -> Option<Response<ProxyBody>> {
        let is_head = *method == Method::HEAD;
        if *method != Method::GET && !is_head {
            let mut resp = error_json(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            resp.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return Some(resp);
        }

        let cache = self.mem_cache.as_ref()?;
        let sub_path = strip_mount_prefix(raw_path, &self.mount_prefix);
        let clean_url = fast_validate_clean_subpath(sub_path, self.allow_hidden)?;
        let cached_route = cache.get_fresh_route(clean_url)?;

        let sidecar = if self.precompressed && !cached_route.sidecars.is_empty() {
            let range_active = !is_head
                && req_headers.contains_key(RANGE)
                && !matches!(
                    evaluate_byte_range_fp(req_headers, cached_route.fp, false),
                    ByteRangeOutcome::Ignore
                );
            if range_active {
                None
            } else {
                let sidecar_encs: SmallVec<[Encoding; 2]> = if let Some(comp) = compression {
                    comp.negotiate_ordered(req_headers)
                } else {
                    negotiate_default_precompressed_ordered(req_headers)
                };
                sidecar_encs.iter().find_map(|&want| {
                    cached_route
                        .sidecars
                        .iter()
                        .find(|(enc, _, _)| *enc == want)
                })
            }
        } else {
            None
        };

        let cache_control = if cached_route.is_immutable {
            self.immutable_cache_control
                .as_ref()
                .or(self.cache_control.as_ref())
        } else {
            self.cache_control.as_ref()
        };

        if let Some((enc, sc_path, sc_fp)) = sidecar {
            let cached = cache.get_fresh(sc_path, *sc_fp)?;
            return Some(Self::build_sidecar_hit_response(
                *enc,
                &cached,
                cached_route.fp.mtime_secs,
                cached_route.orig_last_modified.as_ref(),
                cached_route.content_type.clone(),
                cache_control,
                req_headers,
                is_head,
            ));
        }

        let cached = cache.get_fresh(&cached_route.path, cached_route.fp)?;
        self.try_serve_buffered_hit_sync(
            &cached,
            &cached_route.content_type,
            cache_control,
            req_headers,
            compression,
            is_head,
        )
    }

    /// Synchronous helper for warm buffered hits when no async compression work is needed
    /// (uncompressed hit, `304 Not Modified`, `206 Partial Content`, `416 Range Not Satisfiable`,
    /// or already-memoized `OnceCell` compressed variant).
    #[inline]
    fn try_serve_buffered_hit_sync(
        &self,
        cached: &CachedStaticFile,
        content_type: &HeaderValue,
        cache_control: Option<&HeaderValue>,
        req_headers: &HeaderMap,
        compression: Option<&CompiledCompression>,
        is_head: bool,
    ) -> Option<Response<ProxyBody>> {
        let eligible_for_compression = compression.is_some_and(|c| {
            c.should_compress_static(cached.bytes.len(), content_type, cache_control)
        });
        let vary_accept_encoding = self.precompressed || eligible_for_compression;

        if !is_head && req_headers.contains_key(RANGE) {
            let outcome = evaluate_byte_range(req_headers, cached.fp, &cached.etag, false);
            if !matches!(outcome, ByteRangeOutcome::Ignore) {
                if is_not_modified(req_headers, &cached.etag, cached.fp.mtime_secs) {
                    return Some(build_not_modified_response(
                        &cached.etag,
                        cached.last_modified.as_ref(),
                        cache_control,
                        vary_accept_encoding,
                    ));
                }
                return Some(match outcome {
                    ByteRangeOutcome::Satisfiable { start, end } => {
                        build_buffered_partial_response(
                            cached,
                            start,
                            end,
                            content_type.clone(),
                            cache_control,
                            vary_accept_encoding,
                        )
                    }
                    ByteRangeOutcome::Unsatisfiable => {
                        build_range_not_satisfiable_response(cached.fp.len)
                    }
                    ByteRangeOutcome::Ignore => unreachable!(),
                });
            }
        }

        let chosen_enc = if eligible_for_compression {
            compression.and_then(|c| c.negotiate(req_headers))
        } else {
            None
        };

        let expect_compressed = chosen_enc.is_some_and(|enc| {
            let slot = match enc {
                Encoding::Gzip => &cached.gzip,
                Encoding::Brotli => &cached.brotli,
            };
            !matches!(slot.get(), Some(None))
        });
        let cond_etag = if expect_compressed {
            &cached.weak_etag
        } else {
            &cached.etag
        };
        if is_not_modified(req_headers, cond_etag, cached.fp.mtime_secs) {
            return Some(build_not_modified_response(
                cond_etag,
                cached.last_modified.as_ref(),
                cache_control,
                vary_accept_encoding,
            ));
        }

        let (final_bytes, content_len_hdr, applied_enc) = match chosen_enc {
            Some(enc) => {
                let slot = match enc {
                    Encoding::Gzip => &cached.gzip,
                    Encoding::Brotli => &cached.brotli,
                };
                // Only handle already-initialized memoized variants synchronously; cold compression
                // returns `None` so the async path coalesces work via `OnceCell::get_or_try_init`.
                let existing = slot.get()?;
                match existing {
                    Some((comp_bytes, comp_cl)) => (comp_bytes.clone(), comp_cl.clone(), Some(enc)),
                    None => (cached.bytes.clone(), cached.content_length.clone(), None),
                }
            }
            None => (cached.bytes.clone(), cached.content_length.clone(), None),
        };

        let etag_hdr = if applied_enc.is_some() {
            cached.weak_etag.clone()
        } else {
            cached.etag.clone()
        };
        let body = if is_head {
            full_body(Bytes::new())
        } else {
            full_body(final_bytes)
        };
        let mut resp = Response::new(body);
        let headers = resp.headers_mut();
        headers.reserve(8);
        headers.insert(CONTENT_TYPE, content_type.clone());
        headers.insert(ETAG, etag_hdr);
        headers.insert(CONTENT_LENGTH, content_len_hdr);
        if applied_enc.is_none() {
            headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        if let Some(lm) = &cached.last_modified {
            headers.insert(LAST_MODIFIED, lm.clone());
        }
        if let Some(cc) = cache_control {
            headers.insert(CACHE_CONTROL, cc.clone());
        }
        if let Some(enc) = applied_enc {
            headers.insert(CONTENT_ENCODING, enc.header_value());
        }
        if vary_accept_encoding {
            headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        Some(resp)
    }

    /// Serve a static file or SPA fallback response for the incoming HTTP request.
    pub async fn serve(
        &self,
        method: &Method,
        raw_path: &str,
        req_headers: &HeaderMap,
        compression: Option<&CompiledCompression>,
    ) -> Response<ProxyBody> {
        if let Some(resp) = self.try_serve_hot_hit(method, raw_path, req_headers, compression) {
            return resp;
        }
        let is_head = *method == Method::HEAD;
        if *method != Method::GET && !is_head {
            let mut resp = error_json(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            resp.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return resp;
        }

        let sub_path = strip_mount_prefix(raw_path, &self.mount_prefix);

        // Compute ordered Accept-Encoding preference list up front so both the route cache
        // and the blocking resolution path select the best `.br`/`.gz` sidecar.
        let sidecar_encs: SmallVec<[Encoding; 2]> = if self.precompressed {
            if let Some(comp) = compression {
                comp.negotiate_ordered(req_headers)
            } else {
                negotiate_default_precompressed_ordered(req_headers)
            }
        } else {
            SmallVec::new()
        };

        let decoded = match decode_and_validate_subpath(sub_path, self.allow_hidden) {
            Ok(d) => d,
            Err(SubpathReject::BadRequest) => {
                return static_error(StatusCode::BAD_REQUEST, "invalid request path", is_head);
            }
            Err(SubpathReject::Hidden) => {
                return static_error(StatusCode::NOT_FOUND, "not found", is_head);
            }
        };
        let under_immutable_prefix = self.matches_immutable_prefix(&decoded.normalized_url);

        // Second chance route hit for percent-encoded / multi-slash paths (still requires
        // an `entries` hit so disk opens never skip containment verification).
        if let Some(cache) = &self.mem_cache {
            if let Some(cached_route) = cache.get_fresh_route(&decoded.normalized_url) {
                let sidecar = if !cached_route.sidecars.is_empty() && !sidecar_encs.is_empty() {
                    let range_active = !is_head
                        && req_headers.contains_key(RANGE)
                        && !matches!(
                            evaluate_byte_range_fp(req_headers, cached_route.fp, false),
                            ByteRangeOutcome::Ignore
                        );
                    if range_active {
                        None
                    } else {
                        sidecar_encs.iter().find_map(|&want| {
                            cached_route
                                .sidecars
                                .iter()
                                .find(|(enc, _, _)| *enc == want)
                        })
                    }
                } else {
                    None
                };
                let cache_control = if cached_route.is_immutable {
                    self.immutable_cache_control
                        .as_ref()
                        .or(self.cache_control.as_ref())
                } else {
                    self.cache_control.as_ref()
                };
                if let Some((enc, sc_path, sc_fp)) = sidecar {
                    if let Some(cached) = cache.get_fresh(sc_path, *sc_fp) {
                        return Self::build_sidecar_hit_response(
                            *enc,
                            &cached,
                            cached_route.fp.mtime_secs,
                            cached_route.orig_last_modified.as_ref(),
                            cached_route.content_type.clone(),
                            cache_control,
                            req_headers,
                            is_head,
                        );
                    }
                } else if let Some(cached) = cache.get_fresh(&cached_route.path, cached_route.fp) {
                    return self
                        .serve_buffered_hit(
                            cached,
                            cached_route.content_type.clone(),
                            cache_control,
                            req_headers,
                            compression,
                            is_head,
                        )
                        .await;
                }
            }
        }

        let root = Arc::clone(&self.canonical_root);
        let index = self.index.clone();
        let spa_fallback = if under_immutable_prefix {
            None
        } else {
            self.spa_fallback.clone()
        };
        let allow_hidden = self.allow_hidden;
        let rel_path = decoded.rel_path;
        let trailing_slash = decoded.trailing_slash;
        let probe_sidecars = self.precompressed;

        let (resolved, all_sidecars) = match tokio::task::spawn_blocking(move || {
            resolve_static_target_sync(
                &root,
                &rel_path,
                trailing_slash,
                index.as_deref().map(PathBuf::as_path),
                spa_fallback.as_deref().map(PathBuf::as_path),
                allow_hidden,
                probe_sidecars,
                &sidecar_encs,
            )
        })
        .await
        {
            Ok(Some(res)) => res,
            Ok(None) => return static_error(StatusCode::NOT_FOUND, "not found", is_head),
            Err(_) => {
                return static_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to resolve static file",
                    is_head,
                );
            }
        };

        let content_type = mime_type_for_path(&resolved.path);
        let is_immutable = !resolved.is_spa_fallback
            && (under_immutable_prefix || self.matches_immutable_extension(&resolved.path));
        // Only cache non-SPA routes whose primary file fits inside `mem_cache.entries`.
        if let Some(cache) = &self.mem_cache {
            if !resolved.is_spa_fallback && resolved.fp.len <= MAX_MEM_CACHE_ENTRY_BYTES as u64 {
                cache.insert_route(
                    decoded.normalized_url.clone(),
                    CachedRouteEntry {
                        path: resolved.path.clone(),
                        fp: resolved.fp,
                        is_spa_fallback: false,
                        sidecars: all_sidecars,
                        content_type: content_type.clone(),
                        is_immutable,
                        orig_last_modified: resolved.fp.last_modified_header(),
                        checked_at: std::time::Instant::now(),
                    },
                );
            }
        }
        let url_key = decoded.normalized_url.as_str();
        let cache_control = if is_immutable {
            self.immutable_cache_control
                .as_ref()
                .or(self.cache_control.as_ref())
        } else {
            self.cache_control.as_ref()
        };

        // 1. Pre-compressed sidecar path (`.br` / `.gz`, ordered by client preference).
        //    Bypass precompressed sidecars when serving an active byte-range request so offsets
        //    always correspond to the uncompressed canonical representation and strong ETag.
        //    If the sidecar vanished concurrently (NotFound), fall through cleanly to serve the
        //    uncompressed file instead of failing with 404.
        if let Some((enc, sidecar_path, sidecar_fp)) = resolved.sidecar {
            let range_active = !is_head
                && req_headers.contains_key(RANGE)
                && !matches!(
                    evaluate_byte_range_fp(req_headers, resolved.fp, false),
                    ByteRangeOutcome::Ignore
                );
            if !range_active {
                if let Some(resp) = self
                    .serve_precompressed_sidecar(
                        enc,
                        sidecar_path,
                        sidecar_fp,
                        resolved.fp,
                        url_key,
                        content_type.clone(),
                        cache_control,
                        req_headers,
                        is_head,
                    )
                    .await
                {
                    return resp;
                }
            }
        }

        // 2. Buffered / in-memory cached path (`<= 4 MiB`)
        if resolved.fp.len <= MAX_BUFFERED_STATIC_BYTES {
            return self
                .serve_buffered(
                    resolved.path,
                    resolved.fp,
                    url_key,
                    content_type,
                    cache_control,
                    req_headers,
                    compression,
                    is_head,
                )
                .await;
        }

        // 3. Large file streaming path (`> 4 MiB`)
        self.serve_streamed(
            &resolved.path,
            resolved.fp,
            content_type,
            cache_control,
            req_headers,
            is_head,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn build_sidecar_hit_response(
        enc: Encoding,
        cached: &CachedStaticFile,
        orig_mtime_secs: u64,
        orig_last_modified: Option<&HeaderValue>,
        content_type: HeaderValue,
        cache_control: Option<&HeaderValue>,
        req_headers: &HeaderMap,
        is_head: bool,
    ) -> Response<ProxyBody> {
        if is_not_modified(req_headers, &cached.weak_etag, orig_mtime_secs) {
            return build_not_modified_response(
                &cached.weak_etag,
                orig_last_modified,
                cache_control,
                true,
            );
        }
        let body = if is_head {
            full_body(Bytes::new())
        } else {
            full_body(cached.bytes.clone())
        };
        let mut resp = Response::new(body);
        let headers = resp.headers_mut();
        headers.reserve(7);
        headers.insert(CONTENT_TYPE, content_type);
        headers.insert(CONTENT_ENCODING, enc.header_value());
        headers.insert(ETAG, cached.weak_etag.clone());
        headers.insert(CONTENT_LENGTH, cached.content_length.clone());
        if let Some(lm) = orig_last_modified {
            headers.insert(LAST_MODIFIED, lm.clone());
        }
        if let Some(cc) = cache_control {
            headers.insert(CACHE_CONTROL, cc.clone());
        }
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_precompressed_sidecar(
        &self,
        enc: Encoding,
        sidecar_path: PathBuf,
        sidecar_fp: FileFingerprint,
        orig_fp: FileFingerprint,
        url_key: &str,
        content_type: HeaderValue,
        cache_control: Option<&HeaderValue>,
        req_headers: &HeaderMap,
        is_head: bool,
    ) -> Option<Response<ProxyBody>> {
        let last_modified = orig_fp.last_modified_header();

        if sidecar_fp.len <= MAX_BUFFERED_STATIC_BYTES {
            let cached = match self
                .mem_cache
                .as_ref()
                .and_then(|c| c.get_fresh(&sidecar_path, sidecar_fp))
            {
                Some(hit) => hit,
                None => {
                    let (_, weak_etag) = sidecar_fp.etag_headers();
                    if is_not_modified(req_headers, &weak_etag, orig_fp.mtime_secs) {
                        return Some(build_not_modified_response(
                            &weak_etag,
                            last_modified.as_ref(),
                            cache_control,
                            true,
                        ));
                    }
                    match read_bounded_file(
                        Arc::clone(&self.canonical_root),
                        self.allow_hidden,
                        &sidecar_path,
                    )
                    .await
                    {
                        Ok(BoundedRead::Bytes(raw, actual_fp)) => {
                            if actual_fp != sidecar_fp {
                                if let Some(cache) = &self.mem_cache {
                                    cache.remove_route(url_key);
                                }
                            }
                            let (etag, weak) = actual_fp.etag_headers();
                            let content_length = HeaderValue::from(raw.len());
                            let entry = CachedStaticFile {
                                fp: actual_fp,
                                bytes: raw,
                                content_length,
                                etag,
                                weak_etag: weak,
                                last_modified: actual_fp.last_modified_header(),
                                gzip: OnceCell::new(),
                                brotli: OnceCell::new(),
                                charged_bytes: AtomicUsize::new(0),
                                budget: None,
                            };
                            if let Some(cache) = &self.mem_cache {
                                cache.insert(sidecar_path, entry)
                            } else {
                                Arc::new(entry)
                            }
                        }
                        Ok(BoundedRead::Stream(file, actual_fp)) => {
                            return Some(build_streamed_response(
                                file,
                                actual_fp,
                                last_modified,
                                content_type,
                                Some(enc),
                                cache_control,
                                true,
                                is_head,
                            ));
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            if let Some(cache) = &self.mem_cache {
                                cache.remove(&sidecar_path);
                                cache.remove_route(url_key);
                            }
                            return None;
                        }
                        Err(_) => {
                            return Some(static_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "failed to read static file",
                                is_head,
                            ));
                        }
                    }
                }
            };

            return Some(Self::build_sidecar_hit_response(
                enc,
                &cached,
                orig_fp.mtime_secs,
                last_modified.as_ref(),
                content_type,
                cache_control,
                req_headers,
                is_head,
            ));
        }

        let (_, weak_etag) = sidecar_fp.etag_headers();
        if is_not_modified(req_headers, &weak_etag, orig_fp.mtime_secs) {
            return Some(build_not_modified_response(
                &weak_etag,
                last_modified.as_ref(),
                cache_control,
                true,
            ));
        }

        // Large precompressed sidecar (`> 4 MiB`): open once, fstat, and stream.
        match open_verified_file(
            Arc::clone(&self.canonical_root),
            self.allow_hidden,
            &sidecar_path,
        )
        .await
        {
            Ok((file, actual_fp)) => Some(build_streamed_response(
                file,
                actual_fp,
                last_modified,
                content_type,
                Some(enc),
                cache_control,
                true,
                is_head,
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(cache) = &self.mem_cache {
                    cache.remove(&sidecar_path);
                    cache.remove_route(url_key);
                }
                None
            }
            Err(_) => Some(static_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to open static file",
                is_head,
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_buffered(
        &self,
        target_path: PathBuf,
        fp: FileFingerprint,
        url_key: &str,
        content_type: HeaderValue,
        cache_control: Option<&HeaderValue>,
        req_headers: &HeaderMap,
        compression: Option<&CompiledCompression>,
        is_head: bool,
    ) -> Response<ProxyBody> {
        let cached: Arc<CachedStaticFile> = match self
            .mem_cache
            .as_ref()
            .and_then(|c| c.get_fresh(&target_path, fp))
        {
            Some(hit) => hit,
            None => match read_bounded_file(
                Arc::clone(&self.canonical_root),
                self.allow_hidden,
                &target_path,
            )
            .await
            {
                Ok(BoundedRead::Bytes(raw, actual_fp)) => {
                    if actual_fp != fp {
                        if let Some(cache) = &self.mem_cache {
                            cache.remove_route(url_key);
                        }
                    }
                    let (etag, weak_etag) = actual_fp.etag_headers();
                    let last_modified = actual_fp.last_modified_header();
                    let content_length = HeaderValue::from(raw.len());
                    let entry = CachedStaticFile {
                        fp: actual_fp,
                        bytes: raw,
                        content_length,
                        etag,
                        weak_etag,
                        last_modified,
                        gzip: OnceCell::new(),
                        brotli: OnceCell::new(),
                        charged_bytes: AtomicUsize::new(0),
                        budget: None,
                    };
                    if let Some(cache) = &self.mem_cache {
                        cache.insert(target_path, entry)
                    } else {
                        Arc::new(entry)
                    }
                }
                Ok(BoundedRead::Stream(file, actual_fp)) => {
                    // File grew past 4 MiB between stat and open: switch cleanly to streaming
                    // (including byte-range seek when `Range` is active).
                    if let Some(cache) = &self.mem_cache {
                        cache.remove_route(url_key);
                    }
                    return serve_opened_stream(
                        file,
                        actual_fp,
                        content_type,
                        cache_control,
                        self.precompressed,
                        req_headers,
                        is_head,
                    )
                    .await;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if let Some(cache) = &self.mem_cache {
                        cache.remove(&target_path);
                        cache.remove_route(url_key);
                    }
                    return static_error(StatusCode::NOT_FOUND, "not found", is_head);
                }
                Err(_) => {
                    return static_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to read static file",
                        is_head,
                    );
                }
            },
        };

        self.serve_buffered_hit(
            cached,
            content_type,
            cache_control,
            req_headers,
            compression,
            is_head,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_buffered_hit(
        &self,
        cached: Arc<CachedStaticFile>,
        content_type: HeaderValue,
        cache_control: Option<&HeaderValue>,
        req_headers: &HeaderMap,
        compression: Option<&CompiledCompression>,
        is_head: bool,
    ) -> Response<ProxyBody> {
        let eligible_for_compression = compression.is_some_and(|c| {
            c.should_compress_static(cached.bytes.len(), &content_type, cache_control)
        });
        let vary_accept_encoding = self.precompressed || eligible_for_compression;

        if !is_head && req_headers.contains_key(RANGE) {
            let outcome = evaluate_byte_range(req_headers, cached.fp, &cached.etag, false);
            if !matches!(outcome, ByteRangeOutcome::Ignore) {
                if is_not_modified(req_headers, &cached.etag, cached.fp.mtime_secs) {
                    return build_not_modified_response(
                        &cached.etag,
                        cached.last_modified.as_ref(),
                        cache_control,
                        vary_accept_encoding,
                    );
                }
                return match outcome {
                    ByteRangeOutcome::Satisfiable { start, end } => {
                        build_buffered_partial_response(
                            &cached,
                            start,
                            end,
                            content_type,
                            cache_control,
                            vary_accept_encoding,
                        )
                    }
                    ByteRangeOutcome::Unsatisfiable => {
                        build_range_not_satisfiable_response(cached.fp.len)
                    }
                    ByteRangeOutcome::Ignore => unreachable!(),
                };
            }
        }

        let chosen_enc = if eligible_for_compression {
            compression.and_then(|c| c.negotiate(req_headers))
        } else {
            None
        };

        // Determine the effective ETag before checking conditional headers. If a compression slot
        // already cached `None` (incompressible), keep the strong ETag consistent with 200 OK.
        let expect_compressed = chosen_enc.is_some_and(|enc| {
            let slot = match enc {
                Encoding::Gzip => &cached.gzip,
                Encoding::Brotli => &cached.brotli,
            };
            !matches!(slot.get(), Some(None))
        });
        let cond_etag = if expect_compressed {
            &cached.weak_etag
        } else {
            &cached.etag
        };
        if is_not_modified(req_headers, cond_etag, cached.fp.mtime_secs) {
            return build_not_modified_response(
                cond_etag,
                cached.last_modified.as_ref(),
                cache_control,
                vary_accept_encoding,
            );
        }

        // Coalesced memoized compression (`tokio::sync::OnceCell`): concurrent cold requests share
        // a single compression task, and stored compressed bytes are charged to `StaticCacheBudget`.
        // Uses `get_or_try_init` so temporary budget exhaustion serves the freshly compressed bytes
        // without permanently poisoning the `OnceCell` with `None`.
        let (final_bytes, content_len_hdr, applied_enc): (Bytes, HeaderValue, Option<Encoding>) =
            match chosen_enc {
                Some(enc) => {
                    let slot = match enc {
                        Encoding::Gzip => &cached.gzip,
                        Encoding::Brotli => &cached.brotli,
                    };
                    if let Some(existing) = slot.get() {
                        match existing {
                            Some((comp_bytes, comp_cl)) => {
                                (comp_bytes.clone(), comp_cl.clone(), Some(enc))
                            }
                            None => (cached.bytes.clone(), cached.content_length.clone(), None),
                        }
                    } else if let (Some(mem_cache), true) =
                        (&self.mem_cache, cached.budget.is_some())
                    {
                        let cached_ref = &cached;
                        match slot
                            .get_or_try_init(|| async {
                                let Some(computed) = CompiledCompression::compress_bytes_async(
                                    enc,
                                    cached_ref.bytes.clone(),
                                )
                                .await
                                else {
                                    return Ok::<Option<(Bytes, HeaderValue)>, Bytes>(None);
                                };
                                if mem_cache.try_charge_variant(cached_ref, computed.len()) {
                                    let cl = HeaderValue::from(computed.len());
                                    Ok(Some((computed, cl)))
                                } else {
                                    // Budget temporarily full: leave OnceCell uninitialized and serve
                                    // `computed` for this request via the Err branch.
                                    Err(computed)
                                }
                            })
                            .await
                        {
                            Ok(Some((comp_bytes, comp_cl))) => {
                                (comp_bytes.clone(), comp_cl.clone(), Some(enc))
                            }
                            Ok(None) => (cached.bytes.clone(), cached.content_length.clone(), None),
                            Err(computed) => {
                                let cl = HeaderValue::from(computed.len());
                                (computed, cl, Some(enc))
                            }
                        }
                    } else {
                        match CompiledCompression::compress_bytes_async(enc, cached.bytes.clone())
                            .await
                        {
                            Some(comp_bytes) => {
                                let cl = HeaderValue::from(comp_bytes.len());
                                (comp_bytes, cl, Some(enc))
                            }
                            None => (cached.bytes.clone(), cached.content_length.clone(), None),
                        }
                    }
                }
                None => (cached.bytes.clone(), cached.content_length.clone(), None),
            };

        let etag_hdr = if applied_enc.is_some() {
            cached.weak_etag.clone()
        } else {
            cached.etag.clone()
        };

        let body = if is_head {
            full_body(Bytes::new())
        } else {
            full_body(final_bytes)
        };
        let mut resp = Response::new(body);
        let headers = resp.headers_mut();
        headers.reserve(8);
        headers.insert(CONTENT_TYPE, content_type);
        headers.insert(ETAG, etag_hdr);
        headers.insert(CONTENT_LENGTH, content_len_hdr);
        if applied_enc.is_none() {
            headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        if let Some(lm) = &cached.last_modified {
            headers.insert(LAST_MODIFIED, lm.clone());
        }
        if let Some(cc) = cache_control {
            headers.insert(CACHE_CONTROL, cc.clone());
        }
        if let Some(enc) = applied_enc {
            headers.insert(CONTENT_ENCODING, enc.header_value());
        }
        if vary_accept_encoding {
            headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        resp
    }

    async fn serve_streamed(
        &self,
        target_path: &Path,
        fp: FileFingerprint,
        content_type: HeaderValue,
        cache_control: Option<&HeaderValue>,
        req_headers: &HeaderMap,
        is_head: bool,
    ) -> Response<ProxyBody> {
        let (etag, _) = fp.etag_headers();
        let last_modified = fp.last_modified_header();

        if is_not_modified(req_headers, &etag, fp.mtime_secs) {
            return build_not_modified_response(
                &etag,
                last_modified.as_ref(),
                cache_control,
                self.precompressed,
            );
        }

        match open_verified_file(
            Arc::clone(&self.canonical_root),
            self.allow_hidden,
            target_path,
        )
        .await
        {
            Ok((file, actual_fp)) => {
                serve_opened_stream(
                    file,
                    actual_fp,
                    content_type,
                    cache_control,
                    self.precompressed,
                    req_headers,
                    is_head,
                )
                .await
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                static_error(StatusCode::NOT_FOUND, "not found", is_head)
            }
            Err(_) => static_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to open static file",
                is_head,
            ),
        }
    }

    fn matches_immutable_prefix(&self, normalized_url: &str) -> bool {
        self.immutable_prefixes.iter().any(|prefix| {
            if prefix == "/" {
                true
            } else if prefix.ends_with('/') {
                normalized_url.starts_with(prefix.as_str())
            } else {
                normalized_url == prefix.as_str()
                    || (normalized_url.starts_with(prefix.as_str())
                        && normalized_url.as_bytes().get(prefix.len()) == Some(&b'/'))
            }
        })
    }

    fn matches_immutable_extension(&self, path: &Path) -> bool {
        if self.immutable_extensions.is_empty() {
            return false;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return false;
        };
        self.immutable_extensions
            .iter()
            .any(|allowed| ext.eq_ignore_ascii_case(allowed))
    }
}

/// Resolve candidate file (or directory index, or SPA fallback) and best fresh precompressed
/// sidecar in ONE blocking call, strictly enforcing root containment and `allow_hidden` on
/// canonicalized symlink targets.
#[allow(clippy::too_many_arguments)]
fn resolve_static_target_sync(
    canonical_root: &Path,
    rel_path: &Path,
    trailing_slash: bool,
    index: Option<&Path>,
    spa_fallback: Option<&Path>,
    allow_hidden: bool,
    probe_sidecars: bool,
    sidecar_encs: &[Encoding],
) -> Option<(ResolvedStaticTarget, SidecarList)> {
    let mut is_spa_fallback = false;
    let candidate = if rel_path.as_os_str().is_empty() {
        canonical_root.to_path_buf()
    } else {
        canonical_root.join(rel_path)
    };

    let primary = resolve_disk_target_sync(
        canonical_root,
        &candidate,
        trailing_slash,
        index,
        allow_hidden,
    );
    let (path, fp) = match primary {
        Some(found) => found,
        None => {
            let fb = spa_fallback?;
            let found = resolve_contained_file_sync(canonical_root, fb, allow_hidden)?;
            is_spa_fallback = true;
            found
        }
    };

    let mut all_sidecars: SidecarList = SmallVec::new();
    if probe_sidecars {
        for (enc, ext) in [(Encoding::Brotli, ".br"), (Encoding::Gzip, ".gz")] {
            let mut sidecar_os = path.as_os_str().to_os_string();
            sidecar_os.push(ext);
            let sidecar_candidate = PathBuf::from(sidecar_os);
            if let Some((canon_sc, sc_fp)) =
                resolve_contained_file_sync(canonical_root, &sidecar_candidate, allow_hidden)
            {
                if (sc_fp.mtime_secs, sc_fp.mtime_nanos) >= (fp.mtime_secs, fp.mtime_nanos) {
                    all_sidecars.push((enc, canon_sc, sc_fp));
                }
            }
        }
    }
    let sidecar = sidecar_encs.iter().find_map(|&want| {
        all_sidecars
            .iter()
            .find(|(enc, _, _)| *enc == want)
            .cloned()
    });

    Some((
        ResolvedStaticTarget {
            path,
            fp,
            is_spa_fallback,
            sidecar,
        },
        all_sidecars,
    ))
}

fn is_contained_and_visible(canonical_root: &Path, canon: &Path, allow_hidden: bool) -> bool {
    let Ok(rel) = canon.strip_prefix(canonical_root) else {
        return false;
    };
    if !allow_hidden {
        for comp in rel.components() {
            if let Component::Normal(os) = comp {
                if os.as_encoded_bytes().starts_with(b".") {
                    return false;
                }
            }
        }
    }
    true
}

fn resolve_disk_target_sync(
    canonical_root: &Path,
    candidate: &Path,
    trailing_slash: bool,
    index: Option<&Path>,
    allow_hidden: bool,
) -> Option<(PathBuf, FileFingerprint)> {
    let canon = fs::canonicalize(candidate).ok()?;
    if !is_contained_and_visible(canonical_root, &canon, allow_hidden) {
        return None;
    }
    let meta = fs::metadata(&canon).ok()?;
    if meta.is_file() {
        if trailing_slash {
            return None;
        }
        return Some((canon, FileFingerprint::from_meta(&meta)));
    }
    if meta.is_dir() {
        let idx = index?;
        let idx_candidate = canon.join(idx);
        return resolve_contained_file_sync(canonical_root, &idx_candidate, allow_hidden);
    }
    None
}

fn resolve_contained_file_sync(
    canonical_root: &Path,
    path: &Path,
    allow_hidden: bool,
) -> Option<(PathBuf, FileFingerprint)> {
    let canon = fs::canonicalize(path).ok()?;
    if !is_contained_and_visible(canonical_root, &canon, allow_hidden) {
        return None;
    }
    let meta = fs::metadata(&canon).ok()?;
    meta.is_file()
        .then(|| (canon, FileFingerprint::from_meta(&meta)))
}

enum BoundedRead {
    Bytes(Bytes, FileFingerprint),
    Stream(tokio::fs::File, FileFingerprint),
}

/// Open `path` with `O_NOFOLLOW | O_NONBLOCK` (on Unix) so swapped symlinks fail immediately and
/// swapped Unix FIFOs never block a worker thread, then verify via `fstat` (regular file) and
/// kernel-resolved FD path containment (on Linux `/proc/self/fd/<fd>`) or `(dev, ino)` match.
fn open_verified_file_sync(
    canonical_root: &Path,
    allow_hidden: bool,
    path_owned: &Path,
) -> io::Result<(fs::File, FileFingerprint)> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path_owned).map_err(|e| {
        // Map ELOOP (swapped symlink) to NotFound so callers treat it as missing/hidden.
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return io::Error::new(io::ErrorKind::NotFound, "symlink target rejected");
        }
        e
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "target is not a regular file",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let fd_link = format!("/proc/self/fd/{}", file.as_raw_fd());
        if let Ok(real_path) = fs::read_link(&fd_link) {
            if !is_contained_and_visible(canonical_root, &real_path, allow_hidden) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "open descriptor escaped static root",
                ));
            }
        } else {
            // Fallback when /proc is unavailable: verify canonical path + (dev, ino) match.
            let canon = fs::canonicalize(path_owned).map_err(|_| {
                io::Error::new(io::ErrorKind::NotFound, "target could not be canonicalized")
            })?;
            if !is_contained_and_visible(canonical_root, &canon, allow_hidden) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "open descriptor escaped static root",
                ));
            }
            let canon_meta = fs::metadata(&canon)?;
            if canon_meta.dev() != meta.dev() || canon_meta.ino() != meta.ino() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "target replaced during open",
                ));
            }
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::MetadataExt;
        let canon = fs::canonicalize(path_owned).map_err(|_| {
            io::Error::new(io::ErrorKind::NotFound, "target could not be canonicalized")
        })?;
        if !is_contained_and_visible(canonical_root, &canon, allow_hidden) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "open descriptor escaped static root",
            ));
        }
        let canon_meta = fs::metadata(&canon)?;
        if canon_meta.dev() != meta.dev() || canon_meta.ino() != meta.ino() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "target replaced during open",
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let canon = fs::canonicalize(path_owned).map_err(|_| {
            io::Error::new(io::ErrorKind::NotFound, "target could not be canonicalized")
        })?;
        if !is_contained_and_visible(canonical_root, &canon, allow_hidden) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "open target escaped static root",
            ));
        }
    }
    Ok((file, FileFingerprint::from_meta(&meta)))
}

async fn open_verified_file(
    canonical_root: Arc<PathBuf>,
    allow_hidden: bool,
    path: &Path,
) -> io::Result<(tokio::fs::File, FileFingerprint)> {
    let path_owned = path.to_path_buf();
    let (std_file, fp) = tokio::task::spawn_blocking(move || {
        open_verified_file_sync(&canonical_root, allow_hidden, &path_owned)
    })
    .await
    .map_err(|e| io::Error::other(format!("static file open task failed: {e}")))??;
    Ok((tokio::fs::File::from_std(std_file), fp))
}

/// Open `path` once, `fstat` the open handle, and read up to `MAX_BUFFERED_STATIC_BYTES` in a
/// single `spawn_blocking` call (eliminating extra Tokio blocking-pool round-trips per chunk on
/// cold static misses). If the file exceeds or grew past the threshold, returns the open handle
/// for direct streaming.
async fn read_bounded_file(
    canonical_root: Arc<PathBuf>,
    allow_hidden: bool,
    path: &Path,
) -> io::Result<BoundedRead> {
    let path_owned = path.to_path_buf();
    enum SyncBounded {
        Bytes(Vec<u8>, FileFingerprint),
        Stream(fs::File, FileFingerprint),
    }
    let res = tokio::task::spawn_blocking(move || -> io::Result<SyncBounded> {
        use std::io::Read as _;
        let (file, fp) = open_verified_file_sync(&canonical_root, allow_hidden, &path_owned)?;
        if fp.len > MAX_BUFFERED_STATIC_BYTES {
            return Ok(SyncBounded::Stream(file, fp));
        }
        let mut buf = Vec::with_capacity(fp.len as usize);
        let mut limited = file.take(MAX_BUFFERED_STATIC_BYTES + 1);
        limited.read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_BUFFERED_STATIC_BYTES {
            let (fresh_file, fresh_fp) =
                open_verified_file_sync(&canonical_root, allow_hidden, &path_owned)?;
            return Ok(SyncBounded::Stream(fresh_file, fresh_fp));
        }
        let actual_fp = FileFingerprint {
            len: buf.len() as u64,
            mtime_secs: fp.mtime_secs,
            mtime_nanos: fp.mtime_nanos,
        };
        Ok(SyncBounded::Bytes(buf, actual_fp))
    })
    .await
    .map_err(|e| io::Error::other(format!("static file read task failed: {e}")))??;

    Ok(match res {
        SyncBounded::Bytes(buf, fp) => BoundedRead::Bytes(Bytes::from(buf), fp),
        SyncBounded::Stream(file, fp) => BoundedRead::Stream(tokio::fs::File::from_std(file), fp),
    })
}

#[allow(clippy::too_many_arguments)]
async fn serve_opened_stream(
    mut file: tokio::fs::File,
    actual_fp: FileFingerprint,
    content_type: HeaderValue,
    cache_control: Option<&HeaderValue>,
    vary_accept_encoding: bool,
    req_headers: &HeaderMap,
    is_head: bool,
) -> Response<ProxyBody> {
    let (strong_etag, _) = actual_fp.etag_headers();
    let last_modified = actual_fp.last_modified_header();

    if is_not_modified(req_headers, &strong_etag, actual_fp.mtime_secs) {
        return build_not_modified_response(
            &strong_etag,
            last_modified.as_ref(),
            cache_control,
            vary_accept_encoding,
        );
    }

    if !is_head && req_headers.contains_key(RANGE) {
        match evaluate_byte_range(req_headers, actual_fp, &strong_etag, false) {
            ByteRangeOutcome::Satisfiable { start, end } => {
                if start > 0 && file.seek(io::SeekFrom::Start(start)).await.is_err() {
                    return static_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to seek static file",
                        false,
                    );
                }
                let range_len = end.saturating_sub(start).saturating_add(1);
                let content_range = format_content_range(start, end, actual_fp.len);
                let mut builder = Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(CONTENT_TYPE, content_type)
                    .header(ETAG, strong_etag)
                    .header(ACCEPT_RANGES, HeaderValue::from_static("bytes"))
                    .header(CONTENT_RANGE, content_range)
                    .header(CONTENT_LENGTH, HeaderValue::from(range_len));
                if let Some(lm) = last_modified {
                    builder = builder.header(LAST_MODIFIED, lm);
                }
                if let Some(cc) = cache_control {
                    builder = builder.header(CACHE_CONTROL, cc.clone());
                }
                let mut resp = builder
                    .body(ProxyBody::FileStream(Box::new(StaticFileStream::new(
                        file, range_len,
                    ))))
                    .unwrap_or_else(|_| {
                        static_error(StatusCode::INTERNAL_SERVER_ERROR, "response error", false)
                    });
                if vary_accept_encoding {
                    ensure_vary_accept_encoding(resp.headers_mut());
                }
                return resp;
            }
            ByteRangeOutcome::Unsatisfiable => {
                return build_range_not_satisfiable_response(actual_fp.len);
            }
            ByteRangeOutcome::Ignore => {}
        }
    }

    build_streamed_response(
        file,
        actual_fp,
        last_modified,
        content_type,
        None,
        cache_control,
        vary_accept_encoding,
        is_head,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_streamed_response(
    file: tokio::fs::File,
    fp: FileFingerprint,
    last_modified_override: Option<HeaderValue>,
    content_type: HeaderValue,
    content_encoding: Option<Encoding>,
    cache_control: Option<&HeaderValue>,
    vary_accept_encoding: bool,
    is_head: bool,
) -> Response<ProxyBody> {
    let (strong_etag, weak_etag) = fp.etag_headers();
    let etag = if content_encoding.is_some() {
        weak_etag
    } else {
        strong_etag
    };
    let last_modified = last_modified_override.or_else(|| fp.last_modified_header());

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(ETAG, etag)
        .header(CONTENT_LENGTH, fp.len.to_string());
    if content_encoding.is_none() {
        builder = builder.header(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    if let Some(lm) = last_modified {
        builder = builder.header(LAST_MODIFIED, lm);
    }
    if let Some(cc) = cache_control {
        builder = builder.header(CACHE_CONTROL, cc.clone());
    }
    if let Some(enc) = content_encoding {
        builder = builder.header(CONTENT_ENCODING, enc.header_value());
    }
    let body = if is_head {
        full_body(Bytes::new())
    } else {
        ProxyBody::FileStream(Box::new(StaticFileStream::new(file, fp.len)))
    };
    let mut resp = builder.body(body).unwrap_or_else(|_| {
        static_error(StatusCode::INTERNAL_SERVER_ERROR, "response error", is_head)
    });
    if vary_accept_encoding {
        ensure_vary_accept_encoding(resp.headers_mut());
    }
    resp
}

fn static_error(status: StatusCode, msg: &str, is_head: bool) -> Response<ProxyBody> {
    let mut resp = error_json(status, msg);
    if is_head {
        let len = resp.body().size_hint().exact().unwrap_or(0);
        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(len));
        *resp.body_mut() = full_body(Bytes::new());
    }
    resp
}

fn negotiate_default_precompressed_ordered(req_headers: &HeaderMap) -> SmallVec<[Encoding; 2]> {
    let default_comp = CompiledCompression {
        enabled: true,
        min_bytes: 0,
        gzip: true,
        brotli: true,
        excluded_content_types: Vec::new(),
        included_content_types: Vec::new(),
        default_encoding: None,
    };
    default_comp.negotiate_ordered(req_headers)
}

fn build_not_modified_response(
    etag: &HeaderValue,
    last_modified: Option<&HeaderValue>,
    cache_control: Option<&HeaderValue>,
    vary_accept_encoding: bool,
) -> Response<ProxyBody> {
    let mut builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(ETAG, etag.clone());
    if let Some(lm) = last_modified {
        builder = builder.header(LAST_MODIFIED, lm.clone());
    }
    if let Some(cc) = cache_control {
        builder = builder.header(CACHE_CONTROL, cc.clone());
    }
    let mut resp = builder.body(full_body(Bytes::new())).unwrap_or_else(|_| {
        static_error(StatusCode::INTERNAL_SERVER_ERROR, "response error", true)
    });
    if vary_accept_encoding {
        ensure_vary_accept_encoding(resp.headers_mut());
    }
    resp
}

fn strip_mount_prefix<'a>(raw_path: &'a str, mount_prefix: &str) -> &'a str {
    if mount_prefix == "/" {
        return raw_path;
    }
    if let Some(rest) = raw_path.strip_prefix(mount_prefix) {
        if rest.is_empty() {
            "/"
        } else if rest.starts_with('/') {
            rest
        } else {
            raw_path
        }
    } else {
        raw_path
    }
}

struct DecodedSubpath {
    rel_path: PathBuf,
    normalized_url: String,
    trailing_slash: bool,
}

enum SubpathReject {
    BadRequest,
    Hidden,
}

fn hex_val(b: u8) -> Option<u8> {
    crate::util::hex_nibble(b)
}

/// Zero-allocation check for clean ASCII subpaths (no `%`, `//`, `\`, `:`, control bytes, `.`,
/// `..`, or dotfiles when `!allow_hidden`). Returns `Some(sub_path)` when `sub_path` is already
/// identical to `decoded.normalized_url`, allowing a zero-alloc `routes` cache lookup.
#[inline]
fn fast_validate_clean_subpath(sub_path: &str, allow_hidden: bool) -> Option<&str> {
    let bytes = sub_path.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return None;
    }
    let mut prev_slash = true;
    let mut seg_start = 1usize;
    for (i, &b) in bytes.iter().enumerate().skip(1) {
        if b == b'/' {
            if prev_slash {
                return None; // double slash `//`
            }
            let seg = &bytes[seg_start..i];
            if seg == b"." || seg == b".." || (!allow_hidden && seg[0] == b'.') {
                return None;
            }
            #[cfg(windows)]
            if seg.ends_with(b".") || seg.ends_with(b" ") {
                return None;
            }
            prev_slash = true;
            seg_start = i + 1;
        } else {
            if !(0x20..0x7f).contains(&b) || b == b'%' || b == b'\\' || b == b':' {
                return None;
            }
            prev_slash = false;
        }
    }
    if seg_start < bytes.len() {
        let seg = &bytes[seg_start..];
        if seg == b"." || seg == b".." || (!allow_hidden && seg[0] == b'.') {
            return None;
        }
        #[cfg(windows)]
        if seg.ends_with(b".") || seg.ends_with(b" ") {
            return None;
        }
    }
    Some(sub_path)
}

fn decode_and_validate_subpath(
    sub_path: &str,
    allow_hidden: bool,
) -> Result<DecodedSubpath, SubpathReject> {
    if !sub_path.starts_with('/') {
        return Err(SubpathReject::BadRequest);
    }

    let mut rel_path = PathBuf::new();
    let mut normalized_url = String::with_capacity(sub_path.len().max(1));

    for raw_seg in sub_path.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let seg = percent_decode_segment(raw_seg)?;
        if seg == "." || seg == ".." || seg.contains('/') || seg.contains('\\') {
            return Err(SubpathReject::BadRequest);
        }
        #[cfg(windows)]
        if seg.contains(':') || seg.ends_with('.') || seg.ends_with(' ') {
            return Err(SubpathReject::BadRequest);
        }
        let mut comps = Path::new(&seg).components();
        if !matches!(
            (comps.next(), comps.next()),
            (Some(Component::Normal(_)), None)
        ) {
            return Err(SubpathReject::BadRequest);
        }
        if !allow_hidden && seg.starts_with('.') {
            return Err(SubpathReject::Hidden);
        }
        rel_path.push(&seg);
        normalized_url.push('/');
        normalized_url.push_str(&seg);
    }

    let trailing_slash = !rel_path.as_os_str().is_empty() && sub_path.ends_with('/');
    if normalized_url.is_empty() || sub_path.ends_with('/') {
        normalized_url.push('/');
    }

    Ok(DecodedSubpath {
        rel_path,
        normalized_url,
        trailing_slash,
    })
}

fn percent_decode_segment(raw: &str) -> Result<String, SubpathReject> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SubpathReject::BadRequest);
            }
            let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                return Err(SubpathReject::BadRequest);
            };
            let decoded = (hi << 4) | lo;
            if decoded == 0
                || decoded < 0x20
                || decoded == 0x7f
                || decoded == b'/'
                || decoded == b'\\'
            {
                return Err(SubpathReject::BadRequest);
            }
            out.push(decoded);
            i += 3;
        } else {
            if b == 0 || b < 0x20 || b == 0x7f || b == b'\\' {
                return Err(SubpathReject::BadRequest);
            }
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| SubpathReject::BadRequest)
}

/// Validate a configured relative filename/subpath (`index`, `spa_fallback`) at config validation /
/// compile time: must be non-empty relative path with normal components only and no trailing slash.
pub(crate) fn parse_safe_relative_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let path = Path::new(raw);
    let mut clean = PathBuf::new();
    let mut count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(s) => {
                clean.push(s);
                count += 1;
            }
            _ => return None,
        }
    }
    (count > 0).then_some(clean)
}

/// Outcome of evaluating a single RFC 9110 §14.1.2 `Range: bytes=...` request header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteRangeOutcome {
    /// No applicable single byte range (absent, non-`GET`, `If-Range` mismatch, non-`bytes` unit,
    /// multi-range, or syntactically invalid — serve full `200 OK`).
    Ignore,
    /// Satisfiable inclusive byte range `[start..=end]` (`start <= end < total`).
    Satisfiable { start: u64, end: u64 },
    /// Syntactically valid single byte range that cannot be satisfied on `total` bytes (`416`).
    Unsatisfiable,
}

#[inline]
fn format_content_range(start: u64, end: u64, total: u64) -> HeaderValue {
    let mut s = String::with_capacity(48);
    let _ = write!(s, "bytes {start}-{end}/{total}");
    HeaderValue::from_str(&s).unwrap_or_else(|_| HeaderValue::from_static("bytes */0"))
}

#[inline]
fn build_buffered_partial_response(
    cached: &CachedStaticFile,
    start: u64,
    end: u64,
    content_type: HeaderValue,
    cache_control: Option<&HeaderValue>,
    vary_accept_encoding: bool,
) -> Response<ProxyBody> {
    let (Ok(s), Ok(e)) = (usize::try_from(start), usize::try_from(end)) else {
        return build_range_not_satisfiable_response(cached.fp.len);
    };
    let Some(end_excl) = e.checked_add(1) else {
        return build_range_not_satisfiable_response(cached.fp.len);
    };
    if s >= end_excl || end_excl > cached.bytes.len() {
        return build_range_not_satisfiable_response(cached.fp.len);
    }
    let slice = cached.bytes.slice(s..end_excl);
    let range_len = slice.len();
    let mut resp = Response::new(full_body(slice));
    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
    let headers = resp.headers_mut();
    headers.reserve(8);
    headers.insert(CONTENT_TYPE, content_type);
    headers.insert(ETAG, cached.etag.clone());
    headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(
        CONTENT_RANGE,
        format_content_range(start, end, cached.fp.len),
    );
    headers.insert(CONTENT_LENGTH, HeaderValue::from(range_len));
    if let Some(lm) = &cached.last_modified {
        headers.insert(LAST_MODIFIED, lm.clone());
    }
    if let Some(cc) = cache_control {
        headers.insert(CACHE_CONTROL, cc.clone());
    }
    if vary_accept_encoding {
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    resp
}

/// Build an RFC 9110 §15.5.17 `416 Range Not Satisfiable` response without attaching the target
/// file's `Cache-Control` (preventing CDN cache poisoning of `immutable` URLs), `ETag`,
/// `Last-Modified`, or `Vary`.
fn build_range_not_satisfiable_response(total: u64) -> Response<ProxyBody> {
    let mut resp = error_json(StatusCode::RANGE_NOT_SATISFIABLE, "range not satisfiable");
    let mut cr = String::with_capacity(28);
    let _ = write!(cr, "bytes */{total}");
    let headers = resp.headers_mut();
    if let Ok(hv) = HeaderValue::from_str(&cr) {
        headers.insert(CONTENT_RANGE, hv);
    }
    headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Evaluate `If-Range` + single `Range: bytes=...` when only `FileFingerprint` is available
/// (only formats the strong ETag if an `If-Range` header starting with `"` is present).
#[inline]
fn evaluate_byte_range_fp(
    req_headers: &HeaderMap,
    fp: FileFingerprint,
    is_head: bool,
) -> ByteRangeOutcome {
    if is_head || !req_headers.contains_key(RANGE) {
        return ByteRangeOutcome::Ignore;
    }
    if req_headers.contains_key(IF_RANGE) {
        let (strong_etag, _) = fp.etag_headers();
        if !if_range_matches(req_headers, &strong_etag, fp.mtime_secs) {
            return ByteRangeOutcome::Ignore;
        }
    }
    parse_single_byte_range(req_headers, fp.len)
}

#[inline]
fn evaluate_byte_range(
    req_headers: &HeaderMap,
    fp: FileFingerprint,
    strong_etag: &HeaderValue,
    is_head: bool,
) -> ByteRangeOutcome {
    if is_head || !req_headers.contains_key(RANGE) {
        return ByteRangeOutcome::Ignore;
    }
    if !if_range_matches(req_headers, strong_etag, fp.mtime_secs) {
        return ByteRangeOutcome::Ignore;
    }
    parse_single_byte_range(req_headers, fp.len)
}

/// RFC 9110 §13.1.5 `If-Range`: matches ONLY on exact strong ETag equality (weak `W/` tags
/// MUST NOT match) OR exact `Last-Modified` HTTP-date equality. Missing `If-Range` matches.
fn if_range_matches(req_headers: &HeaderMap, strong_etag: &HeaderValue, mtime_secs: u64) -> bool {
    let mut vals = req_headers.get_all(IF_RANGE).iter();
    let Some(hv) = vals.next() else {
        return true;
    };
    if vals.next().is_some() {
        // Multiple If-Range headers are malformed: fail closed to full 200 OK.
        return false;
    }
    let Ok(raw) = hv.to_str() else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('"') {
        return strong_etag.to_str().ok() == Some(trimmed);
    }
    if trimmed.starts_with("W/") || trimmed.starts_with("w/") {
        return false;
    }
    mtime_secs > 0 && parse_http_date(trimmed) == Some(mtime_secs)
}

/// Compare two non-empty ASCII digit strings numerically without overflowing `u64`.
fn decimal_str_gt(a: &str, b: &str) -> bool {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b)).is_gt()
}

/// RFC 9110 §14.1.2 single byte-range parser (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`).
/// Multi-range specs, non-`bytes` units, and syntactically invalid specs return `Ignore` (serve 200).
fn parse_single_byte_range(req_headers: &HeaderMap, total: u64) -> ByteRangeOutcome {
    let mut vals = req_headers.get_all(RANGE).iter();
    let Some(hv) = vals.next() else {
        return ByteRangeOutcome::Ignore;
    };
    if vals.next().is_some() {
        // Multiple Range headers combine with `,` (multi-range): ignore and serve 200 OK.
        return ByteRangeOutcome::Ignore;
    }
    let Ok(raw) = hv.to_str() else {
        return ByteRangeOutcome::Ignore;
    };
    let trimmed = raw.trim();
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return ByteRangeOutcome::Ignore;
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return ByteRangeOutcome::Ignore;
    }
    let spec = spec.trim();
    if spec.is_empty() || spec.contains(',') {
        return ByteRangeOutcome::Ignore;
    }
    let Some((first_str, last_str)) = spec.split_once('-') else {
        return ByteRangeOutcome::Ignore;
    };
    if first_str.is_empty() && last_str.is_empty() {
        return ByteRangeOutcome::Ignore;
    }
    if (!first_str.is_empty() && !first_str.bytes().all(|b| b.is_ascii_digit()))
        || (!last_str.is_empty() && !last_str.bytes().all(|b| b.is_ascii_digit()))
    {
        return ByteRangeOutcome::Ignore;
    }

    // Suffix-byte-range: `bytes=-N`
    if first_str.is_empty() {
        let suffix = last_str.parse::<u64>().unwrap_or(u64::MAX);
        if suffix == 0 || total == 0 {
            return ByteRangeOutcome::Unsatisfiable;
        }
        let len = suffix.min(total);
        return ByteRangeOutcome::Satisfiable {
            start: total - len,
            end: total - 1,
        };
    }

    // Open-ended int-range: `bytes=N-`
    if last_str.is_empty() {
        let Ok(start) = first_str.parse::<u64>() else {
            return ByteRangeOutcome::Unsatisfiable;
        };
        if total == 0 || start >= total {
            return ByteRangeOutcome::Unsatisfiable;
        }
        return ByteRangeOutcome::Satisfiable {
            start,
            end: total - 1,
        };
    }

    // Closed int-range: `bytes=M-N`
    match (first_str.parse::<u64>(), last_str.parse::<u64>()) {
        (Ok(start), Ok(end)) => {
            if start > end {
                ByteRangeOutcome::Ignore
            } else if total == 0 || start >= total {
                ByteRangeOutcome::Unsatisfiable
            } else {
                ByteRangeOutcome::Satisfiable {
                    start,
                    end: end.min(total - 1),
                }
            }
        }
        (Ok(start), Err(_)) => {
            // `end` > u64::MAX >= start
            if total == 0 || start >= total {
                ByteRangeOutcome::Unsatisfiable
            } else {
                ByteRangeOutcome::Satisfiable {
                    start,
                    end: total - 1,
                }
            }
        }
        (Err(_), Ok(_)) => {
            // `start` > u64::MAX >= end => start > end => invalid
            ByteRangeOutcome::Ignore
        }
        (Err(_), Err(_)) => {
            if decimal_str_gt(first_str, last_str) {
                ByteRangeOutcome::Ignore
            } else {
                ByteRangeOutcome::Unsatisfiable
            }
        }
    }
}

/// RFC 9110 §13.1.2 / §13.1.3 conditional GET/HEAD evaluation with quote-aware entity-tag splitting.
fn is_not_modified(req_headers: &HeaderMap, current_etag: &HeaderValue, mtime_secs: u64) -> bool {
    if req_headers.contains_key(IF_NONE_MATCH) {
        let Ok(cur) = current_etag.to_str() else {
            return false;
        };
        let cur_opaque = strip_weak_prefix(cur.trim());
        for hv in req_headers.get_all(IF_NONE_MATCH) {
            let Ok(s) = hv.to_str() else {
                continue;
            };
            if etag_list_matches(s, cur_opaque) {
                return true;
            }
        }
        return false;
    }

    if mtime_secs > 0 {
        if let Some(ims) = req_headers
            .get(IF_MODIFIED_SINCE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date)
        {
            return mtime_secs <= ims;
        }
    }
    false
}

/// Parse comma-separated RFC 9110 entity-tags without splitting inside quoted opaque-tags.
fn etag_list_matches(header_val: &str, cur_opaque: &str) -> bool {
    let bytes = header_val.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'*' {
            let mut j = i + 1;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j == bytes.len() || bytes[j] == b',' {
                return true;
            }
        }
        let start = i;
        let mut in_quotes = false;
        while i < bytes.len() {
            match bytes[i] {
                b'"' => {
                    in_quotes = !in_quotes;
                    i += 1;
                }
                b',' if !in_quotes => break,
                _ => i += 1,
            }
        }
        let token = header_val[start..i].trim();
        if strip_weak_prefix(token) == cur_opaque {
            return true;
        }
    }
    false
}

/// RFC 9110 §8.8.3 defines the weak indicator `W/` as case-sensitive.
#[inline]
fn strip_weak_prefix(etag: &str) -> &str {
    etag.strip_prefix("W/").unwrap_or(etag)
}

fn mime_type_for_path(path: &Path) -> HeaderValue {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mime = match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" | "cjs" => "application/javascript; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "webmanifest" => "application/manifest+json; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "svg" => "image/svg+xml; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "eot" => "application/vnd.ms-fontobject",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        _ => "application/octet-stream",
    };
    HeaderValue::from_static(mime)
}

/// Format Unix timestamp (seconds) as RFC 7231 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
fn format_http_date(unix_secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (unix_secs / 86_400) as i64;
    let dow = (days.rem_euclid(7)) as usize;
    let (year, month, day, hour, min, sec) = crate::util::unix_to_utc_ymdhms(unix_secs);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[dow],
        day,
        MONTHS[(month - 1) as usize],
        year,
        hour,
        min,
        sec
    )
}

/// Parse RFC 7231 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) into Unix seconds.
fn parse_http_date(raw: &str) -> Option<u64> {
    crate::util::parse_imf_fixdate_unix(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn http_date_format_and_parse_roundtrip() {
        let formatted = format_http_date(784_111_777);
        assert_eq!(formatted, "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(parse_http_date(&formatted), Some(784_111_777));

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(parse_http_date(&format_http_date(now)), Some(now));
        assert_eq!(parse_http_date("Mon, 31 Feb 2026 00:00:00 GMT"), None);
    }

    #[test]
    fn subpath_validation_blocks_traversal_and_hidden_files() {
        assert!(decode_and_validate_subpath("/assets/app.js", false).is_ok());
        assert!(matches!(
            decode_and_validate_subpath("/../etc/passwd", false),
            Err(SubpathReject::BadRequest)
        ));
        assert!(matches!(
            decode_and_validate_subpath("/%2e%2e/secret", false),
            Err(SubpathReject::BadRequest)
        ));
        assert!(matches!(
            decode_and_validate_subpath("/a%2fb", false),
            Err(SubpathReject::BadRequest)
        ));
        assert!(matches!(
            decode_and_validate_subpath("/a\\b", false),
            Err(SubpathReject::BadRequest)
        ));
        assert!(matches!(
            decode_and_validate_subpath("/.env", false),
            Err(SubpathReject::Hidden)
        ));
        assert!(matches!(
            decode_and_validate_subpath("/.git/config", false),
            Err(SubpathReject::Hidden)
        ));
        assert!(decode_and_validate_subpath("/.well-known/security.txt", true).is_ok());
        assert!(parse_safe_relative_path("index.html/").is_none());
    }

    #[test]
    fn if_none_match_weak_comparison_quote_aware_and_case_sensitive() {
        let etag = HeaderValue::from_static("W/\"10-20-30\"");
        let mut h = HeaderMap::new();
        h.insert(IF_NONE_MATCH, HeaderValue::from_static("\"10-20-30\""));
        assert!(is_not_modified(&h, &etag, 100));

        h.insert(
            IF_NONE_MATCH,
            HeaderValue::from_static("\"other\", W/\"10-20-30\""),
        );
        assert!(is_not_modified(&h, &etag, 100));

        // Lowercase `w/` must NOT match per RFC 9110 §8.8.3.
        h.insert(IF_NONE_MATCH, HeaderValue::from_static("w/\"10-20-30\""));
        assert!(!is_not_modified(&h, &etag, 100));

        // Quoted comma inside an entity tag must NOT split and falsely match.
        h.insert(
            IF_NONE_MATCH,
            HeaderValue::from_static("\"a,\\\"10-20-30\\\"\""),
        );
        assert!(!is_not_modified(&h, &etag, 100));

        h.insert(IF_NONE_MATCH, HeaderValue::from_static("*"));
        assert!(is_not_modified(&h, &etag, 100));

        h.insert(IF_NONE_MATCH, HeaderValue::from_static("\"different\""));
        assert!(!is_not_modified(&h, &etag, 100));
    }

    #[test]
    fn mime_type_covers_modern_spa_assets() {
        assert_eq!(
            mime_type_for_path(Path::new("index.html")),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            mime_type_for_path(Path::new("app.mjs")),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(
            mime_type_for_path(Path::new("icon.svg")),
            "image/svg+xml; charset=utf-8"
        );
        assert_eq!(mime_type_for_path(Path::new("font.woff2")), "font/woff2");
        assert_eq!(
            mime_type_for_path(Path::new("module.wasm")),
            "application/wasm"
        );
        assert_eq!(
            mime_type_for_path(Path::new("unknown.bin")),
            "application/octet-stream"
        );
    }

    #[test]
    fn byte_range_parser_and_if_range_follow_rfc9110() {
        let parse = |hdr: &str, total: u64| {
            let mut h = HeaderMap::new();
            h.insert(RANGE, HeaderValue::from_str(hdr).unwrap());
            parse_single_byte_range(&h, total)
        };

        assert_eq!(
            parse("bytes=0-9", 100),
            ByteRangeOutcome::Satisfiable { start: 0, end: 9 }
        );
        assert_eq!(
            parse("BYTES=90-999", 100),
            ByteRangeOutcome::Satisfiable { start: 90, end: 99 }
        );
        assert_eq!(
            parse("bytes=95-", 100),
            ByteRangeOutcome::Satisfiable { start: 95, end: 99 }
        );
        assert_eq!(
            parse("bytes=-10", 100),
            ByteRangeOutcome::Satisfiable { start: 90, end: 99 }
        );
        assert_eq!(
            parse("bytes=-500", 100),
            ByteRangeOutcome::Satisfiable { start: 0, end: 99 }
        );
        // Unsatisfiable ranges -> 416
        assert_eq!(parse("bytes=100-110", 100), ByteRangeOutcome::Unsatisfiable);
        assert_eq!(parse("bytes=100-", 100), ByteRangeOutcome::Unsatisfiable);
        assert_eq!(parse("bytes=-0", 100), ByteRangeOutcome::Unsatisfiable);
        assert_eq!(parse("bytes=0-0", 0), ByteRangeOutcome::Unsatisfiable);
        assert_eq!(parse("bytes=-1", 0), ByteRangeOutcome::Unsatisfiable);
        assert_eq!(
            parse("bytes=999999999999999999999999999-", 100),
            ByteRangeOutcome::Unsatisfiable
        );
        assert_eq!(
            parse("bytes=0-999999999999999999999999999", 100),
            ByteRangeOutcome::Satisfiable { start: 0, end: 99 }
        );
        // Syntactically invalid / multi-range / non-bytes -> Ignore (serve 200)
        assert_eq!(parse("bytes=20-10", 100), ByteRangeOutcome::Ignore);
        assert_eq!(parse("bytes=0-5, 10-15", 100), ByteRangeOutcome::Ignore);
        assert_eq!(parse("items=0-5", 100), ByteRangeOutcome::Ignore);
        assert_eq!(parse("bytes=-", 100), ByteRangeOutcome::Ignore);
        assert_eq!(parse("bytes=+0-5", 100), ByteRangeOutcome::Ignore);
        assert_eq!(parse("bytes=abc-def", 100), ByteRangeOutcome::Ignore);
        assert_eq!(
            parse("bytes=999999999999999999999999999-10", 100),
            ByteRangeOutcome::Ignore
        );

        // Multiple Range headers combine as multi-range -> Ignore
        let mut multi = HeaderMap::new();
        multi.append(RANGE, HeaderValue::from_static("bytes=0-4"));
        multi.append(RANGE, HeaderValue::from_static("bytes=10-14"));
        assert_eq!(
            parse_single_byte_range(&multi, 100),
            ByteRangeOutcome::Ignore
        );

        // If-Range: strong ETag matches, weak ETag MUST NOT match, exact HTTP-date matches
        let strong = HeaderValue::from_static("\"64-2ec10c31-0\"");
        let mtime = 784_111_777u64;
        let date_str = format_http_date(mtime);
        let stale_date = format_http_date(mtime - 1);

        let mut h = HeaderMap::new();
        assert!(if_range_matches(&h, &strong, mtime));

        h.insert(IF_RANGE, strong.clone());
        assert!(if_range_matches(&h, &strong, mtime));

        h.insert(IF_RANGE, HeaderValue::from_static("W/\"64-2ec10c31-0\""));
        assert!(!if_range_matches(&h, &strong, mtime));

        h.insert(IF_RANGE, HeaderValue::from_str(&date_str).unwrap());
        assert!(if_range_matches(&h, &strong, mtime));

        h.insert(IF_RANGE, HeaderValue::from_str(&stale_date).unwrap());
        assert!(!if_range_matches(&h, &strong, mtime));

        // Duplicate If-Range fails closed
        h.append(IF_RANGE, strong.clone());
        assert!(!if_range_matches(&h, &strong, mtime));
    }
}
