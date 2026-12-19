use crate::middleware::compression::{
    CompiledCompression, Encoding, BROTLI_OFFLOAD_THRESHOLD, COMPRESS_OFFLOAD_THRESHOLD,
};
use crate::sharded_map::ShardedMap;
use bytes::Bytes;
use http::header::HeaderMap;
use http::StatusCode;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{watch, OnceCell};

const MAX_CACHE_ENTRIES: usize = 10_000;
const MAX_SINGLE_ENTRY_CAP_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard per-entry cap
const FIXED_ENTRY_OVERHEAD_BYTES: usize = 128;
const MAX_PEER_EVICT_STEPS: usize = 64;

#[inline]
fn atomic_try_add_bounded(counter: &AtomicUsize, amount: usize, max: usize) -> bool {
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

#[inline]
fn atomic_sub_saturating(counter: &AtomicUsize, amount: usize) {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(amount);
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

/// Gateway-wide cache byte budget shared across all endpoint caches.
pub struct GlobalCacheBudget {
    current_bytes: AtomicUsize,
    max_bytes: usize,
    caches: Mutex<Vec<Weak<ResponseCache>>>,
    evict_cursor: AtomicUsize,
}

impl GlobalCacheBudget {
    pub fn new(max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            current_bytes: AtomicUsize::new(0),
            max_bytes: max_bytes.max(1),
            caches: Mutex::new(Vec::new()),
            evict_cursor: AtomicUsize::new(0),
        })
    }

    #[inline]
    pub fn current_bytes(&self) -> usize {
        self.current_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    fn register(&self, cache: &Arc<ResponseCache>) {
        self.caches.lock().push(Arc::downgrade(cache));
    }

    /// Remove stale `Weak` handles left behind by dropped endpoint caches (e.g. after SIGHUP reload).
    pub fn prune_dropped(&self) {
        self.caches.lock().retain(|w| w.strong_count() > 0);
    }

    #[inline]
    fn try_reserve(&self, amount: usize) -> bool {
        atomic_try_add_bounded(&self.current_bytes, amount, self.max_bytes)
    }

    #[inline]
    fn release(&self, amount: usize) {
        atomic_sub_saturating(&self.current_bytes, amount);
    }

    /// Evict oldest entries round-robin across registered endpoint caches until `needed`
    /// bytes fit within `self.max_bytes` or `MAX_PEER_EVICT_STEPS` is reached.
    /// Must only be called when the caller holds NO cache `evict_queue` lock.
    fn evict_from_peers(&self, needed: usize) {
        let peers: Vec<Arc<ResponseCache>> = {
            let guard = self.caches.lock();
            guard.iter().filter_map(Weak::upgrade).collect()
        };
        if peers.is_empty() {
            return;
        }
        let n = peers.len();
        let mut idle_streak = 0usize;
        for _ in 0..MAX_PEER_EVICT_STEPS {
            if self.current_bytes().saturating_add(needed) <= self.max_bytes {
                break;
            }
            let idx = self.evict_cursor.fetch_add(1, Ordering::Relaxed) % n;
            if peers[idx].evict_one_oldest() {
                idle_streak = 0;
            } else {
                idle_streak += 1;
                if idle_streak >= n {
                    break;
                }
            }
        }
    }
}

/// High bit stored inside `CacheBudget::endpoint_bytes` once `ResponseCache` is dropped.
/// Ensures zero leaks and zero double-releases between `ResponseCache::drop`, lazy variant
/// memoization, and in-flight evictions across any thread interleaving.
const BUDGET_CLOSED_BIT: usize = 1usize << (usize::BITS - 1);
const BUDGET_MAX_TRACKED: usize = BUDGET_CLOSED_BIT - 1;

struct CacheBudget {
    endpoint_bytes: AtomicUsize,
    endpoint_max_bytes: usize,
    global: Arc<GlobalCacheBudget>,
}

impl CacheBudget {
    #[inline]
    fn current_bytes(&self) -> usize {
        self.endpoint_bytes.load(Ordering::Relaxed) & !BUDGET_CLOSED_BIT
    }

    #[inline]
    fn add_endpoint_bytes(&self, amount: usize) {
        let mut cur = self.endpoint_bytes.load(Ordering::Relaxed);
        loop {
            if cur & BUDGET_CLOSED_BIT != 0 {
                return;
            }
            let next = (cur.saturating_add(amount)).min(BUDGET_MAX_TRACKED);
            match self.endpoint_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically reserve `amount` bytes from BOTH the per-endpoint budget and the gateway-wide
    /// budget (used for lazy gzip/br compressed variants so they never exceed either budget).
    #[inline]
    fn try_reserve_variant(&self, amount: usize) -> bool {
        if self.endpoint_bytes.load(Ordering::Acquire) & BUDGET_CLOSED_BIT != 0 {
            return false;
        }
        if !self.global.try_reserve(amount) {
            return false;
        }
        let mut cur = self.endpoint_bytes.load(Ordering::Acquire);
        loop {
            if cur & BUDGET_CLOSED_BIT != 0 {
                self.global.release(amount);
                return false;
            }
            let next = cur.saturating_add(amount);
            if next > self.endpoint_max_bytes || next > BUDGET_MAX_TRACKED {
                self.global.release(amount);
                return false;
            }
            match self.endpoint_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn release_both(&self, amount: usize) {
        let mut cur = self.endpoint_bytes.load(Ordering::Acquire);
        loop {
            if cur & BUDGET_CLOSED_BIT != 0 {
                // `ResponseCache::drop` already swept and released all remaining endpoint bytes.
                return;
            }
            let sub = cur.min(amount);
            let next = cur - sub;
            match self.endpoint_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if sub > 0 {
                        self.global.release(sub);
                    }
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn close_and_release_all(&self) {
        let prev = self
            .endpoint_bytes
            .swap(BUDGET_CLOSED_BIT, Ordering::SeqCst);
        let remaining = prev & !BUDGET_CLOSED_BIT;
        if remaining > 0 {
            self.global.release(remaining);
        }
    }
}

pub struct CachedResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub stored_at: Instant,
    pub initial_age_secs: u64,
    pub allow_shared_with_auth: bool,
    pub must_revalidate: bool,
    pub expires_at: Instant,
    pub stale_until: Instant,
    generation: u64,
    base_bytes: usize,
    extra_bytes: AtomicUsize,
    evicted: AtomicBool,
    budget: Arc<CacheBudget>,
    gzip_body: OnceCell<Option<Bytes>>,
    br_body: OnceCell<Option<Bytes>>,
}

impl CachedResponse {
    /// Current RFC 9111 §5.1 `Age` in whole seconds (`initial_age_secs + resident_time`).
    #[inline]
    pub fn current_age_secs(&self) -> u64 {
        self.initial_age_secs
            .saturating_add(self.stored_at.elapsed().as_secs())
    }

    /// Atomically mark this entry removed from the cache and release its base + memoized
    /// compressed bytes exactly once without double-counting or underflow.
    #[inline]
    fn release_from_budget(&self) {
        if !self.evicted.swap(true, Ordering::SeqCst) {
            let extra = self.extra_bytes.swap(0, Ordering::SeqCst);
            self.budget.release_both(self.base_bytes + extra);
        }
    }

    #[inline]
    fn reserve_memoized_variant(&self, bytes: Bytes) -> Option<Bytes> {
        if self.evicted.load(Ordering::SeqCst) {
            return None;
        }
        if self.budget.try_reserve_variant(bytes.len()) {
            self.extra_bytes.fetch_add(bytes.len(), Ordering::SeqCst);
            // SeqCst pair with `release_from_budget` guarantees neither side misses the other.
            if self.evicted.load(Ordering::SeqCst) {
                let leaked = self.extra_bytes.swap(0, Ordering::SeqCst);
                if leaked > 0 {
                    self.budget.release_both(leaked);
                }
                return None;
            }
            Some(bytes)
        } else {
            None
        }
    }

    #[inline]
    fn try_memoize_variant(
        &self,
        slot: &OnceCell<Option<Bytes>>,
        compressed: Option<Bytes>,
    ) -> Option<Bytes> {
        let Some(bytes) = compressed else {
            let _ = slot.set(None);
            return None;
        };
        if self.evicted.load(Ordering::SeqCst) {
            return Some(bytes);
        }
        // Only memoize the compressed variant if it fits within both endpoint and global byte budgets.
        // If budgets are full, still return the compressed bytes for this request without exceeding limits.
        if self.budget.try_reserve_variant(bytes.len()) {
            if slot.set(Some(bytes.clone())).is_ok() {
                self.extra_bytes.fetch_add(bytes.len(), Ordering::SeqCst);
                // SeqCst pair with `release_from_budget` guarantees neither side misses the other.
                if self.evicted.load(Ordering::SeqCst) {
                    let leaked = self.extra_bytes.swap(0, Ordering::SeqCst);
                    if leaked > 0 {
                        self.budget.release_both(leaked);
                    }
                }
            } else {
                // Another task populated the slot concurrently; release our duplicate reservation.
                self.budget.release_both(bytes.len());
            }
        }
        Some(bytes)
    }

    /// Lazily compress & memoize this cached response for `enc` so subsequent cache HITs are zero-copy.
    #[inline]
    pub fn get_or_compress(&self, comp: &CompiledCompression, enc: Encoding) -> Option<Bytes> {
        let slot = match enc {
            Encoding::Gzip => &self.gzip_body,
            Encoding::Brotli => &self.br_body,
        };
        if let Some(existing) = slot.get() {
            return existing.clone();
        }
        let compressed = comp.compress_bytes(enc, &self.body);
        self.try_memoize_variant(slot, compressed)
    }

    /// Async variant of `get_or_compress` that coalesces concurrent cold-hit compressions via
    /// `tokio::sync::OnceCell` and offloads large payloads to `spawn_blocking`.
    ///
    /// Uses `get_or_try_init` so transient compression-pool saturation or cache byte-budget
    /// exhaustion never permanently poisons `slot` with `None` (while still returning already
    /// computed compressed bytes to the caller if budget reservation failed).
    pub async fn get_or_compress_async(
        &self,
        comp: &CompiledCompression,
        enc: Encoding,
    ) -> Option<Bytes> {
        use crate::middleware::compression::CompressOutcome;

        let slot = match enc {
            Encoding::Gzip => &self.gzip_body,
            Encoding::Brotli => &self.br_body,
        };
        if let Some(existing) = slot.get() {
            return existing.clone();
        }
        let offload_threshold = match enc {
            Encoding::Brotli => BROTLI_OFFLOAD_THRESHOLD,
            Encoding::Gzip => COMPRESS_OFFLOAD_THRESHOLD,
        };
        if self.body.len() < offload_threshold {
            return self.get_or_compress(comp, enc);
        }
        if self.evicted.load(Ordering::SeqCst) {
            return CompiledCompression::compress_bytes_async(enc, self.body.clone()).await;
        }
        enum MemoizeTransient {
            Busy,
            Unreserved(Bytes),
        }
        match slot
            .get_or_try_init(|| async {
                match CompiledCompression::compress_bytes_async_outcome(enc, self.body.clone())
                    .await
                {
                    CompressOutcome::Incompressible => Ok(None),
                    CompressOutcome::Busy => Err(MemoizeTransient::Busy),
                    CompressOutcome::Compressed(bytes) => {
                        if let Some(reserved) = self.reserve_memoized_variant(bytes.clone()) {
                            Ok(Some(reserved))
                        } else {
                            Err(MemoizeTransient::Unreserved(bytes))
                        }
                    }
                }
            })
            .await
        {
            Ok(opt) => opt.clone(),
            Err(MemoizeTransient::Busy) => None,
            Err(MemoizeTransient::Unreserved(bytes)) => Some(bytes),
        }
    }
}

/// Outcome of looking up a key in `ResponseCache` with optional stale-while-revalidate.
pub enum CacheLookup {
    /// Entry is within its fresh `cache_ttl`.
    Fresh(Arc<CachedResponse>),
    /// Entry is past `cache_ttl` but still within `cache_stale_while_revalidate`.
    Stale(Arc<CachedResponse>),
    /// Entry is absent or past both `cache_ttl` and `cache_stale_while_revalidate`.
    Miss,
}

/// Outcome broadcast by a singleflight cache miss leader to all waiting callers.
#[derive(Clone)]
pub enum CoalesceOutcome {
    /// Leader stored a cacheable entry; waiters serve this entry with `x-axle-cache: COALESCED`.
    Cached(Arc<CachedResponse>),
    /// Leader received a non-cacheable response (e.g. Set-Cookie, no-store, 5xx, too large, streamed);
    /// waiters must NOT share it and must fall back to their own uncoalesced upstream call.
    Uncacheable,
}

/// Role assigned by `ResponseCache::begin_coalesce` on a cache miss.
pub enum CoalesceRole {
    /// Caller owns the upstream fetch for `key` and must publish an outcome (or drop to trigger takeover).
    Leader(InFlightLeader),
    /// Another task is already fetching `key`; await `rx.wait_for(|v| v.is_some())`.
    Waiter(watch::Receiver<Option<CoalesceOutcome>>),
    /// Distinct in-flight key cap reached; proceed uncoalesced without blocking.
    Bypass,
}

/// RAII guard for a singleflight cache-miss leader. Dropping without calling `complete_cached`
/// or `complete_uncacheable` (e.g. client disconnect or timeout) removes the in-flight entry and
/// closes the watch channel so one waiting caller takes over immediately.
pub struct InFlightLeader {
    cache: Arc<ResponseCache>,
    key: String,
    tx: Option<watch::Sender<Option<CoalesceOutcome>>>,
    finished: bool,
}

impl InFlightLeader {
    /// Publish a freshly stored cacheable entry to all waiters and release the in-flight slot.
    pub fn complete_cached(mut self, entry: Arc<CachedResponse>) {
        self.finish(Some(CoalesceOutcome::Cached(entry)));
    }

    /// Notify waiters that the leader's response was not cacheable so each falls back uncoalesced.
    pub fn complete_uncacheable(mut self) {
        self.finish(Some(CoalesceOutcome::Uncacheable));
    }

    fn finish(&mut self, outcome: Option<CoalesceOutcome>) {
        if self.finished {
            return;
        }
        self.finished = true;
        if self.cache.in_flight.remove(&self.key).is_some() {
            atomic_sub_saturating(&self.cache.in_flight_count, 1);
        }
        if let (Some(tx), Some(val)) = (self.tx.take(), outcome) {
            let _ = tx.send(Some(val));
        }
    }
}

impl Drop for InFlightLeader {
    fn drop(&mut self) {
        self.finish(None);
    }
}

pub struct ResponseCache {
    ttl: Duration,
    stale_while_revalidate: Duration,
    max_entries: usize,
    max_entry_bytes: usize,
    budget: Arc<CacheBudget>,
    next_gen: AtomicU64,
    entries: ShardedMap<String, Arc<CachedResponse>>,
    /// FIFO insertion order `(key, generation)` for O(1) amortized eviction.
    evict_queue: Mutex<VecDeque<(String, u64)>>,
    /// Per-cache singleflight map coalescing concurrent misses per key, bounded by `max_entries`.
    in_flight: ShardedMap<String, watch::Receiver<Option<CoalesceOutcome>>>,
    in_flight_count: AtomicUsize,
}

impl Drop for ResponseCache {
    fn drop(&mut self) {
        self.budget.close_and_release_all();
    }
}

fn estimate_entry_bytes(key: &str, headers: &HeaderMap, body: &Bytes) -> usize {
    let hdr_bytes: usize = headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 16)
        .sum();
    FIXED_ENTRY_OVERHEAD_BYTES + key.len() + hdr_bytes + body.len()
}

impl ResponseCache {
    pub fn new(ttl: Duration, max_bytes: usize) -> Arc<Self> {
        let global = GlobalCacheBudget::new(max_bytes);
        Self::new_shared(ttl, max_bytes, global)
    }

    pub fn new_shared(
        ttl: Duration,
        max_bytes: usize,
        global: Arc<GlobalCacheBudget>,
    ) -> Arc<Self> {
        Self::new_shared_with_swr(ttl, Duration::ZERO, max_bytes, global)
    }

    pub fn new_shared_with_swr(
        ttl: Duration,
        stale_while_revalidate: Duration,
        max_bytes: usize,
        global: Arc<GlobalCacheBudget>,
    ) -> Arc<Self> {
        Self::with_limits_shared_swr(
            ttl,
            stale_while_revalidate,
            MAX_CACHE_ENTRIES,
            max_bytes,
            global,
        )
    }

    pub fn with_limits(ttl: Duration, max_entries: usize, max_bytes: usize) -> Arc<Self> {
        let global = GlobalCacheBudget::new(max_bytes);
        Self::with_limits_shared(ttl, max_entries, max_bytes, global)
    }

    pub fn with_limits_shared(
        ttl: Duration,
        max_entries: usize,
        max_bytes: usize,
        global: Arc<GlobalCacheBudget>,
    ) -> Arc<Self> {
        Self::with_limits_shared_swr(ttl, Duration::ZERO, max_entries, max_bytes, global)
    }

    pub fn with_limits_shared_swr(
        ttl: Duration,
        stale_while_revalidate: Duration,
        max_entries: usize,
        max_bytes: usize,
        global: Arc<GlobalCacheBudget>,
    ) -> Arc<Self> {
        let max_bytes = max_bytes.clamp(1, BUDGET_MAX_TRACKED);
        let max_entries = max_entries.max(1);
        let effective_cap = max_bytes.min(global.max_bytes());
        // Single response body must not exceed min(2 MiB, effective_cap / 4) (at least 1 byte)
        let max_entry_bytes = (effective_cap / 4).clamp(1, MAX_SINGLE_ENTRY_CAP_BYTES);
        let cache = Arc::new(Self {
            ttl,
            stale_while_revalidate,
            max_entries,
            max_entry_bytes,
            budget: Arc::new(CacheBudget {
                endpoint_bytes: AtomicUsize::new(0),
                endpoint_max_bytes: max_bytes,
                global: Arc::clone(&global),
            }),
            next_gen: AtomicU64::new(1),
            entries: ShardedMap::with_capacity(max_entries.min(256)),
            evict_queue: Mutex::new(VecDeque::with_capacity(max_entries.min(256))),
            in_flight: ShardedMap::with_capacity(64),
            in_flight_count: AtomicUsize::new(0),
        });
        global.register(&cache);
        cache
    }

    #[inline]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    #[inline]
    pub fn stale_while_revalidate(&self) -> Duration {
        self.stale_while_revalidate
    }

    #[inline]
    pub fn max_entry_bytes(&self) -> usize {
        self.max_entry_bytes
    }

    #[inline]
    pub fn current_bytes(&self) -> usize {
        self.budget.current_bytes()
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
    pub fn in_flight_len(&self) -> usize {
        self.in_flight_count.load(Ordering::Relaxed)
    }

    /// Coordinate concurrent misses for `key` via per-cache singleflight.
    /// Bounded to `self.max_entries` distinct in-flight keys; beyond that returns `CoalesceRole::Bypass`.
    pub fn begin_coalesce(self: &Arc<Self>, key: &str) -> CoalesceRole {
        self.try_claim_leader::<true>(key)
    }

    /// Claim leadership for a background stale-while-revalidate refresh without blocking.
    /// Reuses the same singleflight `in_flight` map as `begin_coalesce` so at most one refresh
    /// ever runs per key at a time. Returns `None` if a refresh is already active or cap is full.
    pub fn try_begin_background_refresh(self: &Arc<Self>, key: &str) -> Option<InFlightLeader> {
        match self.try_claim_leader::<false>(key) {
            CoalesceRole::Leader(leader) => Some(leader),
            CoalesceRole::Waiter(_) | CoalesceRole::Bypass => None,
        }
    }

    fn try_claim_leader<const RETURN_WAITER: bool>(self: &Arc<Self>, key: &str) -> CoalesceRole {
        if RETURN_WAITER {
            // Fast check: if a leader is already active for this key, always coalesce onto it.
            if let Some(rx) = self.in_flight.get(key) {
                return CoalesceRole::Waiter(rx.clone());
            }
        } else if self.in_flight.contains_key(key) {
            return CoalesceRole::Bypass;
        }

        // Fast reject without acquiring shard write lock if in-flight cap is already full.
        if self.in_flight_count.load(Ordering::Relaxed) >= self.max_entries {
            return CoalesceRole::Bypass;
        }

        self.in_flight.with_entry(key.to_string(), |entry| {
            use std::collections::hash_map::Entry;
            match entry {
                Entry::Occupied(occ) => {
                    if RETURN_WAITER {
                        CoalesceRole::Waiter(occ.get().clone())
                    } else {
                        CoalesceRole::Bypass
                    }
                }
                Entry::Vacant(vac) => {
                    if !atomic_try_add_bounded(&self.in_flight_count, 1, self.max_entries) {
                        return CoalesceRole::Bypass;
                    }
                    let (tx, rx) = watch::channel(None);
                    vac.insert(rx);
                    CoalesceRole::Leader(InFlightLeader {
                        cache: Arc::clone(self),
                        key: key.to_string(),
                        tx: Some(tx),
                        finished: false,
                    })
                }
            }
        })
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<Arc<CachedResponse>> {
        match self.lookup(key) {
            CacheLookup::Fresh(entry) => Some(entry),
            CacheLookup::Stale(_) | CacheLookup::Miss => None,
        }
    }

    #[inline]
    pub fn lookup(&self, key: &str) -> CacheLookup {
        let now = Instant::now();
        let expired_gen = {
            let Some(entry) = self.entries.get(key) else {
                return CacheLookup::Miss;
            };
            if entry.expires_at > now {
                return CacheLookup::Fresh(Arc::clone(entry.value()));
            }
            if entry.stale_until > now {
                return CacheLookup::Stale(Arc::clone(entry.value()));
            }
            entry.generation
        };
        // Lazily remove entry past both TTL and SWR window and reclaim its byte accounting
        if let Some((_, old)) = self
            .entries
            .remove_if(key, |_, v| v.generation == expired_gen)
        {
            old.release_from_budget();
        }
        CacheLookup::Miss
    }

    /// Pop and evict one live entry from the front of this cache's FIFO queue.
    /// Returns `true` if a live entry was evicted and bytes were freed.
    fn evict_one_oldest(&self) -> bool {
        let mut queue = self.evict_queue.lock();
        while let Some((old_key, old_gen)) = queue.pop_front() {
            if let Some((_, removed)) = self
                .entries
                .remove_if(&old_key, |_, v| v.generation == old_gen)
            {
                removed.release_from_budget();
                return true;
            }
        }
        false
    }

    pub fn insert(
        &self,
        key: String,
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
    ) -> Option<Arc<CachedResponse>> {
        self.insert_with_deadlines(
            key,
            status,
            headers,
            body,
            self.ttl,
            self.stale_while_revalidate,
        )
    }

    pub fn insert_with_deadlines(
        &self,
        key: String,
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
        fresh_for: Duration,
        stale_for: Duration,
    ) -> Option<Arc<CachedResponse>> {
        self.insert_with_metadata(
            key, status, headers, body, fresh_for, stale_for, 0, false, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_with_metadata(
        &self,
        key: String,
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
        fresh_for: Duration,
        stale_for: Duration,
        initial_age_secs: u64,
        allow_shared_with_auth: bool,
        must_revalidate: bool,
    ) -> Option<Arc<CachedResponse>> {
        if body.len() > self.max_entry_bytes {
            return None;
        }
        let effective_stale_for = if must_revalidate {
            Duration::ZERO
        } else {
            stale_for
        };
        let now = Instant::now();
        let expires_at = now.checked_add(fresh_for)?;
        let stale_until = expires_at.checked_add(effective_stale_for)?;
        let base_bytes = estimate_entry_bytes(&key, &headers, &body);
        if base_bytes > self.budget.endpoint_max_bytes
            || base_bytes > self.budget.global.max_bytes()
        {
            return None;
        }

        // Step 1: Reserve `base_bytes` from the gateway-wide budget without holding nested locks.
        if !self.budget.global.try_reserve(base_bytes) {
            // Try freeing our own oldest entries first
            while self
                .budget
                .global
                .current_bytes()
                .saturating_add(base_bytes)
                > self.budget.global.max_bytes()
            {
                if !self.evict_one_oldest() {
                    break;
                }
            }
            if !self.budget.global.try_reserve(base_bytes) {
                // Reclaim space fairly from peer endpoint caches (no lock held here)
                self.budget.global.evict_from_peers(base_bytes);
                if !self.budget.global.try_reserve(base_bytes) {
                    return None;
                }
            }
        }

        let gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
        let new_entry = Arc::new(CachedResponse {
            status,
            headers,
            body,
            stored_at: now,
            initial_age_secs,
            allow_shared_with_auth,
            must_revalidate,
            expires_at,
            stale_until,
            generation: gen,
            base_bytes,
            extra_bytes: AtomicUsize::new(0),
            evicted: AtomicBool::new(false),
            budget: Arc::clone(&self.budget),
            gzip_body: OnceCell::new(),
            br_body: OnceCell::new(),
        });

        let mut queue = self.evict_queue.lock();

        // Account `base_bytes` in `endpoint_bytes` BEFORE publishing to `self.entries` so a
        // concurrent lazy expiry in `lookup()` can never decrement `endpoint_bytes` before
        // this entry's bytes have been added.
        self.budget.add_endpoint_bytes(base_bytes);

        // Remove any prior version of the same key so byte accounting stays exact
        if let Some(prev) = self.entries.insert(key.clone(), Arc::clone(&new_entry)) {
            prev.release_from_budget();
        }
        queue.push_back((key, gen));

        // O(1) amortized eviction: pop oldest entries until both endpoint byte budget and entry cap hold
        while self.current_bytes() > self.budget.endpoint_max_bytes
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
                removed.release_from_budget();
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
                removed.release_from_budget();
            }
        }

        Some(new_entry)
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
                "current_bytes {} exceeded budget 2000 at step {i}",
                cache.current_bytes()
            );
        }
        // Oldest keys should have been evicted, newest key remains
        assert!(cache.get("k0").is_none());
        assert!(cache.get("k9").is_some());
    }

    #[test]
    fn respects_max_entries_cap_with_fifo_eviction() {
        let cache = ResponseCache::with_limits(Duration::from_secs(60), 3, 1024 * 1024);
        for i in 0..5 {
            cache.insert(
                format!("k{i}"),
                StatusCode::OK,
                HeaderMap::new(),
                Bytes::from_static(b"ok"),
            );
            assert!(cache.len() <= 3);
        }
        assert!(cache.get("k0").is_none());
        assert!(cache.get("k1").is_none());
        assert!(cache.get("k2").is_some());
        assert!(cache.get("k3").is_some());
        assert!(cache.get("k4").is_some());
    }

    #[test]
    fn compressed_variants_never_exceed_cache_byte_budget() {
        // max_bytes = 1600 => max_entry_bytes = 400.
        // Insert 3 entries (~520 bytes each) to fill close to 1600 bytes.
        let cache = ResponseCache::with_limits(Duration::from_secs(60), 100, 1600);
        let comp = CompiledCompression {
            enabled: true,
            min_bytes: 64,
            gzip: true,
            brotli: true,
            excluded_content_types: Vec::new(),
            included_content_types: Vec::new(),
            default_encoding: None,
        };
        let payload = Bytes::from("compressible-text-0123456789-".repeat(13));
        assert!(payload.len() <= cache.max_entry_bytes());

        cache.insert(
            "e1".into(),
            StatusCode::OK,
            HeaderMap::new(),
            payload.clone(),
        );
        cache.insert(
            "e2".into(),
            StatusCode::OK,
            HeaderMap::new(),
            payload.clone(),
        );
        cache.insert("e3".into(), StatusCode::OK, HeaderMap::new(), payload);
        assert!(cache.current_bytes() <= 1600);

        // Request gzip and brotli variants on every cached entry:
        // compressed bytes must still be returned, while cached memory never exceeds 1600!
        for k in ["e1", "e2", "e3"] {
            if let Some(entry) = cache.get(k) {
                assert!(entry.get_or_compress(&comp, Encoding::Gzip).is_some());
                assert!(
                    cache.current_bytes() <= 1600,
                    "gzip variant exceeded budget: {}",
                    cache.current_bytes()
                );
                assert!(entry.get_or_compress(&comp, Encoding::Brotli).is_some());
                assert!(
                    cache.current_bytes() <= 1600,
                    "brotli variant exceeded budget: {}",
                    cache.current_bytes()
                );
            }
        }
    }

    #[test]
    fn shared_global_cache_budget_bounds_total_across_endpoints() {
        // Two endpoint caches (each 4096 max) sharing a 2048-byte gateway-wide total cap.
        let global = GlobalCacheBudget::new(2048);
        let ep_a = ResponseCache::with_limits_shared(
            Duration::from_secs(60),
            100,
            4096,
            Arc::clone(&global),
        );
        let ep_b = ResponseCache::with_limits_shared(
            Duration::from_secs(60),
            100,
            4096,
            Arc::clone(&global),
        );

        let body = Bytes::from(vec![b'z'; 400]);
        for i in 0..4 {
            ep_a.insert(
                format!("a{i}"),
                StatusCode::OK,
                HeaderMap::new(),
                body.clone(),
            );
            assert!(global.current_bytes() <= 2048);
        }
        assert!(!ep_a.is_empty());

        // Inserting into ep_b must evict from ep_a to stay within the 2048-byte global cap
        for i in 0..4 {
            ep_b.insert(
                format!("b{i}"),
                StatusCode::OK,
                HeaderMap::new(),
                body.clone(),
            );
            assert!(
                global.current_bytes() <= 2048,
                "global cache bytes {} exceeded 2048",
                global.current_bytes()
            );
            assert_eq!(
                ep_a.current_bytes() + ep_b.current_bytes(),
                global.current_bytes()
            );
        }
        assert!(
            ep_b.get("b3").is_some(),
            "ep_b must be able to cache by evicting peer entries"
        );
    }

    #[test]
    fn swr_stale_entries_keep_exact_byte_budget_across_replace_evict_and_expiry() {
        let global = GlobalCacheBudget::new(8192);
        let cache = ResponseCache::with_limits_shared_swr(
            Duration::from_millis(40),
            Duration::from_millis(300),
            2,
            4096,
            Arc::clone(&global),
        );
        let comp = CompiledCompression {
            enabled: true,
            min_bytes: 32,
            gzip: true,
            brotli: true,
            excluded_content_types: Vec::new(),
            included_content_types: Vec::new(),
            default_encoding: None,
        };
        let payload = Bytes::from("swr-budget-payload-0123456789-".repeat(8));

        let e1 = cache
            .insert(
                "k1".into(),
                StatusCode::OK,
                HeaderMap::new(),
                payload.clone(),
            )
            .expect("k1 cached");
        assert!(e1.get_or_compress(&comp, Encoding::Gzip).is_some());
        let bytes_with_gzip = cache.current_bytes();
        assert_eq!(bytes_with_gzip, global.current_bytes());
        assert!(bytes_with_gzip > payload.len());

        // Wait past TTL (40ms) into SWR window (300ms): stale entry still counts against both budgets
        std::thread::sleep(Duration::from_millis(60));
        match cache.lookup("k1") {
            CacheLookup::Stale(stale) => assert_eq!(stale.body, payload),
            _ => panic!("expected CacheLookup::Stale inside SWR window"),
        }
        assert_eq!(cache.current_bytes(), bytes_with_gzip);
        assert_eq!(global.current_bytes(), bytes_with_gzip);

        // Replacing stale entry with a smaller payload releases old base+gzip bytes exactly once
        let small = Bytes::from_static(b"tiny");
        cache
            .insert("k1".into(), StatusCode::OK, HeaderMap::new(), small.clone())
            .expect("k1 replaced");
        let after_replace = cache.current_bytes();
        assert_eq!(after_replace, global.current_bytes());
        assert!(
            after_replace < bytes_with_gzip,
            "old stale entry bytes must be released on replace"
        );

        // Evicting stale/live entries via max_entries=2 keeps budgets exact
        cache
            .insert("k2".into(), StatusCode::OK, HeaderMap::new(), small.clone())
            .unwrap();
        cache
            .insert("k3".into(), StatusCode::OK, HeaderMap::new(), small.clone())
            .unwrap();
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.current_bytes(), global.current_bytes());

        // Wait past TTL + SWR window: lazy lookup removes entries and brings both budgets to 0
        std::thread::sleep(Duration::from_millis(380));
        assert!(matches!(cache.lookup("k2"), CacheLookup::Miss));
        assert!(matches!(cache.lookup("k3"), CacheLookup::Miss));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.current_bytes(), 0);
        assert_eq!(global.current_bytes(), 0);
    }

    #[test]
    fn singleflight_in_flight_map_is_bounded_and_bypasses_when_full() {
        let cache = ResponseCache::with_limits(Duration::from_secs(60), 2, 1024 * 1024);

        let l1 = match cache.begin_coalesce("k1") {
            CoalesceRole::Leader(l) => l,
            _ => panic!("expected Leader for k1"),
        };
        let l2 = match cache.begin_coalesce("k2") {
            CoalesceRole::Leader(l) => l,
            _ => panic!("expected Leader for k2"),
        };
        assert_eq!(cache.in_flight_len(), 2);

        // Existing key still coalesces even at capacity
        assert!(matches!(
            cache.begin_coalesce("k1"),
            CoalesceRole::Waiter(_)
        ));
        // New distinct key beyond max_entries proceeds uncoalesced (Bypass) instead of blocking
        assert!(matches!(cache.begin_coalesce("k3"), CoalesceRole::Bypass));

        drop(l1);
        drop(l2);
        assert_eq!(cache.in_flight_len(), 0);
    }
}
