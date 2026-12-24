use parking_lot::{MappedRwLockReadGuard, RwLock, RwLockReadGuard};
use std::borrow::Borrow;
use std::collections::hash_map::{Entry, RandomState};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};
use std::ops::Deref;
use std::sync::atomic::{AtomicUsize, Ordering};

const FAST_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

/// Fast, per-instance randomly-seeded 64-bit hasher (`FxHash`-style word-at-a-time mixing with
/// 64-bit avalanche finalization so both low bucket indices and `hashbrown`'s top-7 H2 tag bits
/// stay uniformly distributed).
///
/// Safe for:
/// - Shard selection in [`ShardedMap`] (while inner shards default to `RandomState` SipHash),
/// - Immutable operator-configured lookup tables (`RouterTable`), and
/// - Pre-hashed or operator-bounded keys (SHA-256 `[u8; 32]`, metric labels, verified disk paths).
#[derive(Clone)]
pub struct SeededFastBuildHasher {
    seed: u64,
}

impl SeededFastBuildHasher {
    #[inline]
    pub fn new() -> Self {
        let seed = RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15u64) | 1;
        Self { seed }
    }
}

impl Default for SeededFastBuildHasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

pub struct SeededFastHasher {
    hash: u64,
}

impl SeededFastHasher {
    #[inline(always)]
    fn mix_word(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FAST_HASH_K);
    }
}

impl Hasher for SeededFastHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            self.mix_word(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
            self.mix_word(word);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes([bytes[0], bytes[1]]) as u64;
            self.mix_word(word);
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.mix_word(b as u64);
        }
    }

    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        self.mix_word(i as u64);
    }

    #[inline(always)]
    fn write_u16(&mut self, i: u16) {
        self.mix_word(i as u64);
    }

    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.mix_word(i as u64);
    }

    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.mix_word(i);
    }

    #[inline(always)]
    fn write_usize(&mut self, i: usize) {
        self.mix_word(i as u64);
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        let mut h = self.hash;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^ (h >> 33)
    }
}

impl BuildHasher for SeededFastBuildHasher {
    type Hasher = SeededFastHasher;

    #[inline(always)]
    fn build_hasher(&self) -> Self::Hasher {
        SeededFastHasher { hash: self.seed }
    }
}

use crate::util::CachePadded;

type Shard<K, V, S> = CachePadded<RwLock<HashMap<K, V, S>>>;

/// Sharded map using [`SeededFastBuildHasher`] inside each shard (only for pre-hashed or
/// operator-bounded keys where untrusted callers cannot inject arbitrary HashDoS keys).
pub type FastShardedMap<K, V> = ShardedMap<K, V, SeededFastBuildHasher>;

/// Read guard over a value inside a [`ShardedMap`], holding only its shard's shared read lock.
pub struct Ref<'a, V> {
    guard: MappedRwLockReadGuard<'a, V>,
}

impl<V> Ref<'_, V> {
    #[inline]
    pub fn value(&self) -> &V {
        &self.guard
    }
}

impl<V> Deref for Ref<'_, V> {
    type Target = V;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

/// Lock-sharded concurrent hash map backed by `parking_lot::RwLock<HashMap<K, V, S>>`.
///
/// Uses power-of-two cache-line-padded shards, a per-instance randomly-seeded fast shard
/// selector (eliminating double SipHash on every lookup while keeping inner shards on
/// `RandomState` SipHash by default), and a cache-line-padded `AtomicUsize` length counter so
/// `len()` / `is_empty()` are O(1) lock-free without false sharing.
pub struct ShardedMap<K, V, S = RandomState> {
    shards: Box<[Shard<K, V, S>]>,
    shift: u32,
    shard_hasher: SeededFastBuildHasher,
    len: CachePadded<AtomicUsize>,
}

/// Ensures `ShardedMap::len` stays synchronized with a shard's `HashMap::len` even if a user
/// closure panics after mutating the shard (`parking_lot::RwLock` does not poison on panic).
struct LenSyncGuard<'a, K, V, S> {
    len: &'a AtomicUsize,
    shard: parking_lot::RwLockWriteGuard<'a, HashMap<K, V, S>>,
    before: usize,
}

impl<K, V, S> Drop for LenSyncGuard<'_, K, V, S> {
    fn drop(&mut self) {
        let after = self.shard.len();
        if after > self.before {
            self.len.fetch_add(after - self.before, Ordering::Relaxed);
        } else if self.before > after {
            self.len.fetch_sub(self.before - after, Ordering::Relaxed);
        }
    }
}

fn default_shard_count() -> usize {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    cpus.saturating_mul(4).next_power_of_two().clamp(16, 64)
}

impl<K, V, S> Default for ShardedMap<K, V, S>
where
    K: Eq + Hash,
    S: BuildHasher + Default,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V, S> ShardedMap<K, V, S>
where
    K: Eq + Hash,
    S: BuildHasher + Default,
{
    pub fn new() -> Self {
        Self::with_capacity(0)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let shard_count = default_shard_count();
        debug_assert!(shard_count.is_power_of_two());
        let per_shard = if capacity == 0 {
            0
        } else {
            capacity.div_ceil(shard_count)
        };
        let shards = (0..shard_count)
            .map(|_| {
                CachePadded(RwLock::new(HashMap::with_capacity_and_hasher(
                    per_shard,
                    S::default(),
                )))
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let shift = u64::BITS - shard_count.trailing_zeros();
        Self {
            shards,
            shift,
            shard_hasher: SeededFastBuildHasher::new(),
            len: CachePadded(AtomicUsize::new(0)),
        }
    }
}

impl<K, V, S> ShardedMap<K, V, S>
where
    K: Eq + Hash,
    S: BuildHasher,
{
    #[inline]
    fn shard_for<Q>(&self, key: &Q) -> &RwLock<HashMap<K, V, S>>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let h = self.shard_hasher.hash_one(key);
        // Mix high bits for shard selection so shard bits stay decorrelated from inner HashMap buckets.
        let idx = (h.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> self.shift) as usize;
        &self.shards[idx].0
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len.0.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[cfg(test)]
    pub(crate) fn allocated_capacity(&self) -> usize {
        self.shards.iter().map(|s| s.0.read().capacity()).sum()
    }

    #[inline]
    pub fn get<Q>(&self, key: &Q) -> Option<Ref<'_, V>>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let guard = self.shard_for(key).read();
        RwLockReadGuard::try_map(guard, |map| map.get(key))
            .ok()
            .map(|guard| Ref { guard })
    }

    #[inline]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.shard_for(key).read().contains_key(key)
    }

    pub fn insert(&self, key: K, value: V) -> Option<V> {
        let mut shard = self.shard_for(&key).write();
        let prev = shard.insert(key, value);
        if prev.is_none() {
            self.len.0.fetch_add(1, Ordering::Relaxed);
        }
        prev
    }

    pub fn remove<Q>(&self, key: &Q) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let mut shard = self.shard_for(key).write();
        let removed = shard.remove_entry(key);
        if removed.is_some() {
            self.len.0.fetch_sub(1, Ordering::Relaxed);
        }
        removed
    }

    pub fn remove_if<Q>(&self, key: &Q, pred: impl FnOnce(&K, &V) -> bool) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let mut shard = self.shard_for(key).write();
        let should_remove = shard.get_key_value(key).is_some_and(|(k, v)| pred(k, v));
        if should_remove {
            let removed = shard.remove_entry(key);
            if removed.is_some() {
                self.len.0.fetch_sub(1, Ordering::Relaxed);
            }
            removed
        } else {
            None
        }
    }

    /// Run `f` with an atomic mutable [`Entry`] for `key` while holding only that key's shard lock.
    ///
    /// **Reentrancy:** Must not re-enter this `ShardedMap` from inside `f` (the underlying
    /// `parking_lot::RwLock` is non-reentrant and would self-deadlock).
    pub fn with_entry<R>(&self, key: K, f: impl FnOnce(Entry<'_, K, V>) -> R) -> R {
        let shard = self.shard_for(&key).write();
        let before = shard.len();
        let mut sync = LenSyncGuard {
            len: &self.len.0,
            shard,
            before,
        };
        f(sync.shard.entry(key))
    }

    /// Insert `default()` if `key` is absent, then run `f` on `&V` while holding the shard lock.
    ///
    /// **Reentrancy:** Must not re-enter this `ShardedMap` from inside `default` or `f`.
    pub fn or_insert_with_and<R>(
        &self,
        key: K,
        default: impl FnOnce() -> V,
        f: impl FnOnce(&V) -> R,
    ) -> R {
        self.with_entry(key, |entry| {
            let val = entry.or_insert_with(default);
            f(val)
        })
    }

    /// Retain only entries matching `f`, locking one shard at a time.
    ///
    /// **Reentrancy:** Must not re-enter this `ShardedMap` from inside `f`.
    pub fn retain(&self, f: impl FnMut(&K, &mut V) -> bool) {
        self.retain_from(0, f, || false);
    }

    /// Retain entries starting from `start_shard % NUM_SHARDS` and wrapping around, stopping
    /// early between shards once `should_stop()` returns `true`.
    ///
    /// **Reentrancy:** Must not re-enter this `ShardedMap` from inside `f` or `should_stop`.
    pub fn retain_from(
        &self,
        start_shard: usize,
        mut f: impl FnMut(&K, &mut V) -> bool,
        mut should_stop: impl FnMut() -> bool,
    ) {
        let n = self.shards.len();
        let start = start_shard % n;
        for offset in 0..n {
            if should_stop() {
                break;
            }
            let shard = &self.shards[(start + offset) % n];
            let guard = shard.0.write();
            let before = guard.len();
            let mut sync = LenSyncGuard {
                len: &self.len.0,
                shard: guard,
                before,
            };
            sync.shard.retain(|k, v| f(k, v));
            let after = sync.shard.len();
            if sync.shard.capacity() > 64 && after.saturating_mul(4) < sync.shard.capacity() {
                sync.shard.shrink_to(after.saturating_mul(2).max(16));
            }
        }
    }

    /// Visit every `(key, value)` pair across all shards, locking one shard at a time.
    ///
    /// **Reentrancy:** Must not write to this `ShardedMap` from inside `f`.
    pub fn for_each(&self, mut f: impl FnMut(&K, &V)) {
        for shard in &self.shards {
            let guard = shard.0.read();
            for (k, v) in guard.iter() {
                f(k, v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_crud_and_len_accounting() {
        let map: ShardedMap<String, u64> = ShardedMap::with_capacity(32);
        assert!(map.is_empty());
        assert_eq!(map.len(), 0);

        assert_eq!(map.insert("a".into(), 1), None);
        assert_eq!(map.insert("a".into(), 2), Some(1));
        assert_eq!(map.len(), 1);
        assert_eq!(*map.get("a").unwrap(), 2);
        assert!(map.contains_key("a"));

        assert!(map.remove_if("a", |_, &v| v == 99).is_none());
        assert_eq!(map.len(), 1);
        assert_eq!(map.remove_if("a", |_, &v| v == 2), Some(("a".into(), 2)));
        assert!(map.is_empty());
    }

    #[test]
    fn with_entry_and_retain_track_length() {
        let map: ShardedMap<u32, u32> = ShardedMap::new();
        for i in 0..100 {
            map.or_insert_with_and(i, || i * 10, |v| assert_eq!(*v, i * 10));
        }
        assert_eq!(map.len(), 100);

        map.retain(|k, _| k % 2 == 0);
        assert_eq!(map.len(), 50);

        let mut sum = 0u32;
        map.for_each(|_, v| sum += *v);
        assert_eq!(
            sum,
            (0..100).filter(|k| k % 2 == 0).map(|k| k * 10).sum::<u32>()
        );

        map.with_entry(0, |entry| {
            if let Entry::Occupied(occ) = entry {
                occ.remove();
            }
        });
        assert_eq!(map.len(), 49);
    }

    #[test]
    fn len_stays_exact_when_with_entry_closure_panics() {
        let map: ShardedMap<u32, u32> = ShardedMap::new();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            map.with_entry(7, |entry| {
                entry.or_insert(42);
                panic!("simulated panic after insert");
            });
        }));
        assert!(res.is_err());
        assert_eq!(map.len(), 1);
        assert_eq!(*map.get(&7).unwrap(), 42);
        assert_eq!(map.remove(&7), Some((7, 42)));
        assert_eq!(map.len(), 0);
    }

    #[test]
    fn fast_sharded_map_and_seeded_hasher_roundtrip() {
        let map: FastShardedMap<String, u64> = FastShardedMap::with_capacity(64);
        for i in 0..200u64 {
            assert_eq!(map.insert(format!("/api/v1/items/{i}"), i * 3), None);
        }
        assert_eq!(map.len(), 200);
        for i in 0..200u64 {
            let k = format!("/api/v1/items/{i}");
            assert_eq!(*map.get(k.as_str()).unwrap(), i * 3);
        }
        map.retain(|_, v| *v % 2 == 0);
        assert_eq!(map.len(), 100);

        let h1 = SeededFastBuildHasher::new();
        assert_eq!(
            h1.hash_one("api.example.com"),
            h1.hash_one("api.example.com")
        );
        let base = h1.hash_one("api.example.com");
        let mut saw_diff = false;
        for _ in 0..8 {
            if SeededFastBuildHasher::new().hash_one("api.example.com") != base {
                saw_diff = true;
                break;
            }
        }
        assert!(
            saw_diff,
            "SeededFastBuildHasher should use randomized seeds"
        );
    }
}
