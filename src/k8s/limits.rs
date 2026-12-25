//! Caps on what one object, and all objects of one namespace, may occupy. An object beyond its cap is
//! emptied and marked in [`ObjectMeta::over_limit`](crate::k8s::types::ObjectMeta), and a namespace
//! beyond its budget loses the objects that do not fit. Neither affects other namespaces.

use crate::k8s::types::{KubeObject, ResourceKey};
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// PEM bytes of `tls.crt`. TLS clients refuse much smaller chains.
pub const MAX_TLS_CERT_PEM_BYTES: usize = 128 * 1024;
/// PEM bytes of `tls.key`.
pub const MAX_TLS_KEY_PEM_BYTES: usize = 32 * 1024;
/// PEM bytes of `ca.crt`. A bundle of all public authorities has about 250 KiB.
pub const MAX_CA_PEM_BYTES: usize = 512 * 1024;
/// Distinct DNS names of one certificate.
pub const MAX_CERT_DNS_NAMES: usize = 1000;
/// `spec.tls` entries of one Ingress, and hosts over all of them.
pub const MAX_INGRESS_TLS_ENTRIES: usize = 1000;
/// Paths of one Ingress over all rules. A rule without paths counts as one.
pub const MAX_INGRESS_PATHS: usize = 1000;
/// Matches of one HTTPRoute or GRPCRoute over all rules. A rule without matches counts as one.
pub const MAX_ROUTE_MATCHES: usize = 1000;
pub const MAX_ROUTE_HOSTNAMES: usize = 64;
pub const MAX_ROUTE_PARENT_REFS: usize = 32;
pub const MAX_RULE_BACKEND_REFS: usize = 64;
pub const MAX_GATEWAY_LISTENERS: usize = 64;
pub const MAX_LISTENER_CERTIFICATE_REFS: usize = 64;
/// Labels, expressions and values by which one listener selects namespaces.
pub const MAX_SELECTOR_TERMS: usize = 1000;
/// Of a listener whose Gateway is beyond a limit, as all of these have little room together.
pub const MAX_KEPT_SELECTOR_TERMS: usize = 16;
pub const MAX_NAMESPACE_LABELS: usize = 1000;
pub const MAX_POLICY_TARGETS: usize = 16;
/// References to certificate authorities in one policy, or for one port of a Gateway.
pub const MAX_CA_CERTIFICATE_REFS: usize = 16;
pub const MAX_SERVICE_PORTS: usize = 1000;
pub const MAX_SLICE_ENDPOINTS: usize = 1000;
pub const MAX_SLICE_PORTS: usize = 1000;
pub const MAX_GRANT_ENTRIES: usize = 64;

/// List entries of one object, nested ones included, that are decoded at all.
pub const MAX_OBJECT_ENTRIES: usize = 20_000;
/// What the list entries of one LIST page may take, as the page is decoded as a whole before anything is
/// refused. One with more is asked for again with fewer objects.
pub const MAX_PAGE_ENTRY_BYTES: usize = 16 * 1024 * 1024;

/// Default for `--max-namespace-routes`.
pub const DEFAULT_NAMESPACE_ROUTES: usize = 5000;
/// Default for `--max-namespace-bytes`.
pub const DEFAULT_NAMESPACE_BYTES: usize = 32 * 1024 * 1024;

/// Objects of one kind and namespace that are kept without content after they did not fit, so that
/// their status tells it, and how much memory they may take together.
pub const MAX_STUBS: usize = 200;
pub const MAX_STUB_BYTES: usize = 512 * 1024;

/// Objects of one kind and namespace that did not fit and are known by name. More are only noticed.
const MAX_REFUSED_KNOWN: usize = 1000;
/// Room that is worth a new LIST if more objects than that did not fit.
const ROOM_FOR_UNKNOWN_BYTES: usize = 64 * 1024;

/// A hash of the JSON, without building it, to recognize an unchanged object.
pub fn content_hash<T: serde::Serialize>(value: &T) -> u64 {
    #[derive(Default)]
    struct JsonHasher(std::collections::hash_map::DefaultHasher);
    impl std::io::Write for JsonHasher {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            use std::hash::Hasher as _;
            self.0.write(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut hasher = JsonHasher::default();
    let _ = serde_json::to_writer(&mut hasher, value);
    std::hash::Hasher::finish(&hasher.0)
}

/// Bytes held per namespace, over all watched kinds.
#[derive(Debug)]
pub struct NamespaceBudget {
    max_bytes: usize,
    used: Mutex<UsedBytes>,
}

type UsedBytes = HashMap<String, HashMap<&'static str, usize>>;

impl NamespaceBudget {
    pub fn new(max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            max_bytes,
            used: Mutex::new(HashMap::new()),
        })
    }
}

fn used_by_other_kinds(used: &UsedBytes, namespace: &str, kind: &str) -> usize {
    used.get(namespace).map_or(0, |kinds| {
        kinds
            .iter()
            .filter(|(k, _)| **k != kind)
            .map(|(_, bytes)| bytes)
            .sum()
    })
}

fn set_used(used: &mut UsedBytes, namespace: &str, kind: &'static str, bytes: usize) {
    if bytes > 0 {
        used.entry(namespace.to_string())
            .or_default()
            .insert(kind, bytes);
    } else if let Some(kinds) = used.get_mut(namespace) {
        kinds.remove(kind);
        if kinds.is_empty() {
            used.remove(namespace);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admitted {
    Yes,
    /// It is what was admitted before.
    Unchanged,
    /// It does not fit.
    No,
}

/// Memory of an object with all that comes with it, and a hash of its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Footprint {
    pub bytes: usize,
    pub hash: u64,
}

impl Footprint {
    /// `hash` is that of the object as it was received.
    pub fn of<T: KubeObject>(item: &T, hash: u64) -> Self {
        /// The maps around the object, which hold its name a few times.
        const ENTRY_BYTES: usize = 512;
        let names = 4 * item.meta().name.as_deref().map_or(0, str::len);
        let object = std::mem::size_of::<T>() + item.heap_bytes();
        Self {
            bytes: object + ENTRY_BYTES + names + item.derived_bytes(),
            hash,
        }
    }
}

/// Decides which objects of one kind fit into the budget of their namespace.
///
/// A LIST fills a [`Self::restarted`] state and compares it with the other kinds again in
/// [`Self::commit_list`], as those can be listed at the same time.
pub struct Admission {
    kind: &'static str,
    budget: Arc<NamespaceBudget>,
    by_namespace: HashMap<String, usize>,
    admitted: HashMap<ResourceKey, Footprint>,
    refused: HashMap<String, Refused>,
}

/// Objects of one namespace that did not fit.
#[derive(Default)]
struct Refused {
    known: BTreeMap<String, Footprint>,
    has_more: bool,
    /// Size of those that are kept without content.
    stubs: HashMap<String, usize>,
}

impl Admission {
    pub fn new(kind: &'static str, budget: Arc<NamespaceBudget>) -> Self {
        Self {
            kind,
            budget,
            by_namespace: HashMap::new(),
            admitted: HashMap::new(),
            refused: HashMap::new(),
        }
    }

    /// Empty state to fill from a new LIST, while this one still describes the live objects.
    pub fn restarted(&self) -> Self {
        Self::new(self.kind, Arc::clone(&self.budget))
    }

    /// Take an object of a LIST. Cluster-scoped objects always fit, as no namespace user creates them.
    pub fn admit_listed(&mut self, key: &ResourceKey, footprint: Footprint) -> bool {
        let budget = Arc::clone(&self.budget);
        let used = budget.used.lock();
        self.admit(&used, key, footprint)
    }

    /// Take a new version of a live object.
    pub fn admit_live(&mut self, key: &ResourceKey, footprint: Footprint) -> Admitted {
        if self.admitted.get(key) == Some(&footprint) {
            return Admitted::Unchanged;
        }
        let budget = Arc::clone(&self.budget);
        let mut used = budget.used.lock();
        let fits = self.admit(&used, key, footprint);
        self.publish(&mut used, &key.namespace);
        match fits {
            true => Admitted::Yes,
            false => Admitted::No,
        }
    }

    pub fn remove_live(&mut self, key: &ResourceKey) {
        self.forget(key);
        let budget = Arc::clone(&self.budget);
        self.publish(&mut budget.used.lock(), &key.namespace);
    }

    /// Replace `previous` after a complete LIST. Returns admitted objects that no longer fit, because
    /// other kinds have grown in the meantime.
    pub fn commit_list(&mut self, previous: &Self) -> Vec<ResourceKey> {
        let namespaces: BTreeSet<String> = previous
            .by_namespace
            .keys()
            .chain(self.by_namespace.keys())
            .cloned()
            .collect();
        let budget = Arc::clone(&self.budget);
        let mut used = budget.used.lock();
        let mut over: HashMap<&str, usize> = HashMap::new();
        for namespace in &namespaces {
            let total = self.total(&used, namespace);
            if total > budget.max_bytes {
                over.insert(namespace, total - budget.max_bytes);
            }
        }
        let mut evicted = Vec::new();
        if !over.is_empty() {
            let mut keys: Vec<ResourceKey> = self
                .admitted
                .keys()
                .filter(|key| over.contains_key(key.namespace.as_str()))
                .cloned()
                .collect();
            keys.sort();
            for key in keys.into_iter().rev() {
                let excess = over.get_mut(key.namespace.as_str());
                let Some(excess) = excess.filter(|excess| **excess > 0) else {
                    continue;
                };
                let footprint = self.admitted[&key];
                *excess = excess.saturating_sub(footprint.bytes);
                self.forget(&key);
                self.refuse(&key, footprint);
                evicted.push(key);
            }
        }
        for namespace in &namespaces {
            self.publish(&mut used, namespace);
        }
        evicted
    }

    fn admit(&mut self, used: &UsedBytes, key: &ResourceKey, footprint: Footprint) -> bool {
        self.forget(key);
        if !key.namespace.is_empty() {
            let total = self.total(used, &key.namespace);
            if total.saturating_add(footprint.bytes) > self.budget.max_bytes {
                self.refuse(key, footprint);
                return false;
            }
            *self.by_namespace.entry(key.namespace.clone()).or_default() += footprint.bytes;
        }
        self.admitted.insert(key.clone(), footprint);
        true
    }

    fn refuse(&mut self, key: &ResourceKey, footprint: Footprint) {
        let refused = self.refused.entry(key.namespace.clone()).or_default();
        if refused.known.len() < MAX_REFUSED_KNOWN {
            refused.known.insert(key.name.clone(), footprint);
        } else {
            refused.has_more = true;
        }
    }

    /// Whether an object that did not fit may be kept without content, of which `bytes` are left.
    pub fn keep_stub(&mut self, key: &ResourceKey, bytes: usize) -> bool {
        let Some(refused) = self.refused.get_mut(&key.namespace) else {
            return false;
        };
        let used: usize = refused.stubs.values().sum();
        let fits = refused.stubs.len() < MAX_STUBS && used + bytes <= MAX_STUB_BYTES;
        if fits {
            refused.stubs.insert(key.name.clone(), bytes);
        }
        fits
    }

    fn forget(&mut self, key: &ResourceKey) {
        if let Some(refused) = self.refused.get_mut(&key.namespace) {
            refused.known.remove(&key.name);
            refused.stubs.remove(&key.name);
            if refused.known.is_empty() && !refused.has_more {
                self.refused.remove(&key.namespace);
            }
        }
        if let Some(footprint) = self.admitted.remove(key) {
            if let Some(total) = self.by_namespace.get_mut(&key.namespace) {
                *total -= footprint.bytes;
            }
        }
    }

    fn total(&self, used: &UsedBytes, namespace: &str) -> usize {
        used_by_other_kinds(used, namespace, self.kind)
            .saturating_add(self.by_namespace.get(namespace).copied().unwrap_or(0))
    }

    fn publish(&mut self, used: &mut UsedBytes, namespace: &str) {
        let bytes = self.by_namespace.get(namespace).copied().unwrap_or(0);
        if bytes == 0 {
            self.by_namespace.remove(namespace);
        }
        set_used(used, namespace, self.kind, bytes);
    }

    /// Names of objects of one namespace that did not fit, as far as they are known.
    pub fn refused_in(&self, namespace: &str) -> impl Iterator<Item = &str> {
        let refused = self.refused.get(namespace);
        refused
            .into_iter()
            .flat_map(|r| r.known.keys().map(String::as_str))
    }

    /// Whether there are such objects, known or not.
    pub fn has_refused_in(&self, namespace: &str) -> bool {
        self.refused.contains_key(namespace)
    }

    /// Whether some of them are not even kept without content.
    pub fn has_unkept_in(&self, namespace: &str) -> bool {
        let refused = self.refused.get(namespace);
        refused.is_some_and(|r| r.has_more || r.known.len() > r.stubs.len())
    }

    pub fn refused_namespaces(&self) -> impl Iterator<Item = &str> {
        self.refused.keys().map(String::as_str)
    }

    /// Whether an object that did not fit would do so now, so that a new LIST is worth it.
    pub fn has_room_for_refused(&self) -> bool {
        let used = self.budget.used.lock();
        self.refused.iter().any(|(namespace, refused)| {
            let total = self.total(&used, namespace);
            let free = self.budget.max_bytes.saturating_sub(total);
            refused.known.values().any(|f| f.bytes <= free)
                || refused.has_more && free >= ROOM_FOR_UNKNOWN_BYTES
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(namespace: &str, name: &str) -> ResourceKey {
        ResourceKey::new(namespace, name)
    }

    fn size(bytes: usize) -> Footprint {
        Footprint {
            bytes,
            hash: bytes as u64,
        }
    }

    #[test]
    fn budget_is_shared_by_kinds_and_separate_per_namespace() {
        let budget = NamespaceBudget::new(5000);
        let mut secrets = Admission::new("secrets", Arc::clone(&budget));
        let mut services = Admission::new("services", Arc::clone(&budget));

        assert_eq!(
            secrets.admit_live(&key("a", "s1"), size(3000)),
            Admitted::Yes
        );
        assert_eq!(
            services.admit_live(&key("a", "svc"), size(3000)),
            Admitted::No
        );
        assert_eq!(services.refused_in("a").collect::<Vec<_>>(), ["svc"]);
        assert_eq!(
            services.admit_live(&key("b", "svc"), size(3000)),
            Admitted::Yes
        );
        let cluster_scoped = services.admit_live(&key("", "c"), size(1 << 30));
        assert_eq!(cluster_scoped, Admitted::Yes);
        assert!(!services.has_room_for_refused());

        secrets.remove_live(&key("a", "s1"));
        assert!(services.has_room_for_refused());
        assert_eq!(
            services.admit_live(&key("a", "svc"), size(3000)),
            Admitted::Yes
        );
        assert_eq!(services.refused_namespaces().count(), 0);
    }

    #[test]
    fn replacing_an_object_counts_only_its_new_size() {
        let mut secrets = Admission::new("secrets", NamespaceBudget::new(5000));
        let mut admit = |bytes| secrets.admit_live(&key("a", "s"), size(bytes));
        assert_eq!(admit(3000), Admitted::Yes);
        assert_eq!(admit(3000), Admitted::Unchanged);
        assert_eq!(admit(3001), Admitted::Yes);
        assert_eq!(admit(5001), Admitted::No);
        assert_eq!(admit(5000), Admitted::Yes);
    }

    #[test]
    fn lists_at_the_same_time_share_one_budget() {
        let budget = NamespaceBudget::new(5000);
        let kinds = ["services", "secrets", "ingresses"];
        let mut lists: Vec<Admission> = kinds
            .iter()
            .map(|kind| Admission::new(kind, Arc::clone(&budget)))
            .collect();
        // Every LIST reads its page before any of them is complete.
        for list in &mut lists {
            for name in ["1", "2", "3", "4"] {
                assert!(list.admit_listed(&key("a", name), size(1000)));
            }
        }
        let evicted: Vec<usize> = lists
            .iter_mut()
            .map(|list| list.commit_list(&list.restarted()).len())
            .collect();
        assert_eq!(evicted, [0, 3, 4]);
        assert_eq!(lists[1].refused_in("a").count(), 3);
        let used: usize = budget.used.lock()["a"].values().sum();
        assert_eq!(used, 5000);

        // What is live stays live when it changes without growing.
        for list in &mut lists[..2] {
            let mut changed = size(1000);
            changed.hash += 1;
            assert_eq!(list.admit_live(&key("a", "1"), changed), Admitted::Yes);
        }
    }

    #[test]
    fn a_new_list_replaces_the_usage_of_the_previous_one() {
        let budget = NamespaceBudget::new(5000);
        let mut live = Admission::new("secrets", Arc::clone(&budget));
        live.admit_live(&key("a", "old"), size(3000));

        let mut next = live.restarted();
        assert!(next.admit_listed(&key("a", "new"), size(4000)));
        assert!(next.commit_list(&live).is_empty());
        assert_eq!(budget.used.lock()["a"]["secrets"], 4000);
        live.restarted().commit_list(&next);
        assert!(budget.used.lock().is_empty());
    }
}
