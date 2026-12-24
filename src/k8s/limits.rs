//! Caps on what one object, and all objects of one namespace, may occupy. An object beyond its cap is
//! emptied and marked in [`ObjectMeta::over_limit`](crate::k8s::types::ObjectMeta), and a namespace
//! beyond its budget loses the objects that do not fit. Neither affects other namespaces.

use crate::k8s::types::ResourceKey;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// PEM bytes of `tls.crt`. TLS clients refuse much smaller chains.
pub const MAX_TLS_CERT_PEM_BYTES: usize = 128 * 1024;
/// PEM bytes of `tls.key`.
pub const MAX_TLS_KEY_PEM_BYTES: usize = 32 * 1024;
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
pub const MAX_SERVICE_PORTS: usize = 1000;
pub const MAX_SLICE_ENDPOINTS: usize = 1000;
pub const MAX_SLICE_PORTS: usize = 1000;
pub const MAX_GRANT_ENTRIES: usize = 64;

/// List entries of one object, nested ones included, that are decoded at all.
pub const MAX_OBJECT_ENTRIES: usize = 20_000;
/// The same for one LIST page. A page with more is asked for again with fewer objects.
pub const MAX_PAGE_ENTRIES: usize = 200_000;

/// Default for `--max-namespace-routes`.
pub const DEFAULT_NAMESPACE_ROUTES: usize = 2000;
/// Default for `--max-namespace-bytes`.
pub const DEFAULT_NAMESPACE_BYTES: usize = 32 * 1024 * 1024;

/// Counted for each object on top of its size, for its key and the maps around it.
const OBJECT_OVERHEAD_BYTES: usize = 512;

/// Size as JSON without building it, and a hash of it to recognize an unchanged object.
pub fn measure<T: serde::Serialize>(value: &T) -> (usize, u64) {
    #[derive(Default)]
    struct Measure(usize, std::collections::hash_map::DefaultHasher);
    impl std::io::Write for Measure {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            use std::hash::Hasher as _;
            self.0 += buf.len();
            self.1.write(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut measure = Measure::default();
    let _ = serde_json::to_writer(&mut measure, value);
    (measure.0, std::hash::Hasher::finish(&measure.1))
}

/// Bytes held per namespace, over all watched kinds.
#[derive(Debug)]
pub struct NamespaceBudget {
    max_bytes: usize,
    used: Mutex<HashMap<String, HashMap<&'static str, usize>>>,
}

impl NamespaceBudget {
    pub fn new(max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            max_bytes,
            used: Mutex::new(HashMap::new()),
        })
    }

    fn used_by_other_kinds(&self, namespace: &str, kind: &str) -> usize {
        self.used.lock().get(namespace).map_or(0, |kinds| {
            kinds
                .iter()
                .filter(|(k, _)| **k != kind)
                .map(|(_, bytes)| bytes)
                .sum()
        })
    }

    fn set(&self, namespace: &str, kind: &'static str, bytes: usize) {
        let mut used = self.used.lock();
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
}

/// Decides which objects of one kind fit into the budget of their namespace.
pub struct Admission {
    kind: &'static str,
    budget: Arc<NamespaceBudget>,
    by_namespace: HashMap<String, usize>,
    admitted: HashMap<ResourceKey, usize>,
    refused: HashMap<String, HashMap<String, usize>>,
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

    /// Whether the object fits. Cluster-scoped objects always do, as no namespace user creates them.
    /// `commit` must follow once the change is live.
    pub fn admit(&mut self, key: &ResourceKey, bytes: usize) -> bool {
        self.remove(key);
        if key.namespace.is_empty() {
            return true;
        }
        let bytes = bytes.saturating_add(OBJECT_OVERHEAD_BYTES);
        if self.total(&key.namespace).saturating_add(bytes) > self.budget.max_bytes {
            self.refused
                .entry(key.namespace.clone())
                .or_default()
                .insert(key.name.clone(), bytes);
            return false;
        }
        *self.by_namespace.entry(key.namespace.clone()).or_default() += bytes;
        self.admitted.insert(key.clone(), bytes);
        true
    }

    pub fn remove(&mut self, key: &ResourceKey) {
        if let Some(bytes) = self.admitted.remove(key) {
            if let Some(total) = self.by_namespace.get_mut(&key.namespace) {
                *total -= bytes;
            }
        }
        if let Some(names) = self.refused.get_mut(&key.namespace) {
            names.remove(&key.name);
            if names.is_empty() {
                self.refused.remove(&key.namespace);
            }
        }
    }

    fn total(&self, namespace: &str) -> usize {
        self.budget
            .used_by_other_kinds(namespace, self.kind)
            .saturating_add(self.by_namespace.get(namespace).copied().unwrap_or(0))
    }

    /// Publish what one namespace uses now.
    pub fn commit(&mut self, namespace: &str) {
        let bytes = self.by_namespace.get(namespace).copied().unwrap_or(0);
        if bytes == 0 {
            self.by_namespace.remove(namespace);
        }
        self.budget.set(namespace, self.kind, bytes);
    }

    /// Replace `previous` after a complete LIST.
    pub fn commit_all(&mut self, previous: &Self) {
        let namespaces: HashSet<String> = previous
            .by_namespace
            .keys()
            .chain(self.by_namespace.keys())
            .cloned()
            .collect();
        for namespace in &namespaces {
            self.commit(namespace);
        }
    }

    /// Namespaces with objects that did not fit, and how many.
    pub fn refused(&self) -> impl Iterator<Item = (&str, usize)> {
        self.refused
            .iter()
            .map(|(namespace, names)| (namespace.as_str(), names.len()))
    }

    /// Whether an object that did not fit would do so now, so that a new LIST is worth it.
    pub fn has_room_for_refused(&self) -> bool {
        self.refused.iter().any(|(namespace, names)| {
            let total = self.total(namespace);
            names
                .values()
                .any(|bytes| total.saturating_add(*bytes) <= self.budget.max_bytes)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(namespace: &str, name: &str) -> ResourceKey {
        ResourceKey::new(namespace, name)
    }

    #[test]
    fn budget_is_shared_by_kinds_and_separate_per_namespace() {
        let budget = NamespaceBudget::new(4 * 1024);
        let mut secrets = Admission::new("secrets", Arc::clone(&budget));
        let mut services = Admission::new("services", Arc::clone(&budget));

        assert!(secrets.admit(&key("a", "s1"), 2048));
        secrets.commit("a");
        assert!(!services.admit(&key("a", "svc"), 2048));
        services.commit("a");
        assert_eq!(services.refused().collect::<Vec<_>>(), [("a", 1)]);
        assert!(services.admit(&key("b", "svc"), 2048));
        assert!(services.admit(&key("", "cluster-scoped"), 1 << 30));
        assert!(!services.has_room_for_refused());

        secrets.remove(&key("a", "s1"));
        secrets.commit("a");
        assert!(services.has_room_for_refused());
        assert!(services.admit(&key("a", "svc"), 2048));
        assert_eq!(services.refused().count(), 0);
    }

    #[test]
    fn replacing_an_object_counts_only_its_new_size() {
        let budget = NamespaceBudget::new(4 * 1024);
        let mut secrets = Admission::new("secrets", budget);
        for _ in 0..10 {
            assert!(secrets.admit(&key("a", "s"), 3000));
        }
        assert!(!secrets.admit(&key("a", "s"), 5000));
        assert!(secrets.admit(&key("a", "other"), 3000));
    }

    #[test]
    fn a_new_list_replaces_the_usage_of_the_previous_one() {
        let budget = NamespaceBudget::new(4 * 1024);
        let mut live = Admission::new("secrets", Arc::clone(&budget));
        assert!(live.admit(&key("a", "old"), 3000));
        live.commit("a");

        let mut next = live.restarted();
        assert!(next.admit(&key("a", "new"), 3000));
        next.commit_all(&live);
        assert_eq!(
            budget.used_by_other_kinds("a", "services"),
            3000 + OBJECT_OVERHEAD_BYTES
        );
        live.restarted().commit_all(&next);
        assert_eq!(budget.used_by_other_kinds("a", "services"), 0);
    }
}
