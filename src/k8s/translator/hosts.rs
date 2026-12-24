//! Who may serve a hostname. The rules are described for operators in `deploy/k8s/README.md`.

use super::*;
use crate::config::{HostScope, HostScopes};

/// Patterns that match everything `host` matches, from the narrowest (`host` itself) to the widest.
pub(super) fn covering_patterns(host: &str) -> impl Iterator<Item = String> + '_ {
    let name = host.strip_prefix("*.").unwrap_or(host);
    let start = if host.starts_with("*.") {
        Some(name)
    } else {
        parent_domain(name)
    };
    std::iter::once(host.to_string()).chain(
        std::iter::successors(start, |suffix| parent_domain(suffix))
            .skip(usize::from(host.starts_with("*.")))
            .map(|suffix| format!("*.{suffix}")),
    )
}

fn parent_domain(name: &str) -> Option<&str> {
    if name.starts_with('[') || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    name.split_once('.').map(|(_, rest)| rest)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) struct Protocols {
    pub(super) http: bool,
    pub(super) https: bool,
}

impl Protocols {
    pub(super) const BOTH: Self = Self {
        http: true,
        https: true,
    };

    pub(super) fn add(&mut self, protocol: ListenerProtocol) {
        match protocol {
            ListenerProtocol::Http => self.http = true,
            ListenerProtocol::Https => self.https = true,
        }
    }

    fn has(self, protocol: ListenerProtocol) -> bool {
        match protocol {
            ListenerProtocol::Http => self.http,
            ListenerProtocol::Https => self.https,
        }
    }
}

struct Claim {
    gateway: ResourceKey,
    /// Made for a route in another namespace than the Gateway.
    is_for_other: bool,
    /// Where the Gateway itself answers for the hostname.
    protocols: Protocols,
    /// Creation of the route that made it answer over HTTPS, if that is in another namespace.
    https_since: Option<[String; 3]>,
}

/// Hostnames that belong to Gateways.
///
/// A listener owns its hostname and all names under a wildcard. A route on a listener without
/// hostname owns exactly the pattern it names, but no names under it, where `None` stands for a route
/// without hostnames. The narrowest pattern decides. Claims have to be made in order: Gateways and the
/// routes of their own namespaces from the oldest on, then routes of other namespaces.
#[derive(Default)]
pub(super) struct HostOwners {
    listeners: BTreeMap<String, Claim>,
    routes: BTreeMap<Option<String>, Claim>,
    /// Namespaces whose accepted routes serve exactly this pattern.
    http_users: BTreeMap<Option<String>, HashSet<String>>,
    https_users: BTreeMap<Option<String>, HashSet<String>>,
}

impl HostOwners {
    /// Fails with the Gateway of another namespace that owns the hostname already.
    pub(super) fn claim_listener(
        &mut self,
        gateway: &ResourceKey,
        host: &str,
        protocol: ListenerProtocol,
    ) -> Result<(), ResourceKey> {
        if let Some(owner) = self.owner(Some(host)) {
            if owner.namespace != gateway.namespace {
                return Err(owner.clone());
            }
        }
        add_claim(
            &mut self.listeners,
            host.to_string(),
            gateway,
            protocol,
            None,
        );
        Ok(())
    }

    /// Whether the routes of `gateway` may serve this pattern on a listener without hostname. `since`
    /// is the age of a route in another namespace than the Gateway.
    pub(super) fn claim_route_host(
        &mut self,
        gateway: &ResourceKey,
        host: Option<&str>,
        protocol: ListenerProtocol,
        since: Option<MetaKey<'_>>,
    ) -> bool {
        let is_foreign = self
            .owner(host)
            .is_some_and(|owner| owner.namespace != gateway.namespace);
        // A listener with a hostname answers instead.
        let has_listener =
            host.is_some_and(|h| self.listener_for(&gateway.namespace, h, protocol).is_some());
        // The wildcard of another Gateway keeps its names from those who do not own a Gateway.
        let has_wildcard = since.is_some()
            && host.is_some_and(|h| {
                covering_patterns(h)
                    .filter_map(|pattern| self.routes.get(&Some(pattern)))
                    .any(|c| !c.is_for_other && c.gateway.namespace != gateway.namespace)
            });
        if is_foreign || has_listener || has_wildcard {
            return false;
        }
        let host = host.map(str::to_string);
        add_claim(&mut self.routes, host, gateway, protocol, since);
        true
    }

    pub(super) fn add_user(
        &mut self,
        protocol: ListenerProtocol,
        host: Option<&str>,
        namespace: &str,
    ) {
        let users = match protocol {
            ListenerProtocol::Http => &mut self.http_users,
            ListenerProtocol::Https => &mut self.https_users,
        };
        users
            .entry(host.map(str::to_string))
            .or_default()
            .insert(namespace.to_string());
    }

    fn is_user(&self, protocol: ListenerProtocol, host: &Option<String>, namespace: &str) -> bool {
        let users = match protocol {
            ListenerProtocol::Http => &self.http_users,
            ListenerProtocol::Https => &self.https_users,
        };
        users.get(host).is_some_and(|ns| ns.contains(namespace))
    }

    /// The Gateway that a pattern belongs to.
    pub(super) fn owner(&self, host: Option<&str>) -> Option<&ResourceKey> {
        let by_route = self.routes.get(&host.map(str::to_string));
        by_route
            .map(|claim| &claim.gateway)
            .or_else(|| self.listener_owner(host?))
    }

    /// Like [`Self::owner`] without routes in other namespaces than their Gateway, which only count
    /// against what is newer.
    pub(super) fn lasting_owner(&self, host: &str) -> Option<&ResourceKey> {
        let by_route = self.routes.get(&Some(host.to_string()));
        match by_route.filter(|claim| !claim.is_for_other) {
            Some(claim) => Some(&claim.gateway),
            None => self.listener_owner(host),
        }
    }

    fn listener_owner(&self, host: &str) -> Option<&ResourceKey> {
        let claim = covering_patterns(host).find_map(|p| self.listeners.get(&p));
        claim.map(|claim| &claim.gateway)
    }

    /// Hostname of the most specific listener of a namespace that answers for `host`, if it has one
    /// with a hostname.
    fn listener_for(
        &self,
        namespace: &str,
        host: &str,
        protocol: ListenerProtocol,
    ) -> Option<String> {
        covering_patterns(host).find(|pattern| {
            self.listeners.get(pattern).is_some_and(|claim| {
                claim.gateway.namespace == namespace && claim.protocols.has(protocol)
            })
        })
    }

    /// Hostnames of Gateways in a namespace that no HTTPS listener has a hostname for, so that one
    /// without hostname answers.
    pub(super) fn hosts_without_https_listener(&self, namespace: &str) -> Vec<String> {
        self.listeners
            .iter()
            .chain(
                self.routes
                    .iter()
                    .filter_map(|(host, claim)| Some((host.as_ref()?, claim))),
            )
            .filter(|(_, claim)| claim.gateway.namespace == namespace)
            .filter(|(host, _)| {
                self.listener_for(namespace, host, ListenerProtocol::Https)
                    .is_none()
            })
            .map(|(host, _)| host.clone())
            .collect()
    }

    /// Whether requests for `host` belong to the listener of `gateway` with hostname `listener_host`.
    pub(super) fn belongs_to_listener(
        &self,
        gateway: &ResourceKey,
        listener_host: Option<&str>,
        host: Option<&str>,
        protocol: ListenerProtocol,
    ) -> bool {
        let namespace = &gateway.namespace;
        // An older Gateway may have routes for a wildcard that is narrower than the listener.
        let has_narrower_route = listener_host
            .zip(host)
            .is_some_and(|(listener_host, host)| {
                covering_patterns(host)
                    .take_while(|pattern| pattern != listener_host)
                    .filter_map(|pattern| self.routes.get(&Some(pattern)))
                    .any(|claim| claim.gateway.namespace != *namespace)
            });
        !has_narrower_route
            && self
                .owner(host)
                .is_some_and(|owner| owner.namespace == *namespace)
            && host
                .and_then(|h| self.listener_for(namespace, h, protocol))
                .as_deref()
                == listener_host
    }

    /// Where an Ingress of `namespace` may route `host`, and the Gateway that owns it otherwise. The
    /// namespace of the Gateway may do so everywhere, and one with an accepted route for the same
    /// hostname on the protocols of that route.
    pub(super) fn ingress_protocols(
        &self,
        namespace: &str,
        host: Option<&str>,
    ) -> (Protocols, Option<&ResourceKey>) {
        match self.owner(host) {
            Some(owner) if owner.namespace != namespace => {
                let host = host.map(str::to_string);
                let protocols = Protocols {
                    http: self.is_user(ListenerProtocol::Http, &host, namespace),
                    https: self.is_user(ListenerProtocol::Https, &host, namespace),
                };
                (protocols, Some(owner))
            }
            _ => (Protocols::BOTH, None),
        }
    }

    /// Whether an Ingress may choose the certificate of `host`: only for names that nobody else
    /// answers for over HTTPS, or did before this Ingress. `index` is its position by `age`.
    ///
    /// This is stricter than for paths, where an accepted route is enough for an exception.
    pub(super) fn check_ingress_cert(
        &self,
        ingress_hosts: &IngressHosts,
        namespace: &str,
        (index, age): (usize, MetaKey<'_>),
        host: &str,
    ) -> Result<(), CertRefusal> {
        let by_gateway = |gateway: &ResourceKey| {
            let name = format!("Gateway {}/{}", gateway.namespace, gateway.name);
            Err(CertRefusal(name))
        };
        if let Some(owner) = self.lasting_owner(host) {
            return match owner.namespace == namespace {
                true => Ok(()),
                false => by_gateway(owner),
            };
        }
        for pattern in covering_patterns(host).map(Some).chain([None]) {
            if let Some(users) = ingress_hosts.https.get(&pattern) {
                if users.contains_key(namespace) {
                    return Ok(());
                }
                if let Some((other, _)) = users.iter().find(|(_, first)| **first < index) {
                    return Err(CertRefusal(format!("an older Ingress in {other}")));
                }
            }
            let is_older = |claim: &&Claim| {
                let since = claim.https_since.as_ref();
                since.is_none_or(|[a, b, c]| (a.as_str(), b.as_str(), c.as_str()) < age)
            };
            let claim = self.routes.get(&pattern).filter(|c| c.protocols.https);
            let claim = claim.filter(is_older);
            if let Some(claim) = claim {
                return match claim.gateway.namespace == namespace {
                    true => Ok(()),
                    false => by_gateway(&claim.gateway),
                };
            }
        }
        Ok(())
    }

    /// Tell the router which patterns may answer together for one request. `ingress_hosts` has the
    /// hostnames of Ingress rules on both protocols, and the namespaces that use them.
    pub(super) fn scopes(&self, ingress_hosts: &IngressHosts) -> HostScopes {
        let mut ids = ScopeIds::default();
        HostScopes {
            http: self.scopes_for(ListenerProtocol::Http, &ingress_hosts.http, &mut ids),
            https: self.scopes_for(ListenerProtocol::Https, &ingress_hosts.https, &mut ids),
        }
    }

    /// Only the listeners of the owner may answer for its patterns: the most specific one on this
    /// protocol, or those without hostname.
    fn owned_scope(
        &self,
        protocol: ListenerProtocol,
        host: Option<&str>,
        owner: &ResourceKey,
        ids: &mut ScopeIds,
    ) -> HostScope {
        let namespace = &owner.namespace;
        let key = match host.and_then(|h| self.listener_for(namespace, h, protocol)) {
            Some(listener) => ScopeKey::Listener(protocol, listener),
            None => ScopeKey::Hostless(namespace.clone()),
        };
        HostScope::of_gateway(ids.get(key))
    }

    fn scopes_for(
        &self,
        protocol: ListenerProtocol,
        ingress_hosts: &BTreeMap<Option<String>, FirstUse>,
        ids: &mut ScopeIds,
    ) -> BTreeMap<Option<String>, HostScope> {
        let users = match protocol {
            ListenerProtocol::Http => &self.http_users,
            ListenerProtocol::Https => &self.https_users,
        };
        let mut scopes = BTreeMap::new();
        let listeners = self.listeners.keys().map(|host| Some(host.as_str()));
        let routes = self.routes.keys().chain(users.keys()).map(Option::as_deref);
        for host in listeners.chain(routes) {
            if let Some(owner) = self.owner(host) {
                let scope = self.owned_scope(protocol, host, owner, ids);
                scopes.insert(host.map(str::to_string), scope);
            }
        }
        for (host, namespaces) in ingress_hosts {
            let scope = match self.owner(host.as_deref()) {
                Some(owner) => self.owned_scope(protocol, host.as_deref(), owner, ids),
                None => {
                    let key = match (host, namespaces.keys().next()) {
                        (None, _) => ScopeKey::IngressWithoutHost,
                        (Some(_), Some(ns)) if namespaces.len() == 1 => {
                            ScopeKey::Ingress(ns.clone())
                        }
                        (Some(host), _) => ScopeKey::SharedIngressHost(host.clone()),
                    };
                    HostScope::of_ingress(ids.get(key))
                }
            };
            scopes.insert(host.clone(), scope);
        }
        scopes
    }
}

fn add_claim<K: Ord>(
    claims: &mut BTreeMap<K, Claim>,
    host: K,
    gateway: &ResourceKey,
    protocol: ListenerProtocol,
    since: Option<MetaKey<'_>>,
) {
    let claim = claims.entry(host).or_insert_with(|| Claim {
        gateway: gateway.clone(),
        is_for_other: since.is_some(),
        protocols: Protocols::default(),
        https_since: None,
    });
    if protocol == ListenerProtocol::Https && !claim.protocols.https {
        claim.https_since = since.map(|(a, b, c)| [a, b, c].map(str::to_string));
    }
    claim.protocols.add(protocol);
}

/// Who answers for a name instead of the Ingress that brings a certificate for it.
pub(super) struct CertRefusal(pub(super) String);

/// Namespaces, and the position by age of the first Ingress of each.
type FirstUse = BTreeMap<String, usize>;

/// Hostnames of used Ingress rules per protocol.
#[derive(Default)]
pub(super) struct IngressHosts {
    http: BTreeMap<Option<String>, FirstUse>,
    https: BTreeMap<Option<String>, FirstUse>,
}

impl IngressHosts {
    /// Must be called for the oldest Ingress first.
    pub(super) fn add(
        &mut self,
        host: &Option<String>,
        protocols: Protocols,
        namespace: &str,
        index: usize,
    ) {
        for (used, hosts) in [
            (protocols.http, &mut self.http),
            (protocols.https, &mut self.https),
        ] {
            if used {
                let users = hosts.entry(host.clone()).or_default();
                users.entry(namespace.to_string()).or_insert(index);
            }
        }
    }

    /// Hosts without wildcard that are served over HTTPS, with the first Ingress of each.
    pub(super) fn exact_https(&self) -> impl Iterator<Item = (&str, usize)> {
        self.https.iter().filter_map(|(host, users)| {
            let host = host.as_deref().filter(|h| !h.starts_with("*."))?;
            Some((host, *users.values().min()?))
        })
    }
}

/// Whether a TLS client accepts a certificate with `names` for `host`.
pub(super) fn cert_covers(names: &[String], host: &str) -> bool {
    let wildcard = tls_wildcard(host);
    names
        .iter()
        .any(|name| name == host || Some(name) == wildcard.as_ref())
}

/// The wildcard that covers `host` in certificates and SNI, which is for one label only.
pub(super) fn tls_wildcard(host: &str) -> Option<String> {
    let parent = parent_domain(host).filter(|_| !host.starts_with("*."))?;
    Some(format!("*.{parent}"))
}

#[derive(PartialEq, Eq, Hash)]
enum ScopeKey {
    Listener(ListenerProtocol, String),
    /// Listeners without hostname, of all Gateways in a namespace.
    Hostless(String),
    /// Hosts that only Ingresses of one namespace use.
    Ingress(String),
    SharedIngressHost(String),
    IngressWithoutHost,
}

#[derive(Default)]
struct ScopeIds(HashMap<ScopeKey, u32>);

impl ScopeIds {
    fn get(&mut self, key: ScopeKey) -> u32 {
        let next = self.0.len() as u32 + 1;
        *self.0.entry(key).or_insert(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covering_patterns_go_from_narrow_to_wide() {
        let list = |h: &str| covering_patterns(h).collect::<Vec<_>>();
        assert_eq!(list("a.b.com"), ["a.b.com", "*.b.com", "*.com"]);
        assert_eq!(list("*.b.com"), ["*.b.com", "*.com"]);
        assert_eq!(list("localhost"), ["localhost"]);
        assert_eq!(list("10.0.0.1"), ["10.0.0.1"]);
        assert_eq!(list("[::1]"), ["[::1]"]);
    }
}
