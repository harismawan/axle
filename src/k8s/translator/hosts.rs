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

/// What routes on listeners without hostname have of a pattern.
struct RouteClaim {
    gateway: ResourceKey,
    /// Namespace of the first route.
    by: String,
    /// One of the routes is in the namespace of the Gateway.
    has_own: bool,
    /// Where the routes answer.
    protocols: Protocols,
    /// Age of the first route that answers over HTTPS.
    https_since: Option<[String; 3]>,
}

/// A route that names a pattern on a listener without hostname.
pub(super) struct RouteHost<'a> {
    pub(super) gateway: &'a ResourceKey,
    pub(super) namespace: &'a str,
    pub(super) protocol: ListenerProtocol,
    /// `None` for a route without hostnames.
    pub(super) host: Option<&'a str>,
    /// Since when both the route and its Gateway exist.
    pub(super) since: MetaKey<'a>,
}

/// Which namespace a pattern belongs to.
///
/// A listener owns its hostname and all names under a wildcard. Everything else belongs to the oldest
/// object that names exactly this pattern, so claims have to be made in the order of age.
#[derive(Default)]
pub(super) struct HostOwners {
    listeners: BTreeMap<String, ResourceKey>,
    routes: BTreeMap<Option<String>, RouteClaim>,
    /// Namespaces with Ingress rules, as long as claims are made.
    ingresses: HashMap<Option<String>, HashSet<String>>,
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
    ) -> Result<(), ResourceKey> {
        let by_route = self.routes.get(&Some(host.to_string()));
        let owner = match by_route.filter(|claim| claim.has_own) {
            Some(claim) => Some(&claim.gateway),
            None => self.listener_owner(host),
        };
        match owner.filter(|owner| owner.namespace != gateway.namespace) {
            Some(owner) => Err(owner.clone()),
            None => {
                let owners = self.listeners.entry(host.to_string());
                owners.or_insert_with(|| gateway.clone());
                Ok(())
            }
        }
    }

    pub(super) fn claim_ingress_host(&mut self, namespace: &str, host: Option<&str>) {
        if self.ingress_protocols(namespace, host).0 != Protocols::default() {
            let users = self.ingresses.entry(host.map(str::to_string)).or_default();
            users.insert(namespace.to_string());
        }
    }

    /// Whether the pattern belongs to the Gateway of the route, or to nobody else so far.
    pub(super) fn claim_route_host(&mut self, route: &RouteHost<'_>) -> bool {
        let RouteHost {
            gateway,
            namespace,
            protocol,
            host,
            since,
        } = *route;
        let owner = self.owner(host);
        if owner.is_some_and(|owner| owner.namespace != gateway.namespace) {
            return false;
        }
        let host = host.map(str::to_string);
        // Where routes of the Gateway answer already, they share the pattern with this one.
        let is_shared = self
            .routes
            .get(&host)
            .is_some_and(|claim| claim.protocols.has(protocol));
        let users = self.ingresses.get(&host);
        if !is_shared && users.is_some_and(|users| users.iter().any(|ns| ns != namespace)) {
            return false;
        }
        self.add_user(protocol, host.as_deref(), namespace);
        let claim = self.routes.entry(host).or_insert_with(|| RouteClaim {
            gateway: gateway.clone(),
            by: namespace.to_string(),
            has_own: false,
            protocols: Protocols::default(),
            https_since: None,
        });
        claim.has_own |= namespace == gateway.namespace;
        if protocol == ListenerProtocol::Https && !claim.protocols.https {
            let (created, ns, name) = since;
            claim.https_since = Some([created, ns, name].map(str::to_string));
        }
        claim.protocols.add(protocol);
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

    /// The claim of routes, unless a listener of another Gateway has the pattern: whoever may only
    /// create routes for a Gateway of others takes nothing from one with hostnames, even with an
    /// older route.
    fn route_claim(&self, host: Option<&str>) -> Option<&RouteClaim> {
        let claim = self.routes.get(&host.map(str::to_string))?;
        let is_lasting = claim.has_own
            || host
                .and_then(|host| self.listener_owner(host))
                .is_none_or(|owner| owner.namespace == claim.gateway.namespace);
        is_lasting.then_some(claim)
    }

    /// The Gateway that a pattern belongs to.
    pub(super) fn owner(&self, host: Option<&str>) -> Option<&ResourceKey> {
        match self.route_claim(host) {
            Some(claim) => Some(&claim.gateway),
            None => self.listener_owner(host?),
        }
    }

    fn listener_owner(&self, host: &str) -> Option<&ResourceKey> {
        covering_patterns(host).find_map(|pattern| self.listeners.get(&pattern))
    }

    /// Forget what only matters while claims are made. What routes serve in the end is known later.
    pub(super) fn finish_claims(&mut self) {
        self.ingresses.clear();
        self.http_users.clear();
        self.https_users.clear();
    }

    /// Where an Ingress of `namespace` may route `host`, and the Gateway that owns it otherwise. That
    /// is everywhere in the namespace of the Gateway or of the first route for this host, and in one
    /// with another accepted route for the same host on the protocols of that route.
    pub(super) fn ingress_protocols(
        &self,
        namespace: &str,
        host: Option<&str>,
    ) -> (Protocols, Option<&ResourceKey>) {
        let owner = self.owner(host).filter(|o| o.namespace != namespace);
        let is_first = self.route_claim(host).is_some_and(|c| c.by == namespace);
        let Some(owner) = owner.filter(|_| !is_first) else {
            return (Protocols::BOTH, None);
        };
        let host = host.map(str::to_string);
        let is_user = |users: &BTreeMap<Option<String>, HashSet<String>>| {
            users.get(&host).is_some_and(|ns| ns.contains(namespace))
        };
        let protocols = Protocols {
            http: is_user(&self.http_users),
            https: is_user(&self.https_users),
        };
        (protocols, Some(owner))
    }

    /// Patterns that routes answer for, with the namespace of their Gateway and whether they do so over
    /// HTTPS.
    pub(super) fn route_hosts(&self) -> impl Iterator<Item = (&str, &str, bool)> {
        self.routes.keys().filter_map(|host| {
            let host = host.as_deref()?;
            let claim = self.route_claim(Some(host))?;
            Some((
                claim.gateway.namespace.as_str(),
                host,
                claim.protocols.https,
            ))
        })
    }

    /// Whether an Ingress may bring the certificate for `host`: only for names that nobody else
    /// answers for over HTTPS, or did before this Ingress. `index` is its position by `age`.
    pub(super) fn check_ingress_cert(
        &self,
        ingress_hosts: &IngressHosts,
        namespace: &str,
        (index, age): (usize, MetaKey<'_>),
        host: &str,
    ) -> Result<(), CertRefusal> {
        const HTTPS: ListenerProtocol = ListenerProtocol::Https;
        // What is newer than the Ingress changes nothing, so an older one for a wider pattern may still
        // follow.
        let mut is_narrowest = true;
        for pattern in covering_patterns(host).map(Some).chain([None]) {
            let pattern = pattern.as_deref();
            let listener = pattern.and_then(|p| self.listener_owner(p));
            let claim = self.route_claim(pattern).filter(|c| c.protocols.https);
            let gateway = claim.map(|claim| &claim.gateway).or(listener);
            if let Some(gateway) = gateway {
                let since = claim.and_then(|claim| claim.https_since.as_ref());
                let is_newer =
                    since.is_some_and(|[a, b, c]| age < (a.as_str(), b.as_str(), c.as_str()));
                if gateway.namespace != namespace && !is_newer {
                    let name = format!("Gateway {}/{}", gateway.namespace, gateway.name);
                    return Err(CertRefusal(name));
                } else if gateway.namespace == namespace && is_narrowest {
                    return Ok(());
                }
                is_narrowest = false;
            }
            // The default backend serves like a rule without host.
            let default = ingress_hosts.default_backend.as_ref();
            let default = default.filter(|_| pattern.is_none());
            let default = default.map(|(ns, index)| (ns.as_str(), *index));
            for (first, first_index) in ingress_hosts
                .first(HTTPS, pattern)
                .into_iter()
                .chain(default)
            {
                if first != namespace && first_index < index {
                    return Err(CertRefusal(format!("an older Ingress in {first}")));
                } else if first == namespace && is_narrowest {
                    return Ok(());
                }
                is_narrowest = false;
            }
        }
        Ok(())
    }

    /// Tell the router which patterns may answer together for one request.
    pub(super) fn scopes(&self, ingress_hosts: &IngressHosts) -> HostScopes {
        let mut ids = ScopeIds::default();
        HostScopes {
            http: self.scopes_for(ListenerProtocol::Http, ingress_hosts, &mut ids),
            https: self.scopes_for(ListenerProtocol::Https, ingress_hosts, &mut ids),
        }
    }

    /// Requests stay within the routes of the most specific listener, or within the rules of the
    /// namespace with the oldest one for the pattern.
    fn scopes_for(
        &self,
        protocol: ListenerProtocol,
        ingress_hosts: &IngressHosts,
        ids: &mut ScopeIds,
    ) -> BTreeMap<Option<String>, HostScope> {
        let ingress_hosts_here = match protocol {
            ListenerProtocol::Http => &ingress_hosts.http,
            ListenerProtocol::Https => &ingress_hosts.https,
        };
        // A pattern that is used on one protocol belongs to the same Gateway on the other one.
        let users = self.http_users.keys().chain(self.https_users.keys());
        let listeners = self.listeners.keys().map(|host| Some(host.as_str()));
        let claimed = self.routes.keys();
        let claimed = claimed.filter(|host| self.route_claim(host.as_deref()).is_some());
        let others = claimed.chain(users);
        let others = others.chain(ingress_hosts_here.keys());
        let mut scopes = BTreeMap::new();
        for host in listeners.chain(others.map(Option::as_deref)) {
            let scope = match (self.owner(host), ingress_hosts.first(protocol, host)) {
                (Some(owner), _) => {
                    let namespace = &owner.namespace;
                    let mut patterns = host.into_iter().flat_map(covering_patterns);
                    let listener = patterns.find(|pattern| {
                        let listener = self.listeners.get(pattern);
                        listener.is_some_and(|gateway| gateway.namespace == *namespace)
                    });
                    HostScope {
                        id: ids.get(match listener {
                            Some(listener) => ScopeKey::Listener(listener),
                            None => ScopeKey::Hostless(namespace.clone()),
                        }),
                        default_backend: host.is_none(),
                    }
                }
                (None, Some((namespace, _))) => HostScope {
                    id: ids.get(match host {
                        Some(_) => ScopeKey::Ingress(namespace.to_string()),
                        None => ScopeKey::IngressWithoutHost,
                    }),
                    default_backend: host.is_none_or(|h| !ingress_hosts.refused.contains(h)),
                },
                (None, None) => continue,
            };
            scopes.insert(host.map(str::to_string), scope);
        }
        scopes
    }
}

/// Who answers for a name instead of the Ingress that brings a certificate for it.
pub(super) struct CertRefusal(pub(super) String);

/// Namespace and position by age of the first Ingress for each host.
type FirstUse = BTreeMap<Option<String>, (String, usize)>;

/// Hostnames of used Ingress rules per protocol.
#[derive(Default)]
pub(super) struct IngressHosts {
    http: FirstUse,
    https: FirstUse,
    /// Hosts of Ingresses beyond the limit, which get a `404` instead of the default backend.
    pub(super) refused: HashSet<String>,
    /// The Ingress that answers for all other hosts.
    pub(super) default_backend: Option<(String, usize)>,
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
            if used && !hosts.contains_key(host) {
                hosts.insert(host.clone(), (namespace.to_string(), index));
            }
        }
    }

    pub(super) fn first(
        &self,
        protocol: ListenerProtocol,
        host: Option<&str>,
    ) -> Option<(&str, usize)> {
        let hosts = match protocol {
            ListenerProtocol::Http => &self.http,
            ListenerProtocol::Https => &self.https,
        };
        let (namespace, index) = hosts.get(&host.map(str::to_string))?;
        Some((namespace, *index))
    }

    /// Hosts without wildcard that are served over HTTPS, with the first Ingress of each.
    pub(super) fn exact_https(&self) -> impl Iterator<Item = (&str, &str, usize)> {
        self.https.iter().filter_map(|(host, (namespace, index))| {
            let host = host.as_deref().filter(|h| !h.starts_with("*."))?;
            Some((host, namespace.as_str(), *index))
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
    /// All listeners with this hostname, which are in one namespace.
    Listener(String),
    /// Listeners without hostname, of all Gateways in a namespace.
    Hostless(String),
    /// Hosts whose oldest Ingress is in this namespace.
    Ingress(String),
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
