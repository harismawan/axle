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
struct RouteClaim<'a> {
    gateway: ResourceKey,
    /// Namespace of the first route.
    by: String,
    /// One of the routes is in the namespace of the Gateway.
    has_own: bool,
    /// Where the routes answer.
    protocols: Protocols,
    /// Since when they do so over HTTPS, or at all if they do not.
    since: MetaKey<'a>,
    /// The pattern belongs to an older Ingress, next to which the routes of its namespace answer.
    is_beside_ingress: bool,
}

/// A route that names a pattern on a listener without hostname.
pub(super) struct RouteHost<'a> {
    pub(super) gateway: &'a ResourceKey,
    pub(super) namespace: &'a str,
    pub(super) protocol: ListenerProtocol,
    /// `None` for a route without hostnames.
    pub(super) host: Option<&'a str>,
}

/// Which namespace a pattern belongs to.
///
/// A listener owns its hostname and all names under a wildcard. Everything else belongs to the oldest
/// object that names exactly this pattern, so claims have to be made in the order of age.
#[derive(Default)]
pub(super) struct HostOwners<'a> {
    /// With the age of the Gateway.
    listeners: BTreeMap<String, (ResourceKey, MetaKey<'a>)>,
    routes: BTreeMap<Option<String>, RouteClaim<'a>>,
    /// Namespace of the oldest Ingress rule.
    ingresses: HashMap<Option<String>, String>,
    /// Namespaces whose accepted routes serve exactly this pattern.
    http_users: BTreeMap<Option<String>, HashSet<String>>,
    https_users: BTreeMap<Option<String>, HashSet<String>>,
}

impl<'a> HostOwners<'a> {
    /// Fails with the Gateway of another namespace that owns the hostname already.
    pub(super) fn claim_listener(
        &mut self,
        gateway: &ResourceKey,
        age: MetaKey<'a>,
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
                owners.or_insert_with(|| (gateway.clone(), age));
                Ok(())
            }
        }
    }

    pub(super) fn claim_ingress_host(&mut self, namespace: &str, host: Option<&str>) {
        if self.ingress_protocols(namespace, host).0 != Protocols::default() {
            let first = self.ingresses.entry(host.map(str::to_string));
            first.or_insert_with(|| namespace.to_string());
        }
    }

    /// Whether a route may serve the pattern: if it belongs to its Gateway, to the namespace of the route
    /// because of an Ingress, or to nobody so far.
    pub(super) fn claim_route_host(&mut self, route: &RouteHost<'_>, since: MetaKey<'a>) -> bool {
        let RouteHost {
            gateway,
            namespace,
            protocol,
            host,
        } = *route;
        let owner = self.owner(host);
        if owner.is_some_and(|owner| owner.namespace != gateway.namespace) {
            return false;
        }
        let host = host.map(str::to_string);
        let claim = self.routes.get(&host);
        // Where routes of the Gateway answer already, they share the pattern with this one.
        let is_shared = claim.is_some_and(|c| c.protocols.has(protocol) && !c.is_beside_ingress);
        let ingress = self.ingresses.get(&host);
        if !is_shared && ingress.is_some_and(|first| first != namespace) {
            return false;
        }
        let is_beside_ingress = claim.is_none() && ingress.is_some();
        self.add_user(protocol, host.as_deref(), namespace);
        let claim = self.routes.entry(host).or_insert_with(|| RouteClaim {
            gateway: gateway.clone(),
            by: namespace.to_string(),
            has_own: false,
            protocols: Protocols::default(),
            since,
            is_beside_ingress,
        });
        if protocol == ListenerProtocol::Https && !claim.protocols.https {
            claim.since = since;
        }
        claim.has_own |= namespace == gateway.namespace;
        claim.protocols.add(protocol);
        true
    }

    /// Whether routes of `namespace` for a Gateway in `gateway_ns` may serve the pattern, after all claims.
    pub(super) fn allows_route(
        &self,
        gateway_ns: &str,
        namespace: &str,
        host: Option<&str>,
    ) -> bool {
        match self.owner(host) {
            Some(owner) => owner.namespace == gateway_ns,
            None => self
                .routes
                .get(&host.map(str::to_string))
                .is_some_and(|claim| claim.is_beside_ingress && claim.by == namespace),
        }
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
    fn route_claim(&self, host: Option<&str>) -> Option<&RouteClaim<'a>> {
        let claim = self.routes.get(&host.map(str::to_string))?;
        let listener = host.and_then(|host| self.listener_owner(host));
        let is_lasting = match listener.is_some_and(|l| l.namespace != claim.gateway.namespace) {
            true => claim.has_own,
            false => !claim.is_beside_ingress,
        };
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
        Some(&self.listener_with_age(host)?.0)
    }

    fn listener_with_age(&self, host: &str) -> Option<&(ResourceKey, MetaKey<'a>)> {
        covering_patterns(host).find_map(|pattern| self.listeners.get(&pattern))
    }

    /// Forget what only matters while claims are made. What routes serve in the end is known later.
    pub(super) fn finish_claims(&mut self) {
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

    /// Hostnames of Gateways and their routes.
    pub(super) fn gateway_hosts(&self) -> impl Iterator<Item = &str> {
        let users = self.http_users.keys().chain(self.https_users.keys());
        let hosts = self.routes.keys().chain(users).filter_map(Option::as_deref);
        let hosts = hosts.chain(self.listeners.keys().map(String::as_str));
        hosts.filter(|host| self.is_named(Some(host)))
    }

    /// Whether a Gateway or its routes name exactly this pattern. Requests for others go on to a wider one.
    fn is_named(&self, host: Option<&str>) -> bool {
        let key = host.map(str::to_string);
        self.route_claim(host).is_some()
            || host.is_some_and(|host| self.listeners.contains_key(host))
            || self.http_users.contains_key(&key)
            || self.https_users.contains_key(&key)
    }

    /// Who answers for a name over HTTPS, and so brings its certificate.
    pub(super) fn https_server<'s>(
        &'s self,
        ingress_hosts: &'s IngressHosts<'a>,
        name: &str,
    ) -> Option<Server<'s>> {
        for pattern in covering_patterns(name).map(Some).chain([None]) {
            let pattern = pattern.as_deref();
            let ingress = ingress_hosts.first(ListenerProtocol::Https, pattern);
            // Where the routes for a pattern only answer over HTTP, an Ingress of their namespace can do
            // so over HTTPS.
            let claim = self.route_claim(pattern);
            let is_left = claim.is_some_and(|claim| !claim.protocols.https);
            if ingress.is_none() && !self.is_named(pattern) {
                continue;
            }
            match (self.owner(pattern), ingress) {
                (Some(_), Some(first)) if is_left || ingress_hosts.are_first => {
                    return Some(Server::of_ingress(first));
                }
                (Some(gateway), _) => {
                    let listener = || self.listener_with_age(pattern?);
                    let since = match claim {
                        Some(claim) => claim.since,
                        None => listener()?.1,
                    };
                    return Some(Server {
                        by: Some(gateway),
                        namespace: &gateway.namespace,
                        since,
                    });
                }
                (None, Some(first)) => return Some(Server::of_ingress(first)),
                (None, None) => {}
            }
        }
        let default = ingress_hosts.default_backend.as_ref();
        default.map(Server::of_ingress)
    }

    /// Tell the router which patterns may answer together for one request.
    pub(super) fn scopes(&self, ingress_hosts: &IngressHosts<'a>) -> HostScopes {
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
        ingress_hosts: &IngressHosts<'a>,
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
                        listener.is_some_and(|(gateway, _)| gateway.namespace == *namespace)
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

/// Who answers for a name.
#[derive(Clone, Copy)]
pub(super) struct Server<'a> {
    /// `None` for Ingresses.
    pub(super) by: Option<&'a ResourceKey>,
    pub(super) namespace: &'a str,
    pub(super) since: MetaKey<'a>,
}

impl<'a> Server<'a> {
    fn of_ingress((namespace, since): &'a FirstIngress<'_>) -> Self {
        Self {
            by: None,
            namespace,
            since: *since,
        }
    }
}

/// Namespace and age.
pub(super) type FirstIngress<'a> = (String, MetaKey<'a>);

/// The first Ingress for each host.
type FirstUse<'a> = BTreeMap<Option<String>, FirstIngress<'a>>;

/// Hostnames of used Ingress rules per protocol.
#[derive(Default)]
pub(super) struct IngressHosts<'a> {
    http: FirstUse<'a>,
    https: FirstUse<'a>,
    /// Hosts of Ingresses beyond the limit, which get a `404` instead of the default backend.
    pub(super) refused: HashSet<String>,
    /// The Ingress that answers for all other hosts.
    pub(super) default_backend: Option<FirstIngress<'a>>,
    /// Ingresses may replace the certificates of Gateways.
    pub(super) are_first: bool,
}

impl<'a> IngressHosts<'a> {
    /// Must be called for the oldest Ingress first. Returns whether this one is the first for the host.
    pub(super) fn add(
        &mut self,
        host: &Option<String>,
        protocols: Protocols,
        namespace: &str,
        age: MetaKey<'a>,
    ) -> bool {
        let mut is_first = false;
        for (used, hosts) in [
            (protocols.http, &mut self.http),
            (protocols.https, &mut self.https),
        ] {
            if used && !hosts.contains_key(host) {
                hosts.insert(host.clone(), (namespace.to_string(), age));
                is_first = true;
            }
        }
        is_first
    }

    fn first(&self, protocol: ListenerProtocol, host: Option<&str>) -> Option<&FirstIngress<'a>> {
        let hosts = match protocol {
            ListenerProtocol::Http => &self.http,
            ListenerProtocol::Https => &self.https,
        };
        hosts.get(&host.map(str::to_string))
    }

    /// Hosts that are served over HTTPS.
    pub(super) fn https_hosts(&self) -> impl Iterator<Item = &str> {
        self.https.keys().filter_map(Option::as_deref)
    }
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
