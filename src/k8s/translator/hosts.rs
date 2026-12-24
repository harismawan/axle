//! Who may serve a hostname. The rules are described for operators in `deploy/k8s/README.md`.

use super::*;
use crate::config::{HostScope, HostScopes};

/// Patterns that match everything `host` matches, from the narrowest (`host` itself) to the widest.
fn covering_patterns(host: &str) -> impl Iterator<Item = String> + '_ {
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

struct ListenerClaim {
    gateway: ResourceKey,
    http: bool,
    https: bool,
}

impl ListenerClaim {
    fn serves(&self, protocol: ListenerProtocol) -> bool {
        match protocol {
            ListenerProtocol::Http => self.http,
            ListenerProtocol::Https => self.https,
        }
    }
}

struct RouteClaim {
    gateway: ResourceKey,
    https: bool,
}

/// Hostnames that belong to Gateways. A listener owns its hostname. A listener without one owns the
/// hostnames of the routes attached to it, where `None` stands for a route without hostnames.
#[derive(Default)]
pub(super) struct HostOwners {
    listeners: BTreeMap<String, ListenerClaim>,
    routes: BTreeMap<Option<String>, RouteClaim>,
    /// Namespaces with accepted routes, by the exact hostname they serve.
    route_namespaces: BTreeMap<Option<String>, HashSet<String>>,
}

impl HostOwners {
    /// Must be called for the oldest Gateway first. Fails with the Gateway of another namespace that
    /// owns the hostname already.
    pub(super) fn claim_listener(
        &mut self,
        gateway: &ResourceKey,
        host: &str,
        protocol: ListenerProtocol,
    ) -> Result<(), ResourceKey> {
        if let Some((_, owner)) = self.listener_covering(host, |_| true) {
            if owner.gateway.namespace != gateway.namespace {
                return Err(owner.gateway.clone());
            }
        }
        let claim = self
            .listeners
            .entry(host.to_string())
            .or_insert_with(|| ListenerClaim {
                gateway: gateway.clone(),
                http: false,
                https: false,
            });
        match protocol {
            ListenerProtocol::Http => claim.http = true,
            ListenerProtocol::Https => claim.https = true,
        }
        Ok(())
    }

    /// Must be called for the oldest Gateway first. The hostname stays with a Gateway of another
    /// namespace that claimed it before.
    pub(super) fn claim_route_host(
        &mut self,
        gateway: &ResourceKey,
        host: Option<&str>,
        protocol: ListenerProtocol,
    ) {
        if self
            .route_claim_covering(host)
            .is_some_and(|owner| owner.gateway.namespace != gateway.namespace)
        {
            return;
        }
        let claim = self
            .routes
            .entry(host.map(str::to_string))
            .or_insert_with(|| RouteClaim {
                gateway: gateway.clone(),
                https: false,
            });
        claim.https |= protocol == ListenerProtocol::Https;
    }

    pub(super) fn add_route_namespace(&mut self, host: Option<&str>, namespace: &str) {
        self.route_namespaces
            .entry(host.map(str::to_string))
            .or_default()
            .insert(namespace.to_string());
    }

    fn listener_covering(
        &self,
        host: &str,
        accept: impl Fn(&ListenerClaim) -> bool,
    ) -> Option<(String, &ListenerClaim)> {
        covering_patterns(host).find_map(|pattern| {
            let claim = self.listeners.get(&pattern).filter(|c| accept(c))?;
            Some((pattern, claim))
        })
    }

    fn route_claim_covering(&self, host: Option<&str>) -> Option<&RouteClaim> {
        match host {
            None => self.routes.get(&None),
            Some(host) => covering_patterns(host).find_map(|p| self.routes.get(&Some(p))),
        }
    }

    /// Whether requests for `host` belong to the listener with hostname `listener_host`, and not to a
    /// more specific one or to a Gateway of another namespace.
    pub(super) fn belongs_to_listener(
        &self,
        gateway: &ResourceKey,
        listener_host: Option<&str>,
        host: Option<&str>,
        protocol: ListenerProtocol,
    ) -> bool {
        let Some(host) = host else {
            return true;
        };
        let foreign = self
            .listener_covering(host, |_| true)
            .is_some_and(|(_, claim)| claim.gateway.namespace != gateway.namespace);
        let most_specific = self.listener_covering(host, |claim| claim.serves(protocol));
        !foreign && most_specific.as_ref().map(|(h, _)| h.as_str()) == listener_host
    }

    /// Whether a route on a listener without hostname may use `host`, once all are claimed.
    pub(super) fn owns_route_host(&self, gateway: &ResourceKey, host: Option<&str>) -> bool {
        self.route_claim_covering(host)
            .is_some_and(|owner| owner.gateway.namespace == gateway.namespace)
    }

    /// The Gateway that `host` belongs to.
    fn owner(&self, host: Option<&str>) -> Option<&ResourceKey> {
        host.and_then(|h| self.listener_covering(h, |_| true))
            .map(|(_, claim)| &claim.gateway)
            .or_else(|| Some(&self.route_claim_covering(host)?.gateway))
    }

    /// Fails with the Gateway that keeps an Ingress of `namespace` from routing `host`. Its own
    /// namespace may, and so may one that serves the same hostname with an accepted route.
    pub(super) fn check_ingress_route(
        &self,
        namespace: &str,
        host: Option<&str>,
    ) -> Result<(), &ResourceKey> {
        match self.owner(host) {
            Some(owner)
                if owner.namespace != namespace && !self.is_route_namespace(host, namespace) =>
            {
                Err(owner)
            }
            _ => Ok(()),
        }
    }

    /// Like [`Self::check_ingress_route`] for the certificate of `host`, which the owner of a route
    /// may only choose if the Gateway itself does not serve HTTPS for it.
    pub(super) fn check_ingress_cert(
        &self,
        namespace: &str,
        host: &str,
    ) -> Result<(), &ResourceKey> {
        let Some(owner) = self.owner(Some(host)) else {
            return Ok(());
        };
        let has_https = self.listener_covering(host, |claim| claim.https).is_some()
            || self
                .route_claim_covering(Some(host))
                .is_some_and(|claim| claim.https);
        let allowed = owner.namespace == namespace
            || (!has_https && self.is_route_namespace(Some(host), namespace));
        match allowed {
            true => Ok(()),
            false => Err(owner),
        }
    }

    /// Whether a listener of `gateway` without hostname may present a certificate for `host`.
    pub(super) fn check_gateway_cert(
        &self,
        gateway: &ResourceKey,
        host: &str,
    ) -> Result<(), &ResourceKey> {
        match self.owner(Some(host)) {
            Some(owner) if owner.namespace != gateway.namespace => Err(owner),
            _ => Ok(()),
        }
    }

    fn is_route_namespace(&self, host: Option<&str>, namespace: &str) -> bool {
        self.route_namespaces
            .get(&host.map(str::to_string))
            .is_some_and(|namespaces| namespaces.contains(namespace))
    }

    /// Tell the router which patterns may answer together for one request. `ingress_hosts` maps the
    /// hostnames of Ingress rules to the namespaces that use them.
    pub(super) fn scopes(
        &self,
        ingress_hosts: &BTreeMap<Option<String>, HashSet<String>>,
    ) -> HostScopes {
        let mut ids = ScopeIds::default();
        HostScopes {
            http: self.scopes_for(ListenerProtocol::Http, ingress_hosts, &mut ids),
            https: self.scopes_for(ListenerProtocol::Https, ingress_hosts, &mut ids),
        }
    }

    fn scopes_for(
        &self,
        protocol: ListenerProtocol,
        ingress_hosts: &BTreeMap<Option<String>, HashSet<String>>,
        ids: &mut ScopeIds,
    ) -> BTreeMap<Option<String>, HostScope> {
        let mut scopes = BTreeMap::new();
        for (host, claim) in &self.listeners {
            // On the other protocol, only the other listeners of the owner may answer.
            let ns = &claim.gateway.namespace;
            let serving =
                self.listener_covering(host, |c| c.serves(protocol) && c.gateway.namespace == *ns);
            let id = match serving {
                Some((pattern, _)) => ids.get(ScopeKey::Listener(protocol, pattern)),
                None => ids.get(ScopeKey::Hostless(ns.clone())),
            };
            scopes.insert(Some(host.clone()), HostScope::of_gateway(id));
        }
        for (host, claim) in &self.routes {
            let id = ids.get(ScopeKey::Hostless(claim.gateway.namespace.clone()));
            scopes
                .entry(host.clone())
                .or_insert(HostScope::of_gateway(id));
        }
        for host in self.route_namespaces.keys().flatten() {
            if let Some(scope) = gateway_scope(&scopes, host) {
                scopes.insert(Some(host.clone()), scope);
            }
        }
        let gateway_scopes = scopes.clone();
        for (host, namespaces) in ingress_hosts {
            let inherited = host
                .as_deref()
                .and_then(|host| gateway_scope(&gateway_scopes, host));
            let scope = inherited.unwrap_or_else(|| {
                let key = match (host, namespaces.iter().next()) {
                    (None, _) => ScopeKey::IngressWithoutHost,
                    (Some(_), Some(ns)) if namespaces.len() == 1 => ScopeKey::Ingress(ns.clone()),
                    (Some(host), _) => ScopeKey::SharedIngressHost(host.clone()),
                };
                HostScope::of_ingress(ids.get(key))
            });
            scopes.entry(host.clone()).or_insert(scope);
        }
        scopes
    }
}

fn gateway_scope(scopes: &BTreeMap<Option<String>, HostScope>, host: &str) -> Option<HostScope> {
    covering_patterns(host).find_map(|pattern| scopes.get(&Some(pattern)).copied())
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
