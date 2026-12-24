//! Compares generated clusters with and without the objects of an attacker, who can create and edit
//! anything but Gateways in one namespace. What changes for others must be one of the exceptions in
//! `deploy/k8s/README.md`, which [`Claims`] works out from the objects alone.

use super::gateway::intersect_hostnames;
use super::hosts::covering_patterns;
use super::isolation_tests::{backend, listener, object, rules, time, Cluster, Outcome};
use super::*;
use crate::k8s::tls_secret::tests::secret_data;
use crate::k8s::types::{GatewayListener, ObjectMeta};
use serde_json::{json, Value};

const ATTACKER: &str = "evil";
const SCHEMES: [&str; 2] = ["http", "https"];

/// Reproducible choices for generated clusters.
struct Choices {
    state: u64,
    /// By namespace and names, as creating a certificate takes long.
    secrets: HashMap<(String, Vec<&'static str>), Arc<Secret>>,
}

const PATTERNS: &[&str] = &[
    "a.x.org",
    "b.x.org",
    "c.a.x.org",
    "*.x.org",
    "*.a.x.org",
    "*.org",
];
const PROBED_HOSTS: &[&str] = &[
    "a.x.org",
    "b.x.org",
    "new.x.org",
    "c.a.x.org",
    "d.a.x.org",
    "x.org",
    "other.net",
];
const PATHS: &[&str] = &["/", "/app", "/login", "/.well-known/acme-challenge/t"];
const GRPC_PATH: &str = "/pkg.Svc/Call";

fn probes() -> impl Iterator<Item = (Method, &'static str)> {
    let gets = PATHS.iter().map(|path| (Method::GET, *path));
    gets.chain([(Method::POST, GRPC_PATH)])
}

impl Choices {
    fn below(&mut self, n: usize) -> usize {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        (self.state % n as u64) as usize
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn of<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    fn some<T: Copy>(&mut self, items: &[T], max: usize) -> Vec<T> {
        let count = self.below(max + 1);
        let mut chosen: Vec<T> = items.to_vec();
        while chosen.len() > count {
            chosen.remove(self.below(chosen.len()));
        }
        chosen
    }

    /// `ages` is the first second and how many there are, so that few of them make equal ages likely.
    fn meta(&mut self, ns: &str, name: String, ages: (usize, usize)) -> Value {
        let second = ages.0 + self.below(ages.1);
        json!({ "name": name, "namespace": ns, "creationTimestamp": time(second as u32) })
    }

    fn service(&mut self) -> &'static str {
        match self.one_in(12) {
            true => "gone",
            false => "app",
        }
    }

    /// Everything but Gateways in one namespace.
    fn add_tenant(&mut self, cluster: &mut Cluster, ns: &str, ages: (usize, usize)) {
        for (i, names) in [self.some(PATTERNS, 3), self.some(PATTERNS, 2)]
            .iter()
            .enumerate()
        {
            let names = match names.is_empty() {
                true => vec!["self.net"],
                false => names.clone(),
            };
            let secret = self
                .secrets
                .entry((format!("{ns}{i}"), names.clone()))
                .or_insert_with(|| object(json!({ "data": secret_data(&names, 0) })).1);
            let key = ResourceKey::new(ns, format!("s{i}"));
            cluster.snap.secrets.insert(key, Arc::clone(secret));
        }
        for i in 0..self.below(3) {
            let ingress = self.ingress(ns, format!("i{i}"), ages);
            let (key, ingress) = object(ingress);
            cluster.snap.ingresses.insert(key, ingress);
        }
        for i in 0..self.below(4) {
            // Names that both kinds use, so that only the kind is left to tell their ages apart.
            let name = format!("i{i}");
            let is_grpc = self.one_in(4);
            let route = self.route(ns, name, ages, is_grpc);
            match is_grpc {
                true => {
                    let (key, route) = object(route);
                    cluster.snap.grpc_routes.insert(key, route);
                }
                false => {
                    let (key, route) = object(route);
                    cluster.snap.http_routes.insert(key, route);
                }
            }
        }
    }

    fn ingress(&mut self, ns: &str, name: String, ages: (usize, usize)) -> Value {
        let hosts: Vec<&str> = PATTERNS.iter().copied().chain([""]).collect();
        let mut hosts_and_paths = Vec::new();
        for host in self.some(&hosts, 3) {
            hosts_and_paths.push((host, self.of(PATHS)));
        }
        let mut rules = rules(&hosts_and_paths);
        for rule in rules.as_array_mut().unwrap() {
            match self.below(12) {
                0 => rule["http"] = Value::Null,
                _ => rule["http"]["paths"][0]["backend"]["service"]["name"] = json!(self.service()),
            }
        }
        let tls: Vec<Value> = (0..self.below(3))
            .map(|_| {
                let hosts = self.some(PATTERNS, 2);
                json!({ "hosts": hosts, "secretName": self.of(&["s0", "s1", "gone"]) })
            })
            .collect();
        let mut spec = json!({ "ingressClassName": "axle", "rules": rules, "tls": tls });
        if self.one_in(3) {
            spec["defaultBackend"] = backend();
        }
        let mut meta = self.meta(ns, name.clone(), ages);
        meta["annotations"] =
            json!({ "axle.io/cors-allow-origins": format!("http://{ns}/{name}") });
        json!({ "metadata": meta, "spec": spec })
    }

    fn route(&mut self, ns: &str, name: String, ages: (usize, usize), is_grpc: bool) -> Value {
        let parents: Vec<Value> = (0..1 + self.below(2))
            .map(|_| {
                let ns = self.of(&["infra", "infra", "owner", ATTACKER]);
                let mut parent = json!({ "name": "gw", "namespace": ns });
                if self.one_in(2) {
                    parent["sectionName"] = json!(self.of(&["l0", "l1", "l2"]));
                }
                parent
            })
            .collect();
        let backends = json!([{ "name": self.service(), "port": 80 }]);
        let mut rule = json!({ "backendRefs": backends });
        if is_grpc {
            let method = self.of(&["", "Call"]);
            let method = json!({ "service": "pkg.Svc", "method": method });
            rule["matches"] = match self.one_in(2) {
                true => json!([]),
                false => json!([{ "method": method }]),
            };
        } else {
            let (method, path) = match self.one_in(6) {
                true => (Some("POST"), self.of(&["/", "/pkg.Svc"])),
                false => (None, self.of(PATHS)),
            };
            let path = json!({ "type": "PathPrefix", "value": path });
            rule["matches"] = json!([{ "path": path, "method": method }]);
        }
        let kind = if is_grpc { "GRPCRoute" } else { "HTTPRoute" };
        let origin = json!({ "name": "x-origin", "value": format!("{kind} {ns}/{name}") });
        rule["filters"] = json!([{ "type": "RequestHeaderModifier", "requestHeaderModifier": { "set": [origin] } }]);
        if self.one_in(10) {
            rule["filters"] = json!([{ "type": "ExtensionRef" }]);
        }
        json!({
            "metadata": self.meta(ns, name, ages),
            "spec": { "parentRefs": parents, "hostnames": self.some(PATTERNS, 2), "rules": [rule] }
        })
    }

    fn gateway(&mut self, cluster: &mut Cluster, ns: &str, ages: (usize, usize)) {
        let hosts: Vec<&str> = PATTERNS.iter().copied().chain(["", "", "", ""]).collect();
        let listeners: Vec<Value> = (0..1 + self.below(3))
            .map(|i| {
                let protocol = self.of(&["HTTP", "HTTPS"]);
                let (host, from) = (self.of(&hosts), self.of(&["All", "Same"]));
                let mut l = listener(&format!("l{i}"), protocol, host, from);
                if protocol == "HTTPS" {
                    let secret = self.of(&["s0", "s0", "s0", "s1", "s1", "s1", "gone"]);
                    l["tls"] = json!({ "certificateRefs": [{ "name": secret }] });
                }
                l
            })
            .collect();
        let (key, gw) = object(json!({
            "metadata": self.meta(ns, "gw".into(), ages),
            "spec": { "gatewayClassName": "axle", "listeners": listeners }
        }));
        cluster.snap.gateways.insert(key, gw);
    }

    /// The same cluster without and with the attacker.
    fn clusters(&mut self) -> (Cluster, Cluster) {
        let mut cluster = Cluster::new().services(&["infra", "owner", ATTACKER]);
        let ages = self.of(&[(0, 60), (0, 60), (0, 3)]);
        for ns in ["infra", "owner"] {
            self.add_tenant(&mut cluster, ns, ages);
            if ns == "infra" || self.one_in(2) {
                self.gateway(&mut cluster, ns, ages);
            }
        }
        if self.one_in(4) {
            cluster.ctrl.default_backend_ingress = Some(ResourceKey::new("infra", "i0"));
        }
        if self.one_in(6) {
            cluster.ctrl.max_namespace_routes = 2 + self.below(8);
        }
        let mut attacked = Cluster {
            snap: cluster.snap.clone(),
            ctrl: cluster.ctrl.clone(),
            services: cluster.services.clone(),
        };
        // The attacker is older after editing an object, or after others were recreated.
        let ages = self.of(&[(40, 20), ages]);
        self.add_tenant(&mut attacked, ATTACKER, ages);
        if self.one_in(4) {
            let namespaces = Some(vec!["infra".to_string(), "owner".to_string()]);
            cluster.ctrl.gateway_namespaces = namespaces.clone();
            attacked.ctrl.gateway_namespaces = namespaces;
            self.gateway(&mut attacked, ATTACKER, ages);
        }
        (cluster, attacked)
    }
}

/// What Axle answers a request with.
#[derive(Debug, Clone, PartialEq)]
struct Answer {
    /// Kind, namespace and name, or `default`.
    object: String,
    /// The matching pattern, which is empty for any host.
    pattern: String,
    path: String,
    /// Whether it only matches one method.
    has_method: bool,
    status: Option<u16>,
}

/// How specific a pattern is, where the empty one stands for any host.
fn width(pattern: &str) -> usize {
    match pattern.starts_with('*') {
        true => pattern.len(),
        false if pattern.is_empty() => 0,
        false => usize::MAX,
    }
}

fn matches(pattern: &str, host: &str) -> bool {
    pattern.is_empty() || covering_patterns(host).any(|p| p == pattern)
}

/// The object of an endpoint, from what [`Choices::ingress`] and [`Choices::route`] set.
fn origin(ep: &EndpointConfig) -> String {
    match &ep.cors {
        Some(cors) => cors.allow_origins[0].replace("http://", "Ingress "),
        None => ep.request_headers["x-origin"].clone(),
    }
}

impl Outcome<'_> {
    fn answer(&self, scheme: &str, host: &str, method: &Method, path: &str) -> Option<Answer> {
        let is_tls = scheme == "https";
        let router = &self.state.router;
        let Some(found) = router.find_for_protocol(is_tls, Some(host), method, path) else {
            let default = router.default_backend_for(is_tls, Some(host))?;
            return Some(Answer {
                object: "default".into(),
                pattern: String::new(),
                path: String::new(),
                has_method: false,
                status: default.static_status.map(|s| s.as_u16()),
            });
        };
        let endpoints = &self.state.config.endpoints;
        let index = endpoints
            .iter()
            .position(|ep| Arc::ptr_eq(ep, found.endpoint))
            .unwrap();
        let endpoint = &self.out.config.endpoints[index];
        let patterns = endpoint.hosts.iter().filter(|p| matches(p, host));
        Some(Answer {
            object: origin(endpoint),
            pattern: patterns
                .max_by_key(|p| width(p))
                .cloned()
                .unwrap_or_default(),
            path: endpoint.path.clone(),
            has_method: endpoint.method != "ANY",
            status: endpoint.static_status,
        })
    }
}

/// Path of each match, and the method if it is only for one.
type Paths = Vec<(String, Option<String>)>;

/// A pattern that an object names on one protocol.
#[derive(Debug, Clone)]
struct Use {
    object: String,
    ns: String,
    age: (String, String, String),
    /// Since when it counts: for a route, its Gateway has to exist as well.
    since: (String, String, String),
    scheme: &'static str,
    pattern: String,
    /// The path of each match, and the method if it is only for one.
    paths: Paths,
    route: Option<RouteUse>,
}

#[derive(Debug, Clone)]
struct RouteUse {
    gateway_ns: String,
    /// Hostname of the listener that decides about the pattern, or empty.
    listener: String,
    /// The listener has no usable certificate.
    is_broken: bool,
    /// The listener that decides about the pattern does not take the route.
    is_excluded: bool,
}

/// An accepted listener.
struct Listening<'a> {
    ns: &'a str,
    gateway_age: (String, String, String),
    listener: &'a GatewayListener,
    scheme: &'static str,
    host: &'a str,
    is_broken: bool,
}

impl Listening<'_> {
    fn allows(&self, ns: &str) -> bool {
        let allowed = self.listener.allowed_routes.as_ref().unwrap();
        let from = allowed.namespaces.as_ref().unwrap().from.as_deref();
        from == Some("All") || ns == self.ns
    }
}

fn age(meta: &ObjectMeta) -> (String, String, String) {
    let (created, ns, name) = sort_meta_key(meta);
    (created.into(), ns.into(), name.into())
}

/// Who may serve which pattern, by the rules in the documentation.
struct Claims<'a> {
    listening: Vec<Listening<'a>>,
    /// What is served.
    granted: Vec<Use>,
    /// What others have.
    refused: Vec<Use>,
}

impl<'a> Claims<'a> {
    fn new(out: &Outcome<'a>) -> Self {
        let snap = &out.cluster.snap;
        let mut listening = Vec::new();
        for (key, gw) in &snap.gateways {
            for l in &gw.spec.listeners {
                if out.listener(&key.namespace, &l.name, "Accepted").0 == "True" {
                    let refs = out.listener(&key.namespace, &l.name, "ResolvedRefs");
                    listening.push(Listening {
                        ns: &key.namespace,
                        gateway_age: age(&gw.metadata),
                        listener: l,
                        scheme: if l.protocol == "HTTP" {
                            "http"
                        } else {
                            "https"
                        },
                        host: l.hostname.as_deref().unwrap_or(""),
                        is_broken: refs.0 != "True",
                    });
                }
            }
        }
        let mut claims = Self {
            listening,
            granted: Vec::new(),
            refused: Vec::new(),
        };

        let mut uses = Vec::new();
        let mut ingresses: Vec<&Ingress> = snap.ingresses.values().map(Arc::as_ref).collect();
        ingresses.sort_by_key(|ing| age(&ing.metadata));
        let mut refused_hosts: HashMap<String, usize> = HashMap::new();
        for ing in ingresses {
            let (_, ns, name) = age(&ing.metadata);
            let object = format!("Ingress {ns}/{name}");
            let is_over_limit = out.has_issue(&object, "does not fit into --max-namespace-routes");
            if is_over_limit {
                // Only a limited number of hosts is kept of what is over the limit.
                let hosts = ing.spec.as_ref().unwrap().rules.len();
                let refused = refused_hosts.entry(ns).or_default();
                if *refused + hosts > out.cluster.ctrl.max_namespace_routes {
                    continue;
                }
                *refused += hosts;
            }
            uses.extend(ingress_uses(ing, is_over_limit));
        }
        for route in snap.http_routes.values() {
            let is_valid = route.spec.rules[0].filters[0].filter_type != "ExtensionRef";
            let paths = route.spec.rules[0].matches.iter().map(|m| {
                let path = m.path.as_ref().unwrap().value.clone().unwrap();
                (path, m.method.clone())
            });
            let (parents, hosts) = (&route.spec.parent_refs, &route.spec.hostnames);
            let paths = is_valid.then(|| paths.collect());
            uses.extend(claims.route_uses(
                out,
                "HTTPRoute",
                &route.metadata,
                parents,
                hosts,
                paths,
            ));
        }
        for route in snap.grpc_routes.values() {
            let is_valid = route.spec.rules[0].filters[0].filter_type != "ExtensionRef";
            let matches = &route.spec.rules[0].matches;
            let path = match matches.first().and_then(|m| m.method.as_ref()) {
                None => "/",
                Some(m) if m.method.as_deref() == Some("") => "/pkg.Svc",
                Some(_) => GRPC_PATH,
            };
            let (parents, hosts) = (&route.spec.parent_refs, &route.spec.hostnames);
            let paths = is_valid.then(|| vec![(path.to_string(), Some("POST".to_string()))]);
            uses.extend(claims.route_uses(
                out,
                "GRPCRoute",
                &route.metadata,
                parents,
                hosts,
                paths,
            ));
        }
        // Of two objects with the same age, the route comes first.
        uses.sort_by_key(|u| (u.since.clone(), u.route.is_none(), u.age.clone()));
        let patterns: BTreeSet<String> = uses.iter().map(|u| u.pattern.clone()).collect();
        for pattern in patterns {
            claims.decide(&pattern, uses.iter().filter(|u| u.pattern == pattern));
        }
        claims
    }

    /// The narrowest listener hostname that covers a pattern, as far as the filter allows.
    fn listener_over(
        &self,
        pattern: &str,
        filter: impl Fn(&Listening<'_>) -> bool,
    ) -> Option<&Listening<'a>> {
        self.listening
            .iter()
            .filter(|l| !l.host.is_empty() && covering_patterns(pattern).any(|p| p == l.host))
            .filter(|l| filter(l))
            .max_by_key(|l| width(l.host))
    }

    /// What a route asks for. The narrowest hostname of a namespace decides about a pattern on both
    /// protocols, and a wider listener serves it where it has no listener.
    fn route_uses(
        &self,
        out: &Outcome<'_>,
        kind: &str,
        meta: &ObjectMeta,
        parents: &[ParentReference],
        hostnames: &[String],
        paths: Option<Paths>,
    ) -> Vec<Use> {
        let (_, ns, name) = age(meta);
        let mut uses: Vec<Use> = Vec::new();
        let mut excluded: Vec<Use> = Vec::new();
        for parent in parents {
            let gateway_ns = parent.namespace.as_deref().unwrap();
            let section = parent.section_name.as_deref();
            let attached = self.listening.iter().filter(|l| {
                l.ns == gateway_ns && section.is_none_or(|s| s == l.listener.name) && l.allows(&ns)
            });
            for l in attached.clone() {
                let in_ns = self.listening.iter().filter(|o| o.ns == gateway_ns);
                let hosts: BTreeSet<&str> = in_ns.map(|o| o.host).chain([l.host]).collect();
                for host in hosts {
                    let deciding = |o: &Listening<'_>| o.ns == gateway_ns && o.host == host;
                    let mut deciding = self.listening.iter().filter(|o| deciding(o));
                    if !deciding.any(|o| o.allows(&ns)) {
                        continue;
                    }
                    let on_scheme = |o: &Listening<'_>| o.ns == gateway_ns && o.scheme == l.scheme;
                    let serving = match host {
                        "" => "",
                        _ => self.listener_over(host, on_scheme).map_or("", |o| o.host),
                    };
                    if serving != l.host {
                        continue;
                    }
                    let common = match intersect_hostnames(Some(host), hostnames) {
                        super::gateway::HostIntersection::Unscoped => vec![String::new()],
                        super::gateway::HostIntersection::Matched(hosts) => hosts,
                        super::gateway::HostIntersection::None => vec![],
                    };
                    for pattern in common {
                        let decides = match pattern.as_str() {
                            "" => "",
                            _ => self
                                .listener_over(&pattern, |o| o.ns == gateway_ns)
                                .map_or("", |o| o.host),
                        };
                        if decides != host {
                            continue;
                        }
                        uses.push(Use {
                            object: format!("{kind} {ns}/{name}"),
                            ns: ns.clone(),
                            age: age(meta),
                            since: age(meta).max(l.gateway_age.clone()),
                            scheme: l.scheme,
                            pattern,
                            paths: paths.clone().unwrap_or_default(),
                            route: Some(RouteUse {
                                gateway_ns: gateway_ns.to_string(),
                                listener: host.to_string(),
                                is_broken: l.is_broken,
                                is_excluded: false,
                            }),
                        });
                    }
                }
                let wanted = match intersect_hostnames(Some(l.host), hostnames) {
                    super::gateway::HostIntersection::Matched(hosts) => hosts,
                    _ => vec![],
                };
                for pattern in wanted {
                    if uses
                        .iter()
                        .any(|u| u.pattern == pattern && u.scheme == l.scheme)
                    {
                        continue;
                    }
                    if !l.is_broken {
                        excluded.push(Use {
                            object: format!("{kind} {ns}/{name}"),
                            ns: ns.clone(),
                            age: age(meta),
                            since: age(meta),
                            scheme: l.scheme,
                            pattern,
                            paths: Vec::new(),
                            route: Some(RouteUse {
                                gateway_ns: gateway_ns.to_string(),
                                listener: l.host.to_string(),
                                is_broken: false,
                                is_excluded: true,
                            }),
                        });
                    }
                }
            }
        }
        excluded.retain(|e| {
            !uses
                .iter()
                .any(|u| (u.scheme, &u.pattern) == (e.scheme, &e.pattern))
        });
        uses.extend(excluded);
        if !uses.is_empty() {
            let object = format!("{kind} {ns}/{name}");
            let is_over_limit = out.has_issue(&object, "does not fit into --max-namespace-routes");
            if is_over_limit || paths.is_none() {
                return Vec::new();
            }
        }
        uses
    }

    /// Go through what names one pattern, the oldest first.
    fn decide<'u>(&mut self, pattern: &str, uses: impl Iterator<Item = &'u Use> + Clone) {
        struct Claim {
            gateway_ns: String,
            by: String,
            has_own: bool,
            schemes: Vec<&'static str>,
        }
        let owner_at = |age: Option<&(String, String, String)>| {
            let is_older = |l: &Listening<'_>| age.is_none_or(|age| l.gateway_age <= *age);
            let found = match pattern {
                "" => None,
                _ => self.listener_over(pattern, is_older),
            };
            found.map(|l| l.ns.to_string())
        };
        let mut claim: Option<Claim> = None;
        let mut ingresses: BTreeSet<&str> = BTreeSet::new();
        let (mut granted, mut refused): (Vec<Use>, Vec<Use>) = Default::default();
        for u in uses.clone() {
            // A listener hostname wins against routes from other namespaces regardless of age.
            let listener = owner_at(Some(&u.since));
            let lasting = claim
                .as_ref()
                .filter(|c| c.has_own || listener.as_ref().is_none_or(|ns| *ns == c.gateway_ns));
            let owner = lasting.map(|c| c.gateway_ns.clone()).or(listener);
            let Some(route) = &u.route else {
                let is_first = lasting.is_some_and(|c| c.by == u.ns);
                let is_free = is_first || owner.is_none_or(|ns| ns == u.ns);
                if is_free || granted.iter().any(|g| g.ns == u.ns) {
                    ingresses.insert(&u.ns);
                }
                continue;
            };
            if !route.listener.is_empty() || route.is_excluded {
                continue;
            }
            let is_joined = claim
                .as_ref()
                .is_some_and(|c| c.schemes.contains(&u.scheme));
            if owner.is_some_and(|ns| ns != route.gateway_ns)
                || !is_joined && ingresses.iter().any(|ns| *ns != u.ns)
            {
                refused.push(u.clone());
                continue;
            }
            let claim = claim.get_or_insert_with(|| Claim {
                gateway_ns: route.gateway_ns.clone(),
                by: u.ns.clone(),
                has_own: false,
                schemes: Vec::new(),
            });
            claim.has_own |= u.ns == route.gateway_ns;
            claim.schemes.push(u.scheme);
            granted.push(u.clone());
        }
        let listener = owner_at(None);
        let claim =
            claim.filter(|c| c.has_own || listener.as_ref().is_none_or(|ns| *ns == c.gateway_ns));
        if claim.is_none() {
            refused.append(&mut granted);
        }
        let owner = claim.as_ref().map(|c| c.gateway_ns.clone()).or(listener);
        for u in uses.clone() {
            match &u.route {
                Some(route) if !route.listener.is_empty() || route.is_excluded => {
                    match !route.is_excluded && owner.as_ref() == Some(&route.gateway_ns) {
                        true => granted.push(u.clone()),
                        false => refused.push(u.clone()),
                    }
                }
                _ => {}
            }
        }
        for u in uses.filter(|u| u.route.is_none()) {
            let is_free = owner.as_ref().is_none_or(|ns| *ns == u.ns)
                || claim.as_ref().is_some_and(|c| c.by == u.ns);
            let has_route = |g: &Use| {
                let route = g.route.as_ref();
                route.is_some_and(|r| !r.is_broken) && g.ns == u.ns && g.scheme == u.scheme
            };
            match is_free || granted.iter().any(has_route) {
                true => granted.push(u.clone()),
                false => refused.push(u.clone()),
            }
        }
        self.granted.extend(granted);
        self.refused.extend(refused);
    }

    /// The narrowest pattern in use for a host, by listeners or by objects that the filter allows.
    fn narrowest(&self, host: &str, filter: impl Fn(&Use) -> bool) -> Option<usize> {
        // A listener with a hostname that serves nothing does not keep the names of its routes.
        let is_idle = |u: &Use| {
            let route = u.route.as_ref();
            route.is_some_and(|r| r.is_broken && !r.listener.is_empty())
        };
        let used = self.granted.iter().filter(|u| filter(u) && !is_idle(u));
        let used = used.map(|u| u.pattern.as_str());
        let listeners = self.listening.iter().map(|l| l.host);
        let patterns = used.chain(listeners.filter(|h| !h.is_empty()));
        patterns.filter(|p| matches(p, host)).map(width).max()
    }

    /// Whether the host belongs to the attacker, whose pattern for it is narrower than all others.
    fn is_of_attacker(&self, host: &str) -> bool {
        let own = self.granted.iter().filter(|u| u.ns == ATTACKER);
        let own = own.filter(|u| matches(&u.pattern, host));
        own.map(|u| width(&u.pattern)).max() > self.narrowest(host, |u| u.ns != ATTACKER)
    }

    /// Whether the attacker names a pattern for the host, at least as narrow as `than`, since before all
    /// others. What is not below a listener hostname belongs to the oldest object that names it.
    fn was_first(&self, host: &str, than: &str) -> bool {
        let patterns = covering_patterns(host).chain([String::new()]);
        let mut patterns = patterns.filter(|p| width(p) >= width(than));
        patterns.any(|pattern| {
            // Each protocol can have another one.
            let is_first = |scheme: &str| {
                let uses = self.granted.iter();
                let uses = uses.filter(|u| u.pattern == pattern && u.scheme == scheme);
                let first = uses.min_by_key(|u| (&u.since, u.route.is_none(), &u.age));
                first.is_some_and(|u| u.ns == ATTACKER)
            };
            // Routes of an older Gateway keep a pattern from a listener.
            let is_route = |u: &Use| u.route.as_ref().is_some_and(|r| r.listener.is_empty());
            let mut uses = self.granted.iter().filter(|u| u.pattern == pattern);
            let is_free = pattern.is_empty()
                || self.listener_over(&pattern, |_| true).is_none()
                || uses.any(is_route);
            SCHEMES.into_iter().any(is_first) && is_free
        })
    }

    /// Whether an older Ingress of the attacker keeps a pattern for the host from newer routes, even if a
    /// listener has it in the end, so that the attacker does not serve it.
    fn blocks_routes(&self, host: &str) -> bool {
        let mut patterns = covering_patterns(host).chain([String::new()]);
        patterns.any(|p| {
            let refused = self.refused.iter();
            let mut routes = refused.filter(|u| u.route.is_some() && u.pattern == p);
            routes.any(|route| {
                let mut uses = self.granted.iter().chain(&self.refused);
                uses.any(|u| {
                    let is_ingress = u.ns == ATTACKER && u.route.is_none() && u.pattern == p;
                    is_ingress && u.since < route.since
                })
            })
        })
    }

    /// Whether the documentation allows that `host` gets another certificate than `was`, a Secret. Whoever
    /// serves the host brings it, and if they have none, the oldest Ingress that has one.
    fn allows_certificate(
        &self,
        out: &Outcome<'_>,
        host: &str,
        was: &str,
        is: Option<&str>,
    ) -> bool {
        // The attacker may be the first to name what is below a wildcard, and gets the right one.
        let listener = self.listener_over(host, |_| true);
        if listener.is_some_and(|l| is.is_some_and(|is| is.starts_with(&format!("{}/", l.ns)))) {
            return true;
        }
        if self.is_of_attacker(host) {
            return true;
        }
        let https = |u: &&Use| u.scheme == "https" && matches(&u.pattern, host);
        let served = self.granted.iter().filter(https);
        let served = served.filter(|u| u.ns != ATTACKER);
        let default = out.cluster.ctrl.default_backend_ingress.as_ref();
        let default = default.and_then(|key| out.cluster.snap.ingresses.get(key));
        let default = default.filter(|ing| {
            let (_, ns, name) = age(&ing.metadata);
            let is_used = !out.has_issue(
                &format!("Ingress {ns}/{name}"),
                "does not fit into --max-namespace-routes",
            );
            is_used && ing.spec.as_ref().unwrap().default_backend.is_some()
        });
        // It serves like a rule for any host.
        let default = default.map(|ing| {
            let mut ing = Ingress::clone(ing);
            ing.spec.as_mut().unwrap().rules = vec![Default::default()];
            ingress_uses(&ing, false)
        });
        let default = default.unwrap_or_default();
        let served = served.chain(default.iter().filter(https));
        let server = served.min_by_key(|u| (usize::MAX - width(&u.pattern), &u.since));
        if self.was_first(host, server.map_or("", |u| &u.pattern)) || self.blocks_routes(host) {
            return true;
        }
        let Some(server) = server else {
            return false;
        };
        let (was_ns, was_name) = was.split_once('/').unwrap();
        let is_used = |key: &ResourceKey| {
            let object = format!("Ingress {}/{}", key.namespace, key.name);
            !out.has_issue(&object, "does not fit into --max-namespace-routes")
        };
        let ingresses = || {
            out.cluster
                .snap
                .ingresses
                .iter()
                .filter(|(key, _)| is_used(key))
        };
        let first_with_tls = |ns: &str, name: Option<&str>| {
            let brings = ingresses().filter(|(key, ing)| {
                let mut tls = ing.spec.as_ref().unwrap().tls.iter();
                key.namespace == ns
                    && tls.any(|t| {
                        let is_for_host = t.hosts.is_empty() || cert_covers(&t.hosts, host);
                        name.is_none() || is_for_host && t.secret_name.as_deref() == name
                    })
            });
            {
                let ages = brings.map(|(_, ing)| age(&ing.metadata));
                match name {
                    // Which of several it is from cannot be told.
                    Some(_) => ages.max(),
                    None => ages.min(),
                }
            }
        };
        // Whoever serves a wildcard keeps the certificates of newer Ingresses from its names.
        let own = self.granted.iter().filter(https);
        let own = own.filter(|u| u.ns == ATTACKER).map(|u| u.since.clone());
        let first = own.chain(first_with_tls(ATTACKER, None)).min();
        // The certificate of a listener with a wildcard is not for deeper names.
        let covers = |name: &str| name.is_empty() || cert_covers(&[name.to_string()], host);
        let is_of_gateway = self.listening.iter().any(|l| {
            let refs = l.listener.tls.iter().flat_map(|tls| &tls.certificate_refs);
            covers(l.host) && l.ns == was_ns && refs.into_iter().any(|r| r.name == was_name)
        });
        let is_own = match &server.route {
            Some(route) => !route.is_broken && route.gateway_ns == was_ns && is_of_gateway,
            // A certificate for other names is not better than that of anyone else.
            None => {
                self.listener_over(host, |_| true).is_none()
                    && ingresses().any(|(key, ing)| {
                        let mut tls = ing.spec.as_ref().unwrap().tls.iter();
                        key.namespace == was_ns
                            && server.ns == was_ns
                            && covers(&server.pattern)
                            && tls.any(|t| {
                                let secret = &out
                                    .cluster
                                    .snap
                                    .secrets
                                    .get(&ResourceKey::new(was_ns, was_name));
                                let names = match t.hosts.is_empty() {
                                    true => secret.unwrap().tls().unwrap().dns_names.clone(),
                                    false => t.hosts.clone(),
                                };
                                t.secret_name.as_deref() == Some(was_name)
                                    && cert_covers(&names, &server.pattern)
                            })
                    })
            }
        };
        // For names below a wildcard, an older Ingress keeps its own.
        let is_older = first.as_ref().is_some_and(|first| *first < server.since);
        let is_protected = is_own && !(is_older && width(&server.pattern) < usize::MAX);
        !is_protected
            && (tls_wildcard(host).is_some_and(|name| self.was_first(&name, ""))
                || first.is_some_and(|first| {
                    first < server.since
                        || !is_of_gateway
                            && first_with_tls(was_ns, Some(was_name)).is_some_and(|was| first < was)
                }))
    }

    /// Whether the documentation allows that the answer to a request becomes another one.
    fn allows(&self, scheme: &str, host: &str, was: Option<&Answer>, is: Option<&Answer>) -> bool {
        let is_granted = |is: &Answer| {
            let mut uses = self.granted.iter();
            uses.any(|u| (&u.object, &u.pattern, u.scheme) == (&is.object, &is.pattern, scheme))
        };
        // The default backend answers for what a route or Ingress without host leaves.
        let own = self.granted.iter();
        let own = own.filter(|u| u.ns == ATTACKER && matches(&u.pattern, host));
        let has_only_the_rest = own.map(|u| width(&u.pattern)).max() == Some(0);
        if has_only_the_rest && was.is_some_and(|was| was.object == "default") {
            return is.is_some_and(is_granted);
        }
        if self.is_of_attacker(host) {
            return true;
        }
        if self.was_first(host, was.map_or("", |was| &was.pattern)) {
            return true;
        }
        let is_own = is.is_some_and(|is| is.object.starts_with(&format!("Ingress {ATTACKER}/")));
        if self.blocks_routes(host) && (!is_own || is.is_some_and(is_granted)) {
            return true;
        }
        // On a pattern that both use, only an addition of the attacker can answer instead.
        let Some(is) = is else {
            return false;
        };
        let is_answer =
            |u: &&Use| u.object == is.object && u.pattern == is.pattern && u.scheme == scheme;
        let Some(by) = self
            .granted
            .iter()
            .find(is_answer)
            .filter(|u| u.ns == ATTACKER)
        else {
            return false;
        };
        let Some(was) = was.filter(|was| was.object != "default") else {
            return true;
        };
        let other = self.granted.iter().find(|u| u.object == was.object);
        let is_older = other.is_none_or(|other| by.age <= other.age);
        let rank = |a: &Answer| (width(&a.pattern), a.path.len(), a.has_method);
        rank(is) > rank(was) || rank(is) == rank(was) && is_older
    }
}

fn ingress_uses(ing: &Ingress, is_over_limit: bool) -> Vec<Use> {
    let (_, ns, name) = age(&ing.metadata);
    let object = format!("Ingress {ns}/{name}");
    let spec = ing.spec.as_ref().unwrap();
    let mut uses = Vec::new();
    for rule in &spec.rules {
        let mut paths: Paths = Vec::new();
        if let Some(http) = &rule.http {
            paths.extend(http.paths.iter().map(|p| (p.path.clone().unwrap(), None)));
        }
        if spec.default_backend.is_some() && rule.host.is_some() {
            paths.push(("/".into(), None));
        }
        if is_over_limit {
            paths.clear();
        }
        for scheme in SCHEMES {
            uses.push(Use {
                object: object.clone(),
                ns: ns.clone(),
                age: age(&ing.metadata),
                since: age(&ing.metadata),
                scheme,
                pattern: rule.host.clone().unwrap_or_default(),
                paths: paths.clone(),
                route: None,
            });
        }
    }
    uses
}

/// Everything granted is served, unless a more specific or older match is, and everything else is
/// reported.
fn check_that_status_tells_the_truth(out: &Outcome<'_>, claims: &Claims<'_>, seed: u64) {
    let is_hidden =
        |a: &Answer, u: &Use, path: &str| a.pattern == u.pattern && a.path.len() >= path.len();
    for u in &claims.granted {
        if u.route.as_ref().is_some_and(|r| r.is_broken) {
            continue;
        }
        let host = match u.pattern.strip_prefix('*') {
            Some(suffix) => format!("only-the-wildcard{suffix}"),
            None if u.pattern.is_empty() => "only-the-rest.net".to_string(),
            None => u.pattern.clone(),
        };
        for (path, method) in &u.paths {
            let method = method.as_deref().unwrap_or("PUT");
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            let answer = out.answer(u.scheme, &host, &method, path);
            assert!(
                answer
                    .as_ref()
                    .is_some_and(|a| a.object == u.object || is_hidden(a, u, path)),
                "seed {seed}: {u:?} is granted, but {answer:?} answers\n{:#?}",
                out.cluster.describe()
            );
        }
    }
    for u in &claims.refused {
        if u.route.as_ref().is_some_and(|r| r.is_broken) {
            continue;
        }
        let name = match u.pattern.is_empty() {
            true => "(any)",
            false => &u.pattern,
        };
        let is_reported = out.has_issue(&u.object, &format!("host {name} "));
        let has_other = |g: &Use| g.object == u.object && g.pattern == u.pattern;
        let is_partly = u.route.is_none() && claims.granted.iter().any(has_other);
        assert!(
            is_reported || is_partly,
            "seed {seed}: {u:?} is refused without telling so\n{:#?}\n{:#?}",
            out.out.issues,
            out.cluster.describe()
        );
    }
}

/// Counts what is compared, and how much of it changes by a documented exception.
#[derive(Debug, Default)]
struct Tally {
    requests: usize,
    excepted_requests: usize,
    certificates: usize,
    excepted_certificates: usize,
}

fn compare(
    before: &Outcome<'_>,
    after: &Outcome<'_>,
    claims: &Claims<'_>,
    tally: &mut Tally,
    seed: u64,
) {
    let certs = [before, after].map(|out| out.certificates());
    for host in PROBED_HOSTS {
        let mut is_served = false;
        for scheme in SCHEMES {
            for (method, path) in probes() {
                let was = before.answer(scheme, host, &method, path);
                let is = after.answer(scheme, host, &method, path);
                is_served |= scheme == "https" && was.is_some();
                tally.requests += 1;
                if was == is {
                    continue;
                }
                tally.excepted_requests += 1;
                assert!(
                    claims.allows(scheme, host, was.as_ref(), is.as_ref()),
                    "seed {seed}: {method} {scheme}://{host}{path}\nwas {was:?}\nis  {is:?}\n{:#?}",
                    after.cluster.describe()
                );
            }
        }
        // A name without any certificate is not worse off with one that others bring.
        let [was, is] = certs.each_ref().map(|certs| certs(host));
        if was.is_none() || !is_served {
            continue;
        }
        tally.certificates += 1;
        if was != is {
            tally.excepted_certificates += 1;
            assert!(
                claims.allows_certificate(after, host, was.as_deref().unwrap(), is.as_deref()),
                "seed {seed}: certificate of {host}\nwas {was:?}\nis  {is:?}\n{:#?}",
                after.cluster.describe()
            );
        }
    }
}

#[test]
fn others_keep_what_they_have() {
    crate::tls::ensure_crypto_provider();
    let mut choices = Choices {
        state: 0,
        secrets: HashMap::new(),
    };
    let mut tally = Tally::default();
    // Those at the end once found a case that the first ones do not.
    let rare = [
        8774, 14504, 21774, 23088, 25178, 56608, 65864, 88774, 107486, 145821, 158810, 627805,
        673907, 1000927, 2131280, 2349804, 3286275, 5169031,
    ];
    for seed in (1..=3000u64).chain(rare) {
        choices.state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let (cluster, attacked) = choices.clusters();
        let (before, after) = (cluster.translate(), attacked.translate());
        let claims = Claims::new(&after);
        check_that_status_tells_the_truth(&after, &claims, seed);
        compare(&before, &after, &claims, &mut tally, seed);
    }
    // An exception that covers too much would hide everything.
    assert!(tally.excepted_requests * 10 < tally.requests, "{tally:?}");
    assert!(
        tally.excepted_certificates * 100 < tally.certificates * 6,
        "{tally:?}"
    );
}

impl Cluster {
    /// The generated objects, for a failed check.
    fn describe(&self) -> Vec<String> {
        let mut out = vec![format!(
            "default backend {:?}, routes {}, gateways in {:?}",
            self.ctrl.default_backend_ingress,
            self.ctrl.max_namespace_routes,
            self.ctrl.gateway_namespaces
        )];
        for (key, gw) in &self.snap.gateways {
            for l in &gw.spec.listeners {
                let host = l.hostname.as_deref().unwrap_or("(any)");
                let allowed = l.allowed_routes.as_ref().unwrap();
                let from = allowed.namespaces.as_ref().unwrap().from.as_deref();
                let cert = l.tls.as_ref().map(|t| t.certificate_refs[0].name.as_str());
                out.push(format!(
                    "{} Gateway {} {} {} {host} from {from:?} {cert:?}",
                    age(&gw.metadata).0,
                    key.namespace,
                    l.name,
                    l.protocol
                ));
            }
        }
        let mut route =
            |kind, meta: &ObjectMeta, parents: &[ParentReference], hosts, rule: Value| {
                let (created, ns, name) = age(meta);
                let parents = parents.iter().map(|p| {
                    let section = p.section_name.as_deref().unwrap_or("*");
                    format!("{}/{section}", p.namespace.as_deref().unwrap())
                });
                let parents: Vec<String> = parents.collect();
                let matches = &rule["matches"];
                let (filter, to) = (&rule["filters"][0]["type"], &rule["backendRefs"][0]["name"]);
                out.push(format!(
                "{created} {kind} {ns}/{name} at {parents:?} {hosts:?} {matches} {filter} to {to}"
            ));
            };
        for r in self.snap.http_routes.values() {
            let rule = json!(r.spec.rules[0]);
            route(
                "HTTPRoute",
                &r.metadata,
                &r.spec.parent_refs,
                &r.spec.hostnames,
                rule,
            );
        }
        for r in self.snap.grpc_routes.values() {
            let rule = json!(r.spec.rules[0]);
            route(
                "GRPCRoute",
                &r.metadata,
                &r.spec.parent_refs,
                &r.spec.hostnames,
                rule,
            );
        }
        for ing in self.snap.ingresses.values() {
            let (created, ns, name) = age(&ing.metadata);
            let spec = ing.spec.as_ref().unwrap();
            let rules = spec.rules.iter().map(|r| {
                let path = r.http.as_ref().map(|h| &h.paths[0]);
                let path = path.map(|p| {
                    let service = &p.backend.service.as_ref().unwrap().name;
                    format!("{} to {service}", p.path.as_deref().unwrap())
                });
                (r.host.as_deref().unwrap_or("(any)"), path)
            });
            let rules: Vec<_> = rules.collect();
            let tls = spec
                .tls
                .iter()
                .map(|t| (&t.hosts, t.secret_name.as_deref()));
            let tls: Vec<_> = tls.collect();
            let default = spec.default_backend.is_some();
            out.push(format!(
                "{created} Ingress {ns}/{name} {rules:?} tls {tls:?} default {default}"
            ));
        }
        for (key, secret) in &self.snap.secrets {
            let names = secret.tls().map(|t| t.dns_names.clone());
            out.push(format!("Secret {}/{} {names:?}", key.namespace, key.name));
        }
        out
    }
}
