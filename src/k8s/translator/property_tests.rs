//! Compares generated clusters with and without the objects of an attacker, who can create and edit
//! anything but Gateways in one namespace.
//!
//! What changes for others must be one of the exceptions in `deploy/k8s/README.md`, see [`Exception`].
//! They are recognized by what the objects say, and not by working out who owns what, as this could be
//! wrong in the same way as the code.

use super::isolation_tests::{
    backend, find_condition, listener, object, rules, time, Cluster, Outcome,
};
use super::*;
use crate::k8s::tls_secret::tests::secret_data;
use crate::k8s::types::{FrontendValidation, GatewayListener, LabelSelector, ObjectMeta};
use serde_json::{json, Value};

const ATTACKER: &str = "evil";
const SCHEMES: [&str; 2] = ["http", "https"];

/// Reproducible choices for generated clusters.
struct Choices {
    state: u64,
    /// By namespace and names, as creating a certificate takes long.
    secrets: HashMap<(String, Vec<&'static str>), Arc<Secret>>,
    /// Certificate authorities by namespace, each with others.
    config_maps: HashMap<&'static str, [Arc<ConfigMap>; 2]>,
}

/// CAs by which clients or backends are verified, one of which does not exist.
const CAS: [&str; 5] = ["ca0", "ca0", "ca1", "ca1", "gone"];
/// Ports that a policy can be for. One has another name, and one does not exist.
const POLICY_PORTS: [&str; 5] = ["", "", "route", "ingress", "gone"];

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
        for (i, config_map) in self.config_maps[ns].iter().enumerate() {
            let key = ResourceKey::new(ns, format!("ca{i}"));
            cluster.snap.config_maps.insert(key, Arc::clone(config_map));
        }
        for i in 0..self.below(6).saturating_sub(3) {
            let target = json!({
                "group": "", "kind": "Service", "name": "app", "sectionName": self.of(&POLICY_PORTS)
            });
            let reference = json!({ "group": "", "kind": "ConfigMap", "name": self.of(&CAS) });
            let (key, policy) = object(json!({
                "metadata": self.meta(ns, format!("p{i}"), ages),
                "spec": {
                    "targetRefs": [target],
                    "validation": { "hostname": "app.internal", "caCertificateRefs": [reference] }
                }
            }));
            cluster.snap.backend_tls_policies.insert(key, policy);
        }
        if self.one_in(2) {
            // For the Gateways of one other namespace, and either all CAs or one.
            let from = json!({
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "namespace": self.of(&NAMESPACES)
            });
            let to =
                json!({ "group": "", "kind": "ConfigMap", "name": self.of(&[None, Some("ca0")]) });
            let (key, grant) = object(json!({
                "metadata": self.meta(ns, "g".into(), ages), "spec": { "from": [from], "to": [to] }
            }));
            cluster.snap.reference_grants.insert(key, grant);
        }
        for (i, names) in [self.some(PATTERNS, 3), self.some(PATTERNS, 2)]
            .iter()
            .enumerate()
        {
            let names = match names.is_empty() {
                true => vec!["self.net"],
                false => names.clone(),
            };
            let ca = &self.config_maps[ns][i];
            let secret = self
                .secrets
                .entry((format!("{ns}{i}"), names.clone()))
                .or_insert_with(|| {
                    // The same CA as in the ConfigMap with this number.
                    let secret = object::<Secret>(json!({ "data": secret_data(&names, 0) })).1;
                    let mut secret = Arc::into_inner(secret).unwrap();
                    secret.ca = std::sync::OnceLock::from(ca.ca().cloned());
                    Arc::new(secret)
                });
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
        if self.one_in(5) {
            meta["annotations"]["axle.io/backend-ca-secret"] =
                json!(self.of(&["s0", "s1", "gone"]));
        }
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
        if !is_grpc {
            // Is left of a rule whose filters cannot be used.
            rule["timeouts"] = json!({ "request": format!("{}s", mark(ns, &name)) });
            if self.one_in(10) {
                rule["filters"] = json!([{ "type": "ExtensionRef" }]);
            }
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
                    // Not all ports lead to Axle.
                    l["port"] = json!(self.of(&[443, 443, 443, 443, 8443, 8443, 8443, 9999]));
                    if self.one_in(4) {
                        l["tls"]["frontendValidation"] = self.validation(ns);
                    }
                }
                l
            })
            .collect();
        let mut frontend = json!({});
        if self.one_in(4) {
            frontend["default"] = json!({ "validation": self.validation(ns) });
        }
        if self.one_in(4) {
            let tls = match self.one_in(3) {
                true => json!({}),
                false => json!({ "validation": self.validation(ns) }),
            };
            frontend["perPort"] = json!([{ "port": self.of(&[443, 8443, 9999]), "tls": tls }]);
        }
        let (key, gw) = object(json!({
            "metadata": self.meta(ns, "gw".into(), ages),
            "spec": {
                "gatewayClassName": "axle", "listeners": listeners, "tls": { "frontend": frontend }
            }
        }));
        cluster.snap.gateways.insert(key, gw);
    }

    /// How clients are verified: mostly by a CA of the same namespace, and never by one of the attacker,
    /// who could change it.
    fn validation(&mut self, ns: &str) -> Value {
        let ns = match self.one_in(4) {
            true => self.of(&["infra", "owner"]),
            false => ns,
        };
        let reference =
            json!({ "group": "", "kind": "ConfigMap", "name": self.of(&CAS), "namespace": ns });
        let mode = match self.one_in(4) {
            true => "AllowInsecureFallback",
            false => "AllowValidOnly",
        };
        json!({ "caCertificateRefs": [reference], "mode": mode })
    }

    /// The same cluster without and with the attacker, whose objects have other ages than the others.
    fn clusters(&mut self, others: (usize, usize), attacker: (usize, usize)) -> (Cluster, Cluster) {
        let mut cluster = Cluster::new().services(&NAMESPACES);
        cluster.ctrl.gateway_https_ports = vec![443, 8443];
        for ns in ["infra", "owner"] {
            self.add_tenant(&mut cluster, ns, others);
            if ns == "infra" || self.one_in(2) {
                self.gateway(&mut cluster, ns, others);
            }
        }
        if self.one_in(4) {
            cluster.ctrl.default_backend_ingress = Some(ResourceKey::new("infra", "i0"));
        }
        if self.one_in(6) {
            cluster.ctrl.max_namespace_routes = 2 + self.below(8);
        }
        let limits_gateways = self.one_in(4);
        if limits_gateways {
            cluster.ctrl.gateway_namespaces = Some(vec!["infra".into(), "owner".into()]);
        }
        let mut attacked = copy(&cluster);
        self.add_tenant(&mut attacked, ATTACKER, attacker);
        if limits_gateways {
            self.gateway(&mut attacked, ATTACKER, attacker);
        }
        let allows_ingress = self.one_in(8);
        // The labels are set by the operator, and the first selector matches nothing.
        let selects = self.one_in(3).then(|| self.of(&["l0", "l1", "l2"]));
        let selectors = [
            Value::Null,
            json!({}),
            json!({ "matchLabels": { "team": "blue" } }),
            json!({ "matchExpressions": [{ "key": "team", "operator": "In", "values": ["blue"] }] }),
            json!({ "matchExpressions": [{ "key": "team", "operator": "NotIn", "values": ["blue"] }] }),
        ];
        let selector: Option<LabelSelector> =
            serde_json::from_value(selectors[self.below(selectors.len())].clone()).unwrap();
        let labels = ["infra", "owner", ATTACKER].map(|ns| (ns, self.one_in(2)));
        for cluster in [&mut cluster, &mut attacked] {
            cluster.ctrl.allow_ingress_on_gateway_hosts = allows_ingress;
            for gw in cluster.snap.gateways.values_mut() {
                let listeners = Arc::make_mut(gw).spec.listeners.iter_mut();
                for l in listeners.filter(|l| Some(l.name.as_str()) == selects) {
                    let allowed = l.allowed_routes.as_mut().unwrap();
                    let namespaces = allowed.namespaces.as_mut().unwrap();
                    namespaces.from = Some("Selector".into());
                    namespaces.selector = selector.clone();
                }
            }
            for (ns, is_blue) in labels {
                let labels = if is_blue {
                    json!({ "team": "blue" })
                } else {
                    json!({})
                };
                let namespace = json!({ "metadata": { "name": ns, "labels": labels } });
                let (key, namespace) = object(namespace);
                cluster.snap.namespaces.insert(key, namespace);
            }
        }
        (cluster, attacked)
    }
}

const NAMESPACES: [&str; 3] = ["infra", "owner", ATTACKER];
const ROUTE_NAMES: [&str; 7] = ["i0", "i1", "i2", "i3", "same", "first", "added"];

/// A number for a route.
fn mark(ns: &str, name: &str) -> usize {
    let index = |all: &[&str], one: &str| all.iter().position(|other| *other == one).unwrap();
    1000 + 10 * index(&NAMESPACES, ns) + index(&ROUTE_NAMES, name)
}

/// The route with a number.
fn marked(mark: usize) -> String {
    let (ns, name) = ((mark - 1000) / 10, (mark - 1000) % 10);
    format!("HTTPRoute {}/{}", NAMESPACES[ns], ROUTE_NAMES[name])
}

fn copy(cluster: &Cluster) -> Cluster {
    Cluster {
        snap: cluster.snap.clone(),
        ctrl: cluster.ctrl.clone(),
        services: cluster.services.clone(),
    }
}

/// What Axle answers a request with.
#[derive(Debug, Clone, PartialEq)]
struct Answer {
    /// Kind, namespace and name, or `default`.
    object: String,
    /// The pattern that matched, which is empty for any host.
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

/// Whether everything that `pattern` matches is also matched by `by`.
fn covers(by: &str, pattern: &str) -> bool {
    let names = |suffix: &str| pattern.ends_with(suffix) && pattern.len() > suffix.len();
    by.is_empty() || by == pattern || by.strip_prefix('*').is_some_and(names)
}

/// The same for the host of an Ingress, whose wildcards only stand for one label.
fn covers_one_label(by: &str, pattern: &str) -> bool {
    let is_one_label = |suffix: &str| {
        let labels = pattern.strip_suffix(suffix);
        labels.is_some_and(|label| !label.contains('.'))
    };
    covers(by, pattern) && (by == pattern || by.strip_prefix('*').is_none_or(is_one_label))
}

fn scope_covers(pattern: &str, scope: &crate::config::HostScope, host: &str) -> bool {
    match scope.is_one_label {
        true => covers_one_label(pattern, host),
        false => covers(pattern, host),
    }
}

/// What both patterns match.
fn common<'a>(a: &'a str, b: &'a str) -> Option<&'a str> {
    match (covers(a, b), covers(b, a)) {
        (true, _) => Some(b),
        (_, true) => Some(a),
        _ => None,
    }
}

/// The object of an endpoint, from what [`Choices::ingress`] and [`Choices::route`] set.
fn origin(ep: &EndpointConfig) -> String {
    let Some(shared) = &ep.shared else {
        return marked(ep.timeout.unwrap().as_secs() as usize);
    };
    match &shared.cors {
        Some(cors) => cors.allow_origins[0].replace("http://", "Ingress "),
        None => shared.request_headers["x-origin"].clone(),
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
        // Only patterns of the same scope answer together, so that of the narrowest one decides.
        let scopes = self.out.config.host_scopes.as_ref().unwrap();
        let scopes = if is_tls { &scopes.https } else { &scopes.http };
        let used = scopes.iter().filter_map(|(p, scope)| {
            let p = p.as_deref()?;
            scope_covers(p, scope, host).then_some((p, scope.id))
        });
        let used: BTreeMap<&str, u32> = used.collect();
        let scope = used.iter().max_by_key(|(p, _)| width(p)).map(|(_, id)| id);
        let patterns = endpoint.hosts.iter().filter(|p| covers(p, host));
        let patterns = patterns.filter(|p| used.get(p.as_str()) == scope);
        let pattern = patterns.max_by_key(|p| width(p));
        Some(Answer {
            object: origin(endpoint),
            pattern: pattern.cloned().unwrap_or_default(),
            path: endpoint.path.clone(),
            has_method: endpoint.method != "ANY",
            status: endpoint.static_status,
        })
    }
}

/// The CA that clients of a hostname are verified with, like [`demand_of`].
fn demanded(out: &Outcome<'_>, host: &str) -> String {
    use crate::net::tls::HostClients;
    let policies = &out.out.client_policies;
    let mut found: Vec<(usize, &HostClients)> = vec![(0, &policies.default)];
    for (pattern, (clients, is_one_label)) in &policies.hosts {
        let is_covered = match is_one_label {
            true => covers_one_label(pattern, host),
            false => covers(pattern, host),
        };
        if is_covered {
            found.push((width(pattern), clients));
        }
    }
    let clients = found.into_iter().max_by_key(|(width, _)| *width).unwrap().1;
    match clients {
        HostClients::Any => String::new(),
        HostClients::Refused => "gone".into(),
        HostClients::Verified(validation) => {
            let mut config_maps = out.cluster.snap.config_maps.iter();
            let known = config_maps.find(|(_, ca)| *ca.ca().unwrap() == validation.roots);
            let ResourceKey { namespace, name } = known.unwrap().0;
            let mode = if validation.is_required {
                ""
            } else {
                " or any"
            };
            format!("{namespace}/{name}{mode}")
        }
    }
}

/// Whether a listener decides about its hostname. One that verifies clients does, whatever it is refused
/// for, but it serves nobody then, and does not take the hostname from one that can be used.
fn has_hostname(out: &Outcome<'_>, gateway_ns: &str, l: &GatewayListener) -> bool {
    let gw = &out.cluster.snap.gateways[&ResourceKey::new(gateway_ns, "gw")];
    let is_known = |l: &GatewayListener| {
        let (status, reason) = out.listener(gateway_ns, &l.name, "Accepted");
        status == "True" || reason == "NoValidCACertificate"
    };
    let reason = out.listener(gateway_ns, &l.name, "Accepted").1;
    if is_known(l) || ["HostnameConflict", "NamespaceNotAllowed"].contains(&reason.as_str()) {
        return is_known(l);
    }
    let holds = |l: &GatewayListener| validation_of(gw, l).is_some();
    let is_limited = |l: &GatewayListener| {
        out.listener(gateway_ns, &l.name, "Accepted").1 == "RouteLimitExceeded"
    };
    let is_same = |other: &&GatewayListener| {
        other.protocol == "HTTPS" && other.hostname == l.hostname && other.name != l.name
    };
    let mut same = gw.spec.listeners.iter().filter(is_same);
    holds(l)
        && !same.any(|other| {
            let is_earlier = other.name < l.name;
            match (is_limited(l), is_limited(other) && holds(other)) {
                // One that a limit leaves no room for keeps its place.
                (true, is_held) => is_earlier && (is_known(other) || is_held),
                (false, is_held) => is_known(other) || is_held || is_earlier && holds(other),
            }
        })
}

/// How the clients of a listener are verified, for the Gateways of [`Choices::gateway`].
fn validation_of<'a>(gw: &'a Gateway, l: &'a GatewayListener) -> Option<&'a FrontendValidation> {
    let tls = l.tls.as_ref()?;
    let frontend = gw.spec.tls.iter().flat_map(|tls| &tls.frontend);
    let of_port = frontend.clone().flat_map(|f| &f.per_port);
    let mut of_port = of_port.filter(|port| port.port == l.port);
    let of_gateway = || match of_port.next() {
        Some(port) => port.tls.validation.as_ref(),
        None => {
            let mut default = frontend.flat_map(|f| &f.default);
            default.next()?.validation.as_ref()
        }
    };
    tls.frontend_validation.as_ref().or_else(of_gateway)
}

/// The CA by which a listener verifies clients, nothing if it accepts all, or `gone` if it can accept
/// nobody.
fn demand_of(out: &Outcome<'_>, gateway_ns: &str, l: &GatewayListener) -> String {
    let snap = &out.cluster.snap;
    let gw = &snap.gateways[&ResourceKey::new(gateway_ns, "gw")];
    let Some(validation) = validation_of(gw, l) else {
        return String::new();
    };
    let ca = &validation.ca_certificate_refs[0];
    let ns = ca.namespace.as_deref().unwrap();
    let grants = snap.reference_grants.values();
    let mut grants = grants.filter(|grant| grant.metadata.namespace.as_deref() == Some(ns));
    let is_granted = grants.any(|grant| {
        let (from, to) = (&grant.spec.from[0], &grant.spec.to[0]);
        from.namespace == gateway_ns && to.name.as_ref().is_none_or(|name| *name == ca.name)
    });
    let is_accepted = out.listener(gateway_ns, &l.name, "Accepted").0 == "True";
    if ca.name == "gone" || ns != gateway_ns && !is_granted || !is_accepted {
        return "gone".into();
    }
    let mode = match validation.mode.as_deref() {
        Some("AllowInsecureFallback") => " or any",
        _ => "",
    };
    format!("{ns}/{}{mode}", ca.name)
}

/// The CA by which the backends of an object are verified, nothing for plain HTTP, or `gone` if they must
/// not be reached. The Service is always `app` of the same namespace, with the port `route`.
fn backend_demand(cluster: &Cluster, object: &str) -> String {
    let (kind, name) = object.split_once(' ').unwrap();
    let (ns, name) = name.split_once('/').unwrap();
    if kind == "Ingress" {
        let ingress = &cluster.snap.ingresses[&ResourceKey::new(ns, name)];
        let annotations = &ingress.metadata.annotations;
        match annotations.get("axle.io/backend-ca-secret") {
            Some(secret) if secret == "gone" => return "gone".into(),
            Some(secret) => return format!("{ns}/ca{}", &secret[1..]),
            None => {}
        }
    }
    let policies = cluster.snap.backend_tls_policies.values();
    let policies = policies.filter(|policy| policy.metadata.namespace.as_deref() == Some(ns));
    let mut policies: Vec<_> = policies
        .map(|policy| {
            let port = policy.spec.target_refs[0].section_name.as_deref();
            let ca = &policy.spec.validation.ca_certificate_refs[0].name;
            (age(&policy.metadata), port.unwrap_or(""), ca)
        })
        .collect();
    policies.sort();
    let oldest = |port: &str| policies.iter().find(|(_, for_port, _)| *for_port == port);
    match oldest("route").or_else(|| oldest("")) {
        Some((.., ca)) if *ca == "gone" => "gone".into(),
        Some((.., ca)) => format!("{ns}/{ca}"),
        // A port that is not there could be this one.
        None if oldest("gone").is_some() => "gone".into(),
        None => String::new(),
    }
}

/// No backend is reached in another way than its namespace demands. Returns how many are verified, and how
/// many are not reached for this.
fn check_that_backends_are_verified(out: &Outcome<'_>, context: &str) -> [usize; 2] {
    let mut counts = [0; 2];
    for endpoint in &out.out.config.endpoints {
        let object = origin(endpoint);
        let demand = backend_demand(out.cluster, &object);
        counts[1] += usize::from(demand == "gone");
        for backend in &endpoint.backends {
            let is_https = backend
                .hosts
                .iter()
                .all(|h| h.url().starts_with("https://"));
            let used = backend.tls.as_ref().map(|tls| {
                let mut config_maps = out.cluster.snap.config_maps.iter();
                let roots = tls.roots.as_ref();
                let known = config_maps.find(|(_, ca)| Some(ca.ca().unwrap()) == roots);
                let ResourceKey { namespace, name } = known.unwrap().0;
                format!("{namespace}/{name}")
            });
            let is_verified = used.is_some();
            let used = used.unwrap_or_default();
            if used != demand || is_https != is_verified {
                panic!(
                    "{context}: {object} is verified by {used:?} instead of {demand:?}\n{:#?}",
                    out.cluster.describe()
                );
            }
            counts[0] += usize::from(is_verified);
        }
    }
    counts
}

/// Whoever is served by a route has met the demands of a listener that takes it.
fn check_that_clients_are_verified(out: &Outcome<'_>, context: &str) -> usize {
    let snap = &out.cluster.snap;
    let routes = snap.http_routes.values();
    let routes = routes.map(|r| ("HTTPRoute", &r.metadata, &r.spec.parent_refs));
    let grpc_routes = snap.grpc_routes.values();
    let grpc_routes = grpc_routes.map(|r| ("GRPCRoute", &r.metadata, &r.spec.parent_refs));
    let routes = routes.chain(grpc_routes).map(|(kind, meta, parents)| {
        let (_, ns, name) = age(meta);
        (format!("{kind} {ns}/{name}"), (ns, parents))
    });
    let routes: HashMap<String, _> = routes.collect();
    let mut verified = 0;
    for host in PROBED_HOSTS {
        for (method, path) in probes() {
            let answer = out.answer("https", host, &method, path);
            let Some(answer) = answer else {
                continue;
            };
            let Some((ns, parents)) = routes.get(&answer.object) else {
                continue;
            };
            // Of the listeners for the host in each namespace, those with the narrowest hostname.
            let mut allowed = BTreeSet::new();
            for parent in *parents {
                let gateway_ns = parent.namespace.as_deref().unwrap();
                let Some(gw) = snap.gateways.get(&ResourceKey::new(gateway_ns, "gw")) else {
                    continue;
                };
                let listeners = gw.spec.listeners.iter().filter(|l| {
                    let hostname = l.hostname.as_deref().unwrap_or("");
                    let has_hostname = || has_hostname(out, gateway_ns, l);
                    l.protocol == "HTTPS" && covers(hostname, host) && has_hostname()
                });
                let hostname = |l: &GatewayListener| width(l.hostname.as_deref().unwrap_or(""));
                let listeners: Vec<&GatewayListener> = listeners.collect();
                let narrowest = listeners.iter().map(|l| hostname(l)).max();
                let deciding = listeners.iter().filter(|l| Some(hostname(l)) == narrowest);
                let deciding = deciding.filter(|l| takes(out.cluster, l, gateway_ns, ns));
                allowed.extend(deciding.map(|l| demand_of(out, gateway_ns, l)));
            }
            let demanded = demanded(out, host);
            if !allowed.contains(&demanded) || demanded == "gone" {
                panic!(
                    "{context}: {method} https://{host}{path} by {answer:?} demands {demanded:?} \
                     instead of {allowed:?}\n{:#?}\n{:#?}",
                    out.out.client_policies,
                    out.cluster.describe()
                );
            }
            verified += usize::from(!demanded.is_empty());
        }
    }
    verified
}

/// The sentences of the documentation that allow an attacker to change something for others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Exception {
    /// Names under a wildcard, or under a missing hostname, of an Ingress or of a route on a listener
    /// without `hostname`.
    NameUnderWildcard,
    /// Longer paths of a host that both use in Ingresses.
    PathBesideIngress,
    /// More specific matches on a listener that takes routes from both namespaces.
    MatchOnSharedListener,
    /// An old object counts as old for hostnames that are added to it later.
    OlderObject,
    /// With `--allow-ingress-on-gateway-hosts`, single paths and certificates of Gateway hostnames, and
    /// whole names below a wildcard.
    AllowedByOperator,
}

type Age = (String, String, String);

fn age(meta: &ObjectMeta) -> Age {
    let (created, ns, name) = sort_meta_key(meta);
    (created.into(), ns.into(), name.into())
}

/// A hostname pattern in an object, whether it is used or not.
struct Named {
    kind: &'static str,
    ns: String,
    age: Age,
    pattern: String,
}

impl Named {
    fn covers(&self, host: &str) -> bool {
        match self.kind {
            "Ingress" => covers_one_label(&self.pattern, host),
            _ => covers(&self.pattern, host),
        }
    }
}

/// All patterns that Ingresses, routes, and Gateways name.
fn named(cluster: &Cluster) -> Vec<Named> {
    let mut named = Vec::new();
    let mut add = |kind, meta: &ObjectMeta, pattern: &str| {
        named.push(Named {
            kind,
            ns: meta.namespace.clone().unwrap(),
            age: age(meta),
            pattern: pattern.to_string(),
        });
    };
    for ing in cluster.snap.ingresses.values() {
        for rule in &ing.spec.as_ref().unwrap().rules {
            add("Ingress", &ing.metadata, rule.host.as_deref().unwrap_or(""));
        }
        for tls in &ing.spec.as_ref().unwrap().tls {
            // Without hosts, it is for all names in the certificate.
            let hosts = tls.hosts.iter().map(String::as_str);
            for host in hosts.chain(tls.hosts.is_empty().then_some("")) {
                add("tls", &ing.metadata, host);
            }
        }
    }
    let routes = cluster.snap.http_routes.values();
    let routes = routes.map(|r| (&r.metadata, &r.spec.hostnames));
    let grpc_routes = cluster.snap.grpc_routes.values();
    let grpc_routes = grpc_routes.map(|r| (&r.metadata, &r.spec.hostnames));
    for (meta, hostnames) in routes.chain(grpc_routes) {
        let hostnames = hostnames.iter().map(String::as_str);
        let is_empty = hostnames.len() == 0;
        for host in hostnames.chain(is_empty.then_some("")) {
            add("route", meta, host);
        }
    }
    for gw in cluster.snap.gateways.values() {
        for l in &gw.spec.listeners {
            add("Gateway", &gw.metadata, l.hostname.as_deref().unwrap_or(""));
        }
    }
    named
}

/// Whether a listener of a Gateway in `gateway_ns` allows routes from `ns`, for the selectors of
/// [`Choices::clusters`].
fn takes(cluster: &Cluster, l: &GatewayListener, gateway_ns: &str, ns: &str) -> bool {
    let allowed = l.allowed_routes.as_ref().unwrap().namespaces.as_ref();
    let allowed = allowed.unwrap();
    let labels = &cluster.snap.namespaces[&ResourceKey::new("", ns)]
        .metadata
        .labels;
    match (allowed.from.as_deref().unwrap(), &allowed.selector) {
        ("All", _) => true,
        ("Same", _) => gateway_ns == ns,
        (_, None) => false,
        (_, Some(selector)) => {
            let is_blue = labels.contains_key("team");
            let operator = selector.match_expressions.first().map(|e| &*e.operator);
            match (operator, selector.match_labels.is_empty()) {
                (Some("In"), _) | (None, false) => is_blue,
                (Some("NotIn"), _) => !is_blue,
                (_, true) => true,
                _ => unreachable!(),
            }
        }
    }
}

/// Whether a Gateway can lose this hostname to one in another namespace: to an older one, or to a route
/// of the namespace of its own Gateway.
fn has_older_owner(cluster: &Cluster, gw: &Gateway, hostname: &str) -> bool {
    let is_older =
        |n: &Named| n.age <= age(&gw.metadata) && gw.metadata.namespace.as_ref() != Some(&n.ns);
    named(cluster).iter().any(|n| {
        let is_owner = match n.kind {
            "Gateway" => !n.pattern.is_empty() && covers(&n.pattern, hostname),
            "route" => n.pattern == hostname,
            _ => false,
        };
        is_owner && is_older(n)
    })
}

/// What the objects of a cluster say about one host.
struct HostFacts {
    /// Width of the most specific listener hostname of others that covers it, and the certificates of
    /// these listeners.
    listeners: Option<(usize, BTreeSet<String>)>,
    /// For a Gateway of others, the most specific listeners for the host include one for all
    /// namespaces.
    is_shared: bool,
    /// A route in the namespace of its own Gateway names a narrower pattern, which it keeps from a newer
    /// listener of another namespace.
    is_of_route: bool,
    /// The narrowest pattern that was in use before the attacker came.
    used: Option<usize>,
    /// The narrowest one that the attacker names.
    attacker: Option<usize>,
    /// Patterns that others use in Ingresses.
    ingress_patterns: Vec<String>,
    /// The attacker has an object for the host that is older than one of the others.
    is_attacker_older: bool,
    /// `--allow-ingress-on-gateway-hosts` is set, and a Gateway of others has the host.
    is_allowed: bool,
}

impl HostFacts {
    fn new(before: &Outcome<'_>, after: &Outcome<'_>, host: &str) -> Self {
        let named: Vec<Named> = named(after.cluster).into_iter().collect();
        let here = || named.iter().filter(|n| n.covers(host));
        let own = |n: &&Named| n.ns == ATTACKER && n.kind != "Gateway";
        let is_other = |n: &&Named| n.ns != ATTACKER;
        let mut widths: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        let mut owners: BTreeMap<usize, &str> = BTreeMap::new();
        let mut is_shared = false;
        for (key, gw) in &before.cluster.snap.gateways {
            let listeners = gw.spec.listeners.iter().filter(|l| {
                let hostname = l.hostname.as_deref().unwrap_or("");
                let reason = before.listener(&key.namespace, &l.name, "Accepted").1;
                let is_free = match reason.as_str() {
                    "HostnameConflict" => has_older_owner(before.cluster, gw, hostname),
                    "RouteLimitExceeded" | "PortUnavailable" => {
                        !has_hostname(before, &key.namespace, l)
                    }
                    _ => false,
                };
                !is_free && covers(hostname, host)
            });
            let listeners: Vec<&GatewayListener> = listeners.collect();
            let hostname = |l: &GatewayListener| width(l.hostname.as_deref().unwrap_or(""));
            let narrowest = listeners.iter().map(|l| hostname(l)).max();
            if let Some(width) = narrowest.filter(|width| *width > 0) {
                let deciding = listeners.iter().filter(|l| hostname(l) == width);
                let refs = deciding
                    .flat_map(|l| &l.tls)
                    .flat_map(|t| &t.certificate_refs);
                let certs = refs.map(|r| format!("{}/{}", key.namespace, r.name));
                widths.entry(width).or_default().extend(certs);
                owners.insert(width, &key.namespace);
            }
            let mut deciding = listeners.iter().filter(|l| Some(hostname(l)) == narrowest);
            is_shared |= deciding.any(|l| takes(after.cluster, l, &key.namespace, ATTACKER));
        }
        let scopes = before.out.config.host_scopes.as_ref().unwrap();
        let used = scopes.http.iter().chain(&scopes.https);
        let used = used.map(|(p, scope)| (p.as_deref().unwrap_or(""), scope));
        let used = used.filter(|(p, scope)| scope_covers(p, scope, host));
        let used = used.map(|(p, _)| width(p));
        let names = |kind: &str| kind == "Ingress" || kind == "route";
        let mut of_gateways = here().filter(is_other).filter(|n| n.kind != "tls");
        let is_of_gateway = of_gateways.any(|n| n.kind != "Ingress");
        let is_of_route = owners.pop_last().is_some_and(|(listener, owner)| {
            let has_hostless = |ns: &str| {
                let mut gateways = named.iter().filter(|n| n.kind == "Gateway");
                gateways.any(|n| n.ns == ns && n.pattern.is_empty())
            };
            let mut routes = here().filter(is_other).filter(|n| n.kind == "route");
            routes.any(|n| width(&n.pattern) > listener && n.ns != owner && has_hostless(&n.ns))
        });
        // The owner of a pattern has it as a whole, even if an Ingress does not serve all of its names.
        let named_here = named.iter().filter(|n| covers(&n.pattern, host));
        let oldest = named_here.filter(own).map(|n| &n.age).min();
        Self {
            is_allowed: after.cluster.ctrl.allow_ingress_on_gateway_hosts && is_of_gateway,
            listeners: widths.pop_last(),
            is_shared,
            is_of_route,
            used: used.max(),
            attacker: here()
                .filter(own)
                .filter(|n| names(n.kind))
                .map(|n| width(&n.pattern))
                .max(),
            ingress_patterns: here()
                .filter(is_other)
                .filter(|n| n.kind == "Ingress")
                .map(|n| n.pattern.clone())
                .collect(),
            // Gateways count for all hosts, as they can make a route or listener appear.
            is_attacker_older: oldest.is_some_and(|oldest| {
                let mut others = named.iter().filter(is_other);
                others.any(|n| (n.covers(host) || n.kind == "Gateway") && *oldest < n.age)
            }),
        }
    }

    /// The host now belongs to the attacker.
    fn is_of_attacker(&self) -> bool {
        // Routes can keep a wildcard from a listener with a wider hostname.
        let is_free = match &self.listeners {
            None => true,
            Some((width, _)) => self.is_shared && self.used > Some(*width),
        };
        is_free && self.attacker > self.used
    }

    /// Why the answer to a request may become another one.
    fn exception(&self, was: Option<&Answer>, is: Option<&Answer>) -> Option<Exception> {
        let own = is.filter(|is| is.object.contains(&format!(" {ATTACKER}/")));
        if self.is_of_attacker() {
            // For any host, the attacker takes only what its paths match.
            let is_all = self.attacker == Some(0) && was.is_some();
            if !is_all || own.is_some() {
                return Some(Exception::NameUnderWildcard);
            }
        }
        let was = was.filter(|was| was.object != "default");
        let is_more_specific = own.is_some_and(|is| {
            let Some(was) = was else {
                return true;
            };
            let rank = |a: &Answer| (width(&a.pattern), a.path.len(), a.has_method);
            rank(is) > rank(was)
        });
        if is_more_specific && self.listeners.is_none() {
            let own = own.filter(|is| is.object.starts_with("Ingress"));
            if own.is_some_and(|is| self.ingress_patterns.contains(&is.pattern)) {
                return Some(Exception::PathBesideIngress);
            }
        }
        if is_more_specific && self.is_shared {
            return Some(Exception::MatchOnSharedListener);
        }
        let is_name = self.attacker > self.used;
        let is_path = is_more_specific && own?.object.starts_with("Ingress");
        if self.is_allowed && (is_name || is_path) {
            return Some(Exception::AllowedByOperator);
        }
        // Nobody gets a hostname of a listener by age.
        let is_of_listener = self.listeners.is_some() && !self.is_of_route;
        let is_allowed = |is: &Answer| self.is_allowed && is.object.starts_with("Ingress");
        let is_taken = own.is_some_and(|is| !is_allowed(is)) && is_of_listener && !self.is_shared;
        (self.is_attacker_older && !is_taken).then_some(Exception::OlderObject)
    }
}

/// How many requests and certificates were compared, and how many changed for which reason.
#[derive(Debug, Default)]
struct Tally {
    requests: usize,
    changed: BTreeMap<Exception, usize>,
    certificates: usize,
    changed_certificates: BTreeMap<Exception, usize>,
    /// Requests whose clients have to present a certificate.
    verified: usize,
    /// Backends that are verified, and those that are not reached as they cannot be.
    backends: [usize; 2],
    /// Requests over HTTPS with the same answer, but for other clients.
    changed_clients: usize,
}

impl Tally {
    /// The share of an exception in percent.
    fn share(&self, exception: Exception) -> f64 {
        let changed = self.changed.get(&exception).copied().unwrap_or(0);
        100.0 * changed as f64 / self.requests as f64
    }

    /// The same for certificates.
    fn certificate_share(&self, exception: Exception) -> f64 {
        let changed = self.changed_certificates.get(&exception);
        100.0 * changed.copied().unwrap_or(0) as f64 / self.certificates as f64
    }

    fn compare(&mut self, before: &Outcome<'_>, after: &Outcome<'_>, context: &str) {
        for out in [before, after] {
            self.verified += check_that_clients_are_verified(out, context);
            let backends = check_that_backends_are_verified(out, context);
            self.backends = std::array::from_fn(|i| self.backends[i] + backends[i]);
        }
        let certs = [before, after].map(|out| out.certificates());
        for host in PROBED_HOSTS {
            let facts = HostFacts::new(before, after, host);
            for scheme in SCHEMES {
                for (method, path) in probes() {
                    let was = before.answer(scheme, host, &method, path);
                    let is = after.answer(scheme, host, &method, path);
                    self.requests += 1;
                    if was == is {
                        let demands = [before, after].map(|out| demanded(out, host));
                        // Plain HTTP has no certificates.
                        if is.is_none() || scheme == "http" || demands[0] == demands[1] {
                            continue;
                        }
                        self.changed_clients += 1;
                        // Only with a name can somebody decide who may be a client.
                        let has_name = facts.is_of_attacker() || facts.is_attacker_older;
                        let is_of_listener = facts.listeners.is_some() && !facts.is_of_route;
                        assert!(
                            has_name && !is_of_listener,
                            "{context}: {host} {demands:?}\n{:#?}",
                            after.cluster.describe()
                        );
                        continue;
                    }
                    let Some(exception) = facts.exception(was.as_ref(), is.as_ref()) else {
                        panic!(
                            "{context}: {method} {scheme}://{host}{path}\nwas {was:?}\nis  {is:?}\n{:#?}",
                            after.cluster.describe()
                        );
                    };
                    *self.changed.entry(exception).or_default() += 1;
                }
            }
            let [was, is] = certs.each_ref().map(|certs| certs(host));
            // One that is not valid for the host is no loss.
            let is_valid = was
                .as_deref()
                .is_some_and(|was| before.cluster.is_valid(was, host));
            if !is_valid {
                continue;
            }
            self.certificates += 1;
            if was != is {
                let was = was.as_deref().unwrap();
                let mut listeners = facts.listeners.iter();
                let is_taken = is
                    .as_deref()
                    .is_some_and(|is| is.starts_with(&format!("{ATTACKER}/")))
                    && !facts.is_of_route
                    && listeners.any(|(_, certs)| certs.contains(was));
                let is_older = facts.is_attacker_older
                    || after.cluster.is_offered_later(was)
                    || after.cluster.has_newer_gateway();
                let exception = match facts.is_of_attacker() {
                    true => Exception::NameUnderWildcard,
                    false if facts.is_allowed => Exception::AllowedByOperator,
                    // Nobody replaces the certificate of a listener by age.
                    false if is_older && !is_taken => Exception::OlderObject,
                    false => panic!(
                        "{context}: certificate of {host}\nwas {was:?}\nis  {is:?}\n{:#?}",
                        after.cluster.describe()
                    ),
                };
                *self.changed_certificates.entry(exception).or_default() += 1;
            }
        }
    }
}

impl Cluster {
    /// Whether an Ingress uses the Secret, and the attacker has an older Ingress with a certificate.
    fn is_offered_later(&self, secret: &str) -> bool {
        let ingresses = self.snap.ingresses.values().filter_map(|ingress| {
            let tls = &ingress.spec.as_ref()?.tls;
            (!tls.is_empty()).then(|| (age(&ingress.metadata), tls))
        });
        let (own, others): (Vec<_>, Vec<_>) =
            ingresses.partition(|((_, ns, _), _)| *ns == ATTACKER);
        let uses = |((_, ns, _), tls): &&(_, &Vec<crate::k8s::types::IngressTls>)| {
            let mut names = tls.iter().flat_map(|t| &t.secret_name);
            names.any(|name| format!("{ns}/{name}") == secret)
        };
        let newest = others.iter().filter(uses).map(|(age, _)| age).max();
        own.iter().any(|(age, _)| Some(age) < newest)
    }

    /// Whether the attacker has an object that is older than a Gateway of others. By taking a hostname
    /// from a route it can make another listener appear, with a certificate for more names.
    fn has_newer_gateway(&self) -> bool {
        let named = named(self);
        let own = named.iter().filter(|n| n.ns == ATTACKER);
        let gateways = named.iter().filter(|n| n.ns != ATTACKER);
        let gateways = gateways.filter(|n| n.kind == "Gateway");
        own.map(|n| &n.age).min() < gateways.map(|n| &n.age).max()
    }

    /// Whether a Secret has a certificate for a host.
    fn is_valid(&self, secret: &str, host: &str) -> bool {
        let (ns, name) = secret.split_once('/').unwrap();
        let secret = &self.snap.secrets[&ResourceKey::new(ns, name)];
        let wildcard = host
            .split_once('.')
            .map(|(_, parent)| format!("*.{parent}"));
        let names = &secret.tls().unwrap().dns_names;
        names
            .iter()
            .any(|n| n == host || Some(n) == wildcard.as_ref())
    }
}

/// A route gets what its hostnames and listeners promise, or tells where not. An Ingress does the same.
fn check_that_status_tells_the_truth(out: &Outcome<'_>, context: &str) {
    let snap = &out.cluster.snap;
    let host_in = |pattern: &str| match pattern.strip_prefix('*') {
        Some(suffix) => format!("only-the-wildcard{suffix}"),
        None if pattern.is_empty() => "only-the-rest.net".to_string(),
        None => pattern.to_string(),
    };
    let name = |pattern: &str| match pattern.is_empty() {
        true => "(any)".to_string(),
        false => pattern.to_string(),
    };
    let fail = |text: String| -> ! {
        panic!(
            "{context}: {text}\n{:#?}\n{:#?}",
            out.out.issues,
            out.cluster.describe()
        )
    };
    let answer = |scheme: &str, pattern: &str, path: &str, method: &str| {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        out.answer(scheme, &host_in(pattern), &method, path)
    };
    let is_served = |answer: &Option<Answer>, object: &str, pattern: &str, path: &str| {
        // An older or more specific one can answer the same request.
        answer.as_ref().is_some_and(|a| {
            a.object == object || a.pattern == pattern && a.path.len() >= path.len()
        })
    };

    let mut routes = Vec::new();
    for r in snap.http_routes.values() {
        let rule = &r.spec.rules[0];
        let path = rule.matches[0]
            .path
            .as_ref()
            .unwrap()
            .value
            .clone()
            .unwrap();
        let method = rule.matches[0].method.clone();
        routes.push((
            "HTTPRoute",
            &r.metadata,
            &r.spec.parent_refs,
            &r.spec.hostnames,
            path,
            method,
        ));
    }
    for r in snap.grpc_routes.values() {
        let matched = r.spec.rules[0]
            .matches
            .first()
            .and_then(|m| m.method.as_ref());
        let path = match matched.map(|m| m.method.as_deref()) {
            None => "/",
            Some(Some("Call")) => GRPC_PATH,
            Some(_) => "/pkg.Svc",
        };
        let (parents, hosts) = (&r.spec.parent_refs, &r.spec.hostnames);
        routes.push((
            "GRPCRoute",
            &r.metadata,
            parents,
            hosts,
            path.into(),
            Some("POST".into()),
        ));
    }
    for (kind, meta, parents, hostnames, path, method) in routes {
        let (_, ns, route) = age(meta);
        let object = format!("{kind} {ns}/{route}");
        let method = method.as_deref().unwrap_or("PUT");
        for parent in parents {
            let gateway_ns = parent.namespace.as_deref().unwrap();
            let Some(gw) = snap.gateways.get(&ResourceKey::new(gateway_ns, "gw")) else {
                continue;
            };
            let path_of_status = format!("{ns}/{}s/{route}", kind.to_lowercase());
            let status = out.status(&path_of_status)["parents"].as_array().unwrap();
            let status = status.iter().find(|p| {
                let r = &p["parentRef"];
                r["namespace"] == gateway_ns && r["sectionName"] == json!(parent.section_name)
            });
            let (accepted, reason) = find_condition(&status.unwrap()["conditions"], "Accepted");
            if reason == "RouteLimitExceeded" {
                let conditions = status.unwrap()["conditions"].as_array().unwrap();
                let accepted = conditions.iter().find(|c| c["type"] == "Accepted");
                let message = accepted.unwrap()["message"].as_str().unwrap();
                let is_named = message.starts_with("Route ") && message.contains(" its namespace");
                assert!(is_named, "{context}: {object} {message}");
            }
            // One that a limit refuses says so, and nothing about single hostnames.
            let is_refused = out.has_issue(&object, "of its namespace");
            if is_refused || ["UnsupportedValue", "RouteLimitExceeded"].contains(&reason.as_str()) {
                continue;
            }
            let usable = |l: &&GatewayListener| {
                let condition = |kind| out.listener(gateway_ns, &l.name, kind).0;
                condition("Accepted") == "True" && condition("ResolvedRefs") == "True"
            };
            let is_named = |l: &&GatewayListener| {
                parent
                    .section_name
                    .as_ref()
                    .is_none_or(|name| *name == l.name)
            };
            let takes = |l: &GatewayListener| takes(out.cluster, l, gateway_ns, &ns);
            let listeners = gw.spec.listeners.iter();
            let any = [String::new()];
            let hostnames = match hostnames.is_empty() {
                true => &any[..],
                false => hostnames,
            };
            let mut is_anywhere = false;
            let accepted_listeners = listeners
                .clone()
                .filter(|l| has_hostname(out, gateway_ns, l));
            for l in accepted_listeners.filter(is_named).filter(|l| !takes(l)) {
                let own = l.hostname.as_deref().unwrap_or("");
                for pattern in hostnames.iter().filter_map(|h| common(own, h)) {
                    let answer = answer(&l.protocol.to_lowercase(), pattern, &path, method);
                    let lost = format!("not used for {} over {}: ", name(pattern), l.protocol);
                    let is_served = is_served(&answer, &object, pattern, &path);
                    if !is_served && !out.has_issue(&object, &lost) {
                        fail(format!("{object} does not tell that it is {lost}"));
                    }
                }
            }
            for l in listeners
                .clone()
                .filter(is_named)
                .filter(usable)
                .filter(|l| takes(l))
            {
                let scheme = l.protocol.to_lowercase();
                let own = l.hostname.as_deref().unwrap_or("");
                for hostname in hostnames {
                    let Some(pattern) = common(own, hostname) else {
                        continue;
                    };
                    let answer = answer(&scheme, pattern, &path, method);
                    is_anywhere |= answer.as_ref().is_some_and(|a| a.object == object);
                    if !is_served(&answer, &object, pattern, &path) {
                        let lost = format!("not used for {} over {}: ", name(pattern), l.protocol);
                        if !out.has_issue(&object, &lost) {
                            fail(format!("{object} does not tell that it is {lost}"));
                        }
                    }
                    // Other listeners can exclude the route from a part of that.
                    for other in listeners.clone() {
                        let is_accepted = has_hostname(out, gateway_ns, other);
                        let host = other.hostname.as_deref().unwrap_or("");
                        let is_narrower = host != own && covers(own, host) && !host.is_empty();
                        let mut same = listeners.clone();
                        let is_taken = same.any(|s| {
                            s.hostname == other.hostname && takes(s) && {
                                has_hostname(out, gateway_ns, s)
                            }
                        });
                        let Some(pattern) = common(host, pattern) else {
                            continue;
                        };
                        let mut narrower = listeners.clone();
                        let is_deciding = !narrower.any(|s| {
                            let host_of = s.hostname.as_deref().unwrap_or("");
                            host_of != host && covers(host, host_of) && covers(host_of, pattern)
                        });
                        if is_accepted && is_narrower && !is_taken && is_deciding {
                            let lost =
                                format!("not used for {pattern} over {}: listener", l.protocol);
                            if !out.has_issue(&object, &lost) {
                                fail(format!("{object} does not tell that it is {lost}"));
                            }
                        }
                    }
                }
            }
            if is_anywhere && parents.len() == 1 && accepted != "True" {
                fail(format!(
                    "{object} is served at {parent:?}, but not accepted"
                ));
            }
        }
    }

    for ing in snap.ingresses.values() {
        let (_, ns, name) = age(&ing.metadata);
        let object = format!("Ingress {ns}/{name}");
        for rule in &ing.spec.as_ref().unwrap().rules {
            let host = rule.host.as_deref().unwrap_or("");
            for path in rule.http.iter().flat_map(|http| &http.paths) {
                let path = path.path.as_deref().unwrap();
                let mut schemes = SCHEMES.into_iter();
                if !schemes.any(|s| is_served(&answer(s, host, path, "PUT"), &object, host, path))
                    && !out.has_issue(&object, "")
                {
                    fail(format!(
                        "{object} does not tell that {host}{path} is not served"
                    ));
                }
            }
        }
    }
}

/// Run a check for many generated clusters. `rare` are seeds that once found a case that the first ones
/// do not.
fn for_seeds(count: u64, rare: &[u64], mut check: impl FnMut(&mut Choices, &str)) {
    crate::tls::ensure_crypto_provider();
    let mut choices = Choices {
        state: 0,
        secrets: HashMap::new(),
        config_maps: NAMESPACES
            .map(|ns| {
                let cas = [0, 1].map(|i| {
                    let name = format!("ca{i}.{ns}");
                    let ca = rcgen::generate_simple_self_signed(vec![name]).unwrap();
                    object(json!({ "data": { "ca.crt": ca.cert.pem() } })).1
                });
                (ns, cas)
            })
            .into(),
    };
    for seed in (1..=count).chain(rare.iter().copied()) {
        choices.state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        check(&mut choices, &format!("seed {seed}"));
    }
}

#[test]
fn what_a_newer_namespace_changes_is_documented() {
    let mut tally = Tally::default();
    for_seeds(
        2500,
        &[
            10395, 12096, 29459, 43074, 51508, 83728, 302412, 428794, 692726, 2253490, 4980, 15527,
            49446,
        ],
        |choices, context| {
            let (cluster, attacked) = choices.clusters((0, 30), (40, 20));
            let (before, after) = (cluster.translate(), attacked.translate());
            check_that_status_tells_the_truth(&before, context);
            check_that_status_tells_the_truth(&after, context);
            tally.compare(&before, &after, context);
        },
    );
    assert!(tally.verified > 2000, "{tally:?}");
    assert!(tally.backends.iter().all(|n| *n > 1000), "{tally:?}");
    // Names under a wildcard for which the default backend goes on to answer.
    assert!(tally.changed_clients < 20, "{tally:?}");
    // An exception that covers too much would hide everything.
    let changed = &tally.changed;
    assert!(!changed.contains_key(&Exception::OlderObject), "{tally:?}");
    assert!(tally.share(Exception::NameUnderWildcard) < 6.5, "{tally:?}");
    assert!(tally.share(Exception::PathBesideIngress) < 1.5, "{tally:?}");
    assert!(
        tally.share(Exception::MatchOnSharedListener) < 2.0,
        "{tally:?}"
    );
    assert!(tally.share(Exception::AllowedByOperator) < 0.5, "{tally:?}");
    let certificates = [Exception::NameUnderWildcard, Exception::AllowedByOperator]
        .map(|exception| tally.certificate_share(exception));
    assert!(certificates[0] < 4.0 && certificates[1] < 1.0, "{tally:?}");
}

#[test]
fn an_older_object_takes_no_hostname_of_a_listener() {
    let mut tally = Tally::default();
    for_seeds(
        1500,
        &[
            232117, 282885, 295422, 638700, 843240, 1077386, 2087303, 2270553,
        ],
        |choices, context| {
            // Few seconds make equal ages likely.
            let ages = choices.of(&[(0, 60), (0, 3)]);
            let (cluster, attacked) = choices.clusters(ages, ages);
            let (before, after) = (cluster.translate(), attacked.translate());
            check_that_status_tells_the_truth(&before, context);
            check_that_status_tells_the_truth(&after, context);
            tally.compare(&before, &after, context);
        },
    );
    assert!(tally.share(Exception::OlderObject) < 1.5, "{tally:?}");
    assert!(tally.changed_clients < 100, "{tally:?}");
    let share = tally.certificate_share(Exception::OlderObject);
    assert!(share < 4.0, "{tally:?}");
}

/// Whoever has a hostname can add paths to it, by an Ingress or a route, whatever others do meanwhile.
#[test]
fn what_an_owner_adds_is_served_as_without_others() {
    let (mut served, mut certificates) = (0, 0);
    for_seeds(2500, &[10019507, 10210212], |choices, context| {
        let (mut cluster, mut attacked) = choices.clusters((5, 25), (35, 20));
        cluster.ctrl.max_namespace_routes = 5000;
        attacked.ctrl.max_namespace_routes = 5000;
        // Everybody can use a hostname over both protocols.
        let is_shared = choices.one_in(2);
        if is_shared {
            let shared = json!([
                listener("l0", "HTTP", "", "All"),
                listener("l1", "HTTPS", "", "All")
            ]);
            for cluster in [&mut cluster, &mut attacked] {
                let key = ResourceKey::new("infra", "gw");
                let gw = Arc::make_mut(cluster.snap.gateways.get_mut(&key).unwrap());
                gw.spec.listeners = serde_json::from_value(shared.clone()).unwrap();
                gw.spec.tls = None;
                for l in &mut gw.spec.listeners {
                    let refs = l.tls.iter_mut().flat_map(|tls| &mut tls.certificate_refs);
                    refs.for_each(|r| r.name = "s0".into());
                }
            }
        }
        let host = choices.of(&["a.x.org", "c.a.x.org", "*.x.org", "*.org"]);
        let one_of_both = |choices: &mut Choices| {
            let section = choices.of(&["l0", "l1"]);
            json!({ "name": "gw", "namespace": "infra", "sectionName": section })
        };
        if is_shared {
            // The attacker names the same one, in both ways.
            let mut route = choices.route(ATTACKER, "same".into(), (35, 20), false);
            route["spec"]["hostnames"] = json!([host]);
            route["spec"]["parentRefs"] = json!([one_of_both(choices)]);
            let mut ingress = choices.ingress(ATTACKER, "same".into(), (35, 20));
            ingress["spec"]["rules"] = rules(&[(host, "/same")]);
            let (key, route) = object(route);
            attacked.snap.http_routes.insert(key, route);
            let (key, ingress) = object(ingress);
            attacked.snap.ingresses.insert(key, ingress);
        }
        let mut objects = Vec::new();
        for (name, path, second) in [("first", "/first", 1), ("added", "/added", 59)] {
            let is_ingress = choices.one_in(2);
            let object = match is_ingress {
                true => {
                    let mut ingress = choices.ingress("owner", name.into(), (second, 1));
                    ingress["spec"]["rules"] = rules(&[(host, path)]);
                    ingress["spec"]["defaultBackend"] = Value::Null;
                    ingress
                }
                false => {
                    let mut route = choices.route("owner", name.into(), (second, 1), false);
                    route["spec"]["hostnames"] = json!([host]);
                    let path = json!({ "type": "PathPrefix", "value": path });
                    route["spec"]["rules"][0]["matches"] = json!([{ "path": path }]);
                    if is_shared {
                        route["spec"]["parentRefs"] = json!([one_of_both(choices)]);
                    }
                    route
                }
            };
            objects.push((is_ingress, object));
        }
        let host = host.replace('*', "only-the-wildcard");
        let add = |cluster: &mut Cluster, (is_ingress, value): &(bool, Value)| match is_ingress {
            true => {
                let (key, ingress) = object(value.clone());
                cluster.snap.ingresses.insert(key, ingress);
            }
            false => {
                let (key, route) = object(value.clone());
                cluster.snap.http_routes.insert(key, route);
            }
        };
        let (first, added) = (&objects[0], &objects[1]);
        add(&mut cluster, first);
        add(&mut attacked, first);
        let answers = |cluster: &Cluster, path: &str| {
            let out = cluster.translate();
            SCHEMES.map(|scheme| out.answer(scheme, &host, &Method::GET, path))
        };
        // Only one that is valid is a loss.
        let certificate = |cluster: &Cluster| {
            let cert = cluster.translate().certificates()(&host);
            cert.filter(|cert| cluster.is_valid(cert, &host))
        };
        let is_of = |answer: &Option<Answer>, name: &str| {
            let name = format!(" owner/{name}");
            answer.as_ref().is_some_and(|a| a.object.ends_with(&name))
        };
        // Only what the owner has already. It can add the other protocol.
        let owned = answers(&attacked, "/first");
        let owned = owned.iter().any(|answer| is_of(answer, "first"));
        add(&mut cluster, added);
        add(&mut attacked, added);
        let serves_https = |(path, name)| is_of(&answers(&cluster, path)[1], name);
        let is_https = [("/first", "first"), ("/added", "added")]
            .into_iter()
            .any(serves_https);
        // Hostnames of a listener belong to nobody else, so the oldest certificate counts.
        let mut gateways = cluster.snap.gateways.values();
        let is_of_listener = gateways.any(|gw| {
            let mut hostnames = gw
                .spec
                .listeners
                .iter()
                .filter_map(|l| l.hostname.as_deref());
            hostnames.any(|hostname| !hostname.is_empty() && covers(hostname, &host))
        });
        let is_protected = owned && !is_of_listener && !cluster.ctrl.allow_ingress_on_gateway_hosts;
        if let Some(cert) = certificate(&cluster).filter(|_| is_protected && is_https) {
            certificates += 1;
            // With a route of others on an HTTPS listener, that of the Gateway comes first.
            let with = certificate(&attacked);
            let is_foreign = |cert: &String| cert.starts_with(&format!("{ATTACKER}/"));
            assert!(
                with.as_ref().is_some_and(|with| !is_foreign(with)),
                "{context}: certificate of {host}\nwas {cert}\nis  {with:?}\n{:#?}",
                attacked.describe()
            );
        }
        for (path, name) in [("/added", "added"), ("/first", "first")] {
            let (without, with) = (answers(&cluster, path), answers(&attacked, path));
            for i in 0..2 {
                if owned && is_of(&without[i], name) {
                    served += 1;
                    assert_eq!(
                        without[i],
                        with[i],
                        "{context}: {}://{host}{path}\n{:#?}",
                        SCHEMES[i],
                        attacked.describe()
                    );
                }
            }
        }
    });
    assert!(
        served > 2000 && certificates > 400,
        "{served}, {certificates}"
    );
}

impl Cluster {
    /// The generated objects, for a failed check.
    fn describe(&self) -> Vec<String> {
        let mut out = vec![format!(
            "default backend {:?}, routes {}, gateways in {:?}, allows Ingress {}",
            self.ctrl.default_backend_ingress,
            self.ctrl.max_namespace_routes,
            self.ctrl.gateway_namespaces,
            self.ctrl.allow_ingress_on_gateway_hosts
        )];
        for (key, gw) in &self.snap.gateways {
            for l in &gw.spec.listeners {
                let host = l.hostname.as_deref().unwrap_or("(any)");
                let allowed = l.allowed_routes.as_ref().unwrap();
                let allowed = allowed.namespaces.as_ref().unwrap();
                let from = (allowed.from.as_deref().unwrap(), json!(allowed.selector));
                let cert = l.tls.as_ref().map(|t| t.certificate_refs[0].name.as_str());
                out.push(format!(
                    "{} Gateway {} {} {} {host} from {} {} {cert:?}",
                    age(&gw.metadata).0,
                    key.namespace,
                    l.name,
                    l.protocol,
                    from.0,
                    from.1
                ));
                let validation = validation_of(gw, l).map(|validation| json!(validation));
                out.push(format!("  port {} with clients {validation:?}", l.port));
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
        for (key, policy) in &self.snap.backend_tls_policies {
            let (created, spec) = (age(&policy.metadata).0, json!(policy.spec));
            out.push(format!(
                "{created} BackendTLSPolicy {}/{} {spec}",
                key.namespace, key.name
            ));
        }
        for (key, grant) in &self.snap.reference_grants {
            out.push(format!(
                "ReferenceGrant {} {}",
                key.namespace,
                json!(grant.spec)
            ));
        }
        for (key, namespace) in &self.snap.namespaces {
            let labels = &namespace.metadata.labels;
            out.push(format!("Namespace {} {labels:?}", key.name));
        }
        for (key, secret) in &self.snap.secrets {
            let names = secret.tls().map(|t| t.dns_names.clone());
            out.push(format!("Secret {}/{} {names:?}", key.namespace, key.name));
        }
        out
    }
}
