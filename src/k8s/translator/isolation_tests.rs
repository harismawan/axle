//! What one namespace can do to another, and to the memory of Axle.

use super::*;
use crate::k8s::tls_secret::tests::secret_data;
use crate::k8s::types::KubeObject;
use crate::proxy::l7::GatewayState;
use serde_json::{json, Value};

/// A cluster with `GatewayClass` and `IngressClass` `axle`, where every Service has one address that
/// identifies it.
pub(super) struct Cluster {
    pub(super) snap: KubeSnapshot,
    pub(super) ctrl: KubeControllerConfig,
    pub(super) services: Vec<String>,
}

pub(super) fn object<T: KubeObject>(value: Value) -> (ResourceKey, Arc<T>) {
    let mut object: T = serde_json::from_value(value).unwrap();
    object.bound();
    (ResourceKey::from_meta(object.meta()), Arc::new(object))
}

impl Cluster {
    pub(super) fn new() -> Self {
        crate::tls::ensure_crypto_provider();
        let mut cluster = Self {
            snap: KubeSnapshot::default(),
            ctrl: KubeControllerConfig {
                publish_address: Some("192.0.2.1".into()),
                ..Default::default()
            },
            services: Vec::new(),
        };
        cluster.ctrl.server.listen = "0.0.0.0:8443".into();
        cluster.ctrl.server.http_listen = Some("0.0.0.0:8080".into());
        let (key, class) = object(json!({
            "metadata": { "name": "axle" },
            "spec": { "controllerName": "axle.io/gateway-controller" }
        }));
        cluster.snap.gateway_classes.insert(key, class);
        let (key, class) = object(json!({
            "metadata": { "name": "axle" },
            "spec": { "controller": "axle.io/ingress-controller" }
        }));
        cluster.snap.ingress_classes.insert(key, class);
        cluster
    }

    /// Services `app` of the given namespaces.
    pub(super) fn services(mut self, namespaces: &[&str]) -> Self {
        for ns in namespaces {
            self.services.push(ns.to_string());
            let (key, service) = object(json!({
                "metadata": { "name": "app", "namespace": ns },
                "spec": {
                    "clusterIP": format!("10.0.0.{}", self.services.len()),
                    "ports": [{ "name": "route", "port": 80 }, { "name": "ingress", "port": 81 }]
                }
            }));
            self.snap.services.insert(key, service);
        }
        self
    }

    pub(super) fn namespace(mut self, name: &str, labels: Value) -> Self {
        let namespace = json!({ "metadata": { "name": name, "labels": labels } });
        let (key, namespace) = object(namespace);
        self.snap.namespaces.insert(key, namespace);
        self
    }

    pub(super) fn secret(mut self, ns: &str, name: &str, hosts: &[&str]) -> Self {
        let (key, secret) = object(json!({
            "metadata": { "name": name, "namespace": ns },
            "type": "kubernetes.io/tls",
            "data": secret_data(hosts, 0)
        }));
        self.snap.secrets.insert(key, secret);
        self
    }

    /// A Gateway `gw` created at the given second.
    pub(super) fn gateway(mut self, ns: &str, age: u32, listeners: Value) -> Self {
        let (key, gw) = object(json!({
            "metadata": { "name": "gw", "namespace": ns, "creationTimestamp": time(age) },
            "spec": { "gatewayClassName": "axle", "listeners": listeners }
        }));
        self.snap.gateways.insert(key, gw);
        self
    }

    /// An HTTPRoute with one prefix path to the Service of its own namespace.
    pub(super) fn route(
        mut self,
        ns: &str,
        name: &str,
        parent: Value,
        hostnames: &[&str],
        path: &str,
    ) -> Self {
        let (key, route) = object(json!({
            "metadata": { "name": name, "namespace": ns, "creationTimestamp": time(50) },
            "spec": {
                "parentRefs": [parent],
                "hostnames": hostnames,
                "rules": [{
                    "matches": [{ "path": { "type": "PathPrefix", "value": path } }],
                    "backendRefs": [{ "name": "app", "port": 80 }]
                }]
            }
        }));
        self.snap.http_routes.insert(key, route);
        self
    }

    pub(super) fn ingress(mut self, ns: &str, name: &str, spec: Value) -> Self {
        let mut spec = spec;
        spec["ingressClassName"] = json!("axle");
        let (key, ingress) = object(json!({
            "metadata": { "name": name, "namespace": ns, "creationTimestamp": time(60) },
            "spec": spec
        }));
        self.snap.ingresses.insert(key, ingress);
        self
    }

    /// Change when the Ingresses and routes with this name were created.
    pub(super) fn created(mut self, ns: &str, name: &str, second: u32) -> Self {
        let key = ResourceKey::new(ns, name);
        let created = Some(time(second));
        if let Some(ingress) = self.snap.ingresses.get_mut(&key) {
            Arc::make_mut(ingress).metadata.creation_timestamp = created.clone();
        }
        if let Some(route) = self.snap.http_routes.get_mut(&key) {
            Arc::make_mut(route).metadata.creation_timestamp = created;
        }
        self
    }

    pub(super) fn translate(&self) -> Outcome<'_> {
        let out = translate_snapshot(&self.snap, &self.ctrl);
        let state = GatewayState::from_config_for_check(&out.config).expect("must compile");
        let statuses = out.status_patches.iter().map(|patch| {
            let mut body: Value = serde_json::from_str(&patch.body).unwrap();
            (patch.status_path.clone(), body["status"].take())
        });
        Outcome {
            cluster: self,
            statuses: statuses.collect(),
            out,
            state,
        }
    }
}

pub(super) fn time(seconds: u32) -> String {
    format!("2026-01-01T00:00:{seconds:02}Z")
}

pub(super) fn backend() -> Value {
    json!({ "service": { "name": "app", "port": { "number": 80 } } })
}

/// Rules with one prefix path each.
pub(super) fn rules(hosts_and_paths: &[(&str, &str)]) -> Value {
    hosts_and_paths
        .iter()
        .map(|(host, path)| {
            let mut rule = json!({
                "http": { "paths": [{ "path": path, "pathType": "Prefix", "backend": backend() }] }
            });
            if !host.is_empty() {
                rule["host"] = json!(host);
            }
            rule
        })
        .collect()
}

pub(super) fn listener(name: &str, protocol: &str, host: &str, from: &str) -> Value {
    let mut listener = json!({
        "name": name,
        "port": if protocol == "HTTPS" { 443 } else { 80 },
        "protocol": protocol,
        "allowedRoutes": { "namespaces": { "from": from } }
    });
    if !host.is_empty() {
        listener["hostname"] = json!(host);
    }
    if protocol == "HTTPS" {
        listener["tls"] = json!({ "certificateRefs": [{ "name": "cert" }] });
    }
    listener
}

pub(super) fn parent(ns: &str) -> Value {
    json!({ "name": "gw", "namespace": ns })
}

pub(super) struct Outcome<'a> {
    pub(super) cluster: &'a Cluster,
    pub(super) out: TranslatedState,
    pub(super) state: GatewayState,
    statuses: HashMap<String, Value>,
}

impl Outcome<'_> {
    /// The namespace whose Service gets a request, or the status Axle answers with.
    pub(super) fn target(&self, scheme: &str, host: &str, path: &str) -> String {
        let is_tls = scheme == "https";
        let method = Method::GET;
        let router = &self.state.router;
        let endpoint = router
            .find_for_protocol(is_tls, Some(host), &method, path)
            .map(|m| m.endpoint)
            .or_else(|| router.default_backend_for(is_tls, Some(host)));
        let Some(endpoint) = endpoint else {
            return "404".into();
        };
        if let Some(status) = endpoint.static_status {
            return status.as_str().to_string();
        }
        let address = &endpoint.backends[0].hosts[0];
        let index = (1..=self.cluster.services.len())
            .find(|i| address.rsplit_once(':').unwrap().0 == format!("http://10.0.0.{i}"))
            .unwrap();
        self.cluster.services[index - 1].clone()
    }

    pub(super) fn has_issue(&self, object: &str, text: &str) -> bool {
        self.out
            .issues
            .iter()
            .any(|i| i.object == object && i.reason.contains(text))
    }

    pub(super) fn status(&self, resource: &str) -> &Value {
        let path = format!("/{resource}/status");
        let mut statuses = self.statuses.iter();
        let status = statuses.find(|(p, _)| p.ends_with(&path));
        status.expect("status patch").1
    }

    /// `(status, reason)` of a listener condition.
    pub(super) fn listener(
        &self,
        gateway_ns: &str,
        name: &str,
        condition: &str,
    ) -> (String, String) {
        let listeners = self.status(&format!("{gateway_ns}/gateways/gw"))["listeners"].as_array();
        let listener = listeners.unwrap().iter().find(|l| l["name"] == name);
        find_condition(&listener.unwrap()["conditions"], condition)
    }

    pub(super) fn route_accepted(&self, ns: &str, name: &str) -> (String, String) {
        let status = self.status(&format!("{ns}/httproutes/{name}"));
        find_condition(&status["parents"][0]["conditions"], "Accepted")
    }

    fn route_message(&self, ns: &str, name: &str) -> &str {
        let status = self.status(&format!("{ns}/httproutes/{name}"));
        let conditions = status["parents"][0]["conditions"].as_array().unwrap();
        let accepted = conditions.iter().find(|c| c["type"] == "Accepted");
        accepted.unwrap()["message"].as_str().unwrap()
    }

    /// The Secret whose certificate a TLS client gets for `host`.
    fn cert(&self, host: &str) -> Option<String> {
        self.certificates()(host)
    }

    /// Like [`Self::cert`], for many hosts.
    pub(super) fn certificates(&self) -> impl Fn(&str) -> Option<String> + '_ {
        let entries: Vec<_> = self
            .out
            .tls_certs
            .iter()
            .map(|c| (c.hosts.as_slice(), c.default, Arc::clone(&c.cert.key)))
            .collect();
        let resolver = crate::tls::SniCertResolver::from_certified_keys(&entries).ok();
        move |host| {
            let key = resolver.as_ref()?.resolve_name(Some(host))?;
            self.cluster
                .snap
                .secrets
                .iter()
                .find(|(_, secret)| secret.tls().is_ok_and(|t| Arc::ptr_eq(&t.key, &key)))
                .map(|(k, _)| format!("{}/{}", k.namespace, k.name))
        }
    }
}

pub(super) fn find_condition(conditions: &Value, kind: &str) -> (String, String) {
    let conditions = conditions.as_array().unwrap();
    let condition = conditions.iter().find(|c| c["type"] == kind).unwrap();
    let text = |field: &str| condition[field].as_str().unwrap().to_string();
    (text("status"), text("reason"))
}

fn accepted() -> (String, String) {
    ("True".into(), "Accepted".into())
}

#[test]
fn an_ingress_cannot_take_paths_or_certificates_of_a_gateway_hostname() {
    let cluster = Cluster::new()
        .services(&["infra", "shop", "evil"])
        .secret("infra", "cert", &["*.example.com"])
        .secret("evil", "own", &["shop.example.com", "new.example.com"])
        .gateway(
            "infra",
            1,
            json!([
                listener("https", "HTTPS", "*.example.com", "All"),
                listener("exact", "HTTPS", "shop.example.com", "All")
            ]),
        )
        .route("shop", "shop", parent("infra"), &["shop.example.com"], "/")
        .ingress(
            "evil",
            "x",
            json!({
                "tls": [{ "hosts": ["shop.example.com"], "secretName": "own" }, { "secretName": "own" }],
                "rules": rules(&[
                    ("shop.example.com", "/login"),
                    ("shop.example.com", "/.well-known/acme-challenge"),
                    ("new.example.com", "/"),
                    ("*.example.com", "/any"),
                    ("*.sub.example.com", "/"),
                    ("example.com", "/"),
                    ("other.org", "/"),
                    ("*.com", "/")
                ])
            }),
        );
    let out = cluster.translate();
    for path in ["/login", "/.well-known/acme-challenge/token"] {
        assert_eq!(out.target("https", "shop.example.com", path), "shop");
        assert_eq!(out.target("http", "shop.example.com", path), "404");
    }
    for host in ["new.example.com", "a.sub.example.com"] {
        assert_eq!(out.target("https", host, "/any"), "404");
        assert_eq!(out.target("http", host, "/any"), "404");
    }
    for host in ["shop.example.com", "new.example.com"] {
        assert_eq!(out.cert(host).as_deref(), Some("infra/cert"), "{host}");
    }
    assert!(out.has_issue(
        "Ingress evil/x",
        "host shop.example.com belongs to Gateway infra/gw"
    ));
    assert!(out.has_issue(
        "Ingress evil/x",
        "certificate for shop.example.com not used"
    ));

    // Its other hosts are not affected.
    assert_eq!(out.target("https", "example.com", "/"), "evil");
    assert_eq!(out.target("http", "other.org", "/"), "evil");
    assert_eq!(out.target("http", "foo.com", "/"), "evil");
    assert_eq!(
        out.status("evil/ingresses/x")["loadBalancer"]["ingress"][0]["ip"],
        "192.0.2.1"
    );
}

/// As if the Ingress with the wildcard did not exist.
#[test]
fn deeper_names_than_the_wildcard_of_an_ingress_go_on_to_wider_patterns_of_others() {
    let wildcard = || {
        let spec = json!({ "rules": rules(&[("*.example.com", "/")]) });
        let listeners = json!([listener("web", "HTTP", "", "All")]);
        Cluster::new()
            .services(&["infra", "team", "other"])
            .gateway("infra", 1, listeners)
            .ingress("team", "i", spec)
            .created("team", "i", 1)
    };
    let targets = |cluster: Cluster| {
        let out = cluster.translate();
        ["a.example.com", "a.b.example.com"].map(|host| out.target("http", host, "/"))
    };
    assert_eq!(targets(wildcard()), ["team", "404"]);
    let without_host = json!({ "rules": rules(&[("", "/")]) });
    let cluster = wildcard().ingress("other", "any", without_host);
    assert_eq!(targets(cluster), ["team", "other"]);
    let cluster = wildcard().route("other", "r", parent("infra"), &["*.com"], "/");
    assert_eq!(targets(cluster), ["team", "other"]);
}

#[test]
fn an_ingress_without_any_usable_rule_publishes_no_address() {
    let out_cluster = Cluster::new()
        .services(&["infra", "evil"])
        .gateway(
            "infra",
            1,
            json!([listener("web", "HTTP", "a.example.com", "Same")]),
        )
        .ingress(
            "evil",
            "x",
            json!({ "rules": rules(&[("a.example.com", "/")]) }),
        );
    let out = out_cluster.translate();
    assert_eq!(
        out.status("evil/ingresses/x")["loadBalancer"]["ingress"],
        json!([])
    );
    assert_eq!(out.target("http", "a.example.com", "/"), "404");
}

#[test]
fn the_operator_can_let_ingresses_use_gateway_hostnames() {
    let mut cluster = Cluster::new()
        .services(&["infra", "team"])
        .secret("infra", "cert", &["*.example.com"])
        .secret("team", "own", &["shop.example.com"])
        .gateway(
            "infra",
            1,
            json!([listener("https", "HTTPS", "*.example.com", "Same")]),
        )
        .route("infra", "all", parent("infra"), &[], "/")
        .ingress(
            "team",
            "x",
            json!({
                "tls": [{ "hosts": ["shop.example.com"], "secretName": "own" }],
                "rules": rules(&[("shop.example.com", "/login")])
            }),
        );
    cluster.ctrl.allow_ingress_on_gateway_hosts = true;
    let out = cluster.translate();
    assert_eq!(out.target("https", "shop.example.com", "/login"), "team");
    assert_eq!(out.target("https", "shop.example.com", "/"), "infra");
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("team/own"));
    assert!(out.out.issues.is_empty());
}

#[test]
fn owners_of_a_gateway_or_route_may_add_an_ingress_on_its_hostname() {
    let solver = |path| json!({ "rules": rules(&[("shop.example.com", path)]) });
    let cluster = Cluster::new()
        .services(&["infra", "shop", "other"])
        .gateway(
            "infra",
            1,
            json!([listener("web", "HTTP", "*.example.com", "All")]),
        )
        .route("infra", "all", parent("infra"), &[], "/")
        .route(
            "shop",
            "shop",
            parent("infra"),
            &["shop.example.com"],
            "/cart",
        )
        .route(
            "other",
            "other",
            parent("infra"),
            &["other.example.com"],
            "/",
        )
        .ingress("infra", "solver", solver("/.well-known/acme-challenge/a"))
        .ingress("shop", "solver", solver("/.well-known/acme-challenge/b"))
        .ingress("other", "solver", solver("/.well-known/acme-challenge/c"));
    let out = cluster.translate();
    let target = |path: &str| out.target("http", "shop.example.com", path);
    assert_eq!(target("/.well-known/acme-challenge/a"), "infra");
    assert_eq!(target("/.well-known/acme-challenge/b"), "shop");
    assert_eq!(target("/.well-known/acme-challenge/c"), "infra");
    // The Ingresses must not hide the routes of the wildcard hostname.
    assert_eq!(target("/cart"), "shop");
    assert_eq!(target("/"), "infra");
}

#[test]
fn a_route_does_not_help_an_ingress_to_choose_the_certificate_or_the_other_protocol() {
    let cluster = Cluster::new()
        .services(&["infra", "team"])
        .secret("infra", "cert", &["*.example.com"])
        .secret("team", "own", &["shop.example.com"])
        .gateway(
            "infra",
            1,
            json!([
                listener("web", "HTTP", "shop.example.com", "All"),
                listener("tls", "HTTPS", "shop.example.com", "Same")
            ]),
        )
        .route("infra", "app", parent("infra"), &[], "/")
        .route("team", "r", parent("infra"), &["shop.example.com"], "/team")
        .ingress(
            "team",
            "i",
            json!({
                "tls": [{ "hosts": ["shop.example.com"], "secretName": "own" }],
                "rules": rules(&[("shop.example.com", "/login")])
            }),
        );
    let out = cluster.translate();
    assert_eq!(out.target("http", "shop.example.com", "/login"), "team");
    assert_eq!(out.target("https", "shop.example.com", "/login"), "infra");
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("infra/cert"));
}

#[test]
fn a_listener_hostname_decides_on_both_protocols_who_may_serve_it() {
    for (plain, wild) in [("HTTP", "HTTPS"), ("HTTPS", "HTTP")] {
        let build = |allowed| {
            Cluster::new()
                .services(&["infra", "team"])
                .secret("infra", "cert", &["*.example.com"])
                .gateway(
                    "infra",
                    1,
                    json!([
                        listener("any", plain, "", "All"),
                        listener("wild", wild, "*.example.com", allowed)
                    ]),
                )
                .route(
                    "infra",
                    "app",
                    json!({ "name": "gw", "sectionName": "wild" }),
                    &[],
                    "/",
                )
                .route(
                    "team",
                    "solver",
                    json!({ "name": "gw", "namespace": "infra", "sectionName": "any" }),
                    &["a.example.com"],
                    "/.well-known/acme-challenge/t",
                )
                .route("team", "all", parent("infra"), &[], "/all")
        };
        let challenge = "/.well-known/acme-challenge/t";
        let (plain, wild) = (plain.to_lowercase(), wild.to_lowercase());

        // Whoever answers a challenge gets a certificate for the name.
        let cluster = build("Same");
        let out = cluster.translate();
        assert_eq!(out.target(&plain, "a.example.com", challenge), "404");
        assert_eq!(out.target(&plain, "a.example.com", "/all"), "404");
        assert_eq!(out.target(&plain, "other.org", "/all"), "team");
        assert_eq!(out.target(&wild, "a.example.com", "/"), "infra");
        assert_eq!(out.route_accepted("team", "solver").0, "False");
        let lost = format!(
            "not used for a.example.com over {}: listener wild of Gateway gw does not allow namespace team",
            plain.to_uppercase()
        );
        assert!(out.has_issue("HTTPRoute team/solver", &lost));

        let cluster = build("All");
        let out = cluster.translate();
        assert_eq!(out.target(&plain, "a.example.com", challenge), "team");
        assert_eq!(out.target(&plain, "b.example.com", "/all"), "team");
        assert_eq!(out.target(&plain, "a.example.com", "/"), "404");
        assert_eq!(out.target(&wild, "a.example.com", "/"), "infra");
        assert_eq!(out.cert("a.example.com").as_deref(), Some("infra/cert"));
    }
}

#[test]
fn a_newer_gateway_does_not_take_the_routes_of_an_older_one() {
    // The route is created at second 50.
    let build = |age| {
        Cluster::new()
            .services(&["a", "b"])
            .secret("a", "cert", &["shop.example.com"])
            .secret("b", "cert", &["*.com", "*.example.com", "shop.example.com"])
            .gateway(
                "a",
                1,
                json!([
                    listener("web", "HTTP", "", "Same"),
                    listener("tls", "HTTPS", "", "Same")
                ]),
            )
            .route("a", "shop", parent("a"), &["shop.example.com"], "/")
            .gateway(
                "b",
                age,
                json!([
                    listener("web", "HTTP", "*.com", "Same"),
                    listener("tls", "HTTPS", "*.com", "Same"),
                    listener("exact", "HTTPS", "shop.example.com", "Same")
                ]),
            )
            .route("b", "all", parent("b"), &[], "/")
    };
    let cluster = build(55);
    let out = cluster.translate();
    for scheme in ["http", "https"] {
        assert_eq!(out.target(scheme, "shop.example.com", "/"), "a");
        assert_eq!(out.target(scheme, "other.example.com", "/"), "b");
    }
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("a/cert"));
    assert_eq!(
        out.listener("b", "exact", "Accepted"),
        ("False".into(), "HostnameConflict".into())
    );

    let cluster = build(40);
    let out = cluster.translate();
    assert_eq!(out.target("http", "shop.example.com", "/"), "b");
    assert_eq!(out.route_accepted("a", "shop").0, "False");
}

#[test]
fn a_wildcard_or_rejected_route_takes_no_hosts_of_an_ingress() {
    let mut cluster = Cluster::new()
        .services(&["infra", "team", "evil"])
        .gateway("infra", 1, json!([listener("web", "HTTP", "", "All")]))
        .route(
            "evil",
            "wild",
            parent("infra"),
            &["*.com", "*.example.com"],
            "/",
        )
        .route("evil", "any", parent("infra"), &[], "/")
        .ingress(
            "team",
            "i",
            json!({ "rules": rules(&[("a.example.com", "/"), ("b.example.com", "/")]) }),
        );
    // One route is not valid, and the other does not fit into the limit.
    let (key, route) = object(json!({
        "metadata": { "name": "invalid", "namespace": "evil", "creationTimestamp": time(1) },
        "spec": {
            "parentRefs": [parent("infra")],
            "hostnames": ["a.example.com"],
            "rules": [{ "matches": [{ "path": { "type": "RegularExpression", "value": "/" } }] }]
        }
    }));
    cluster.snap.http_routes.insert(key, route);
    let matches: Vec<Value> = (0..500)
        .map(|i| json!({ "path": { "type": "Exact", "value": format!("/{i}") } }))
        .collect();
    let (key, route) = object(json!({
        "metadata": { "name": "large", "namespace": "evil", "creationTimestamp": time(1) },
        "spec": {
            "parentRefs": [parent("infra")],
            "hostnames": ["b.example.com"],
            "rules": [{ "matches": matches }]
        }
    }));
    cluster.snap.http_routes.insert(key, route);
    cluster.ctrl.max_namespace_routes = 100;
    let out = cluster.translate();
    assert_eq!(out.route_accepted("evil", "invalid").1, "UnsupportedValue");
    assert_eq!(out.route_accepted("evil", "large").1, "RouteLimitExceeded");
    for host in ["a.example.com", "b.example.com"] {
        assert_eq!(out.target("http", host, "/"), "team");
    }
    assert_eq!(out.target("http", "c.example.com", "/"), "evil");
}

#[test]
fn between_a_route_and_an_ingress_of_other_namespaces_the_older_one_keeps_the_host() {
    // Routes are created at second 50, and Ingresses at 60.
    let cluster = Cluster::new()
        .services(&["infra", "a", "b"])
        .gateway("infra", 1, json!([listener("web", "HTTP", "", "All")]))
        .route("a", "r", parent("infra"), &["shop.example.com"], "/")
        .ingress(
            "b",
            "i",
            json!({ "rules": rules(&[("shop.example.com", "/x")]) }),
        );
    assert_eq!(
        cluster.translate().target("http", "shop.example.com", "/x"),
        "a"
    );

    let mut cluster = cluster;
    let key = ResourceKey::new("b", "i");
    let mut older = (*cluster.snap.ingresses[&key]).clone();
    older.metadata.creation_timestamp = Some(time(40));
    cluster.snap.ingresses.insert(key, older.into());
    let out = cluster.translate();
    assert_eq!(out.target("http", "shop.example.com", "/x"), "b");
    assert_eq!(out.target("http", "shop.example.com", "/"), "404");
    assert_eq!(
        out.route_accepted("a", "r"),
        ("False".into(), "NoMatchingListenerHostname".into())
    );
    // This is no different for a route in the namespace of the Gateway.
    let cluster = cluster.route("infra", "r", parent("infra"), &["shop.example.com"], "/");
    let out = cluster.translate();
    assert_eq!(out.target("http", "shop.example.com", "/x"), "b");
    assert_eq!(out.target("http", "shop.example.com", "/"), "404");
}

#[test]
fn an_ingress_does_not_replace_the_certificate_behind_a_listener_without_hostname() {
    let build = |ingress: Value| {
        Cluster::new()
            .services(&["infra", "evil"])
            .secret("infra", "cert", &["*.example.com"])
            .secret(
                "evil",
                "own",
                &["*.example.com", "shop.example.com", "x.example.com"],
            )
            .gateway("infra", 1, json!([listener("tls", "HTTPS", "", "Same")]))
            .route("infra", "shop", parent("infra"), &["shop.example.com"], "/")
            .ingress("evil", "i", ingress)
    };
    let tls = json!([
        { "hosts": ["*.example.com", "x.example.com"], "secretName": "own" },
        { "secretName": "own" }
    ]);
    let cluster = build(json!({ "tls": tls }));
    let out = cluster.translate();
    for host in ["shop.example.com", "y.example.com"] {
        assert_eq!(out.cert(host).as_deref(), Some("infra/cert"), "{host}");
    }
    // With a route for all hostnames, the Gateway answers for `x.example.com` too.
    let cluster = cluster.route("infra", "all", parent("infra"), &[], "/");
    let out = cluster.translate();
    assert_eq!(out.cert("x.example.com").as_deref(), Some("infra/cert"));
    // Only for hosts that it serves itself, an Ingress brings its certificate.
    let cluster = build(json!({ "tls": tls, "rules": rules(&[("x.example.com", "/")]) })).route(
        "infra",
        "all",
        parent("infra"),
        &[],
        "/",
    );
    let out = cluster.translate();
    assert_eq!(out.target("https", "x.example.com", "/"), "evil");
    assert_eq!(out.cert("x.example.com").as_deref(), Some("evil/own"));
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("infra/cert"));
}

#[test]
fn an_ingress_host_gets_the_certificate_of_its_own_namespace() {
    let tls = |hosts: &[&str]| json!([{ "hosts": hosts, "secretName": "own" }]);
    let cluster = Cluster::new()
        .services(&["a", "b", "c"])
        .secret("a", "own", &["*.example.com"])
        .secret("b", "own", &["shop.example.com"])
        .ingress(
            "a",
            "i",
            json!({ "tls": tls(&["*.example.com"]), "rules": rules(&[("shop.example.com", "/")]) }),
        )
        .ingress(
            "b",
            "i",
            json!({ "tls": tls(&["shop.example.com"]), "rules": rules(&[("shop.example.com", "/b")]) }),
        )
        .ingress("c", "i", json!({ "rules": rules(&[("c.example.com", "/")]) }));
    let out = cluster.translate();
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("a/own"));
    // One certificate for the hosts of several namespaces still works.
    assert_eq!(out.cert("c.example.com").as_deref(), Some("a/own"));
}

#[test]
fn a_newer_path_on_a_host_does_not_change_its_certificate_or_its_other_paths() {
    let tls = |hosts: &[&str], name| json!([{ "hosts": hosts, "secretName": name }]);
    let cluster = Cluster::new()
        .services(&["a", "b", "infra"])
        .secret("infra", "wild", &["*.example.com"])
        .secret("infra", "cert", &["other.org"])
        .secret("b", "own", &["shop.example.com", "x.org"])
        .gateway("infra", 1, json!([listener("tls", "HTTPS", "", "Same")]))
        .ingress(
            "a",
            "hosts",
            json!({ "rules": rules(&[("shop.example.com", "/app"), ("*.example.com", "/"), ("x.org", "/")]) }),
        )
        .ingress(
            "b",
            "path",
            json!({
                "tls": tls(&["shop.example.com", "x.org"], "own"),
                "rules": rules(&[("shop.example.com", "/b"), ("x.org", "/b")])
            }),
        );
    let mut cluster = cluster;
    let (key, wildcard) = object(json!({
        "metadata": { "name": "wild", "namespace": "infra", "creationTimestamp": time(1) },
        "spec": { "ingressClassName": "axle", "tls": tls(&["*.example.com"], "wild") }
    }));
    cluster.snap.ingresses.insert(key, wildcard);
    let out = cluster.translate();
    assert_eq!(out.target("https", "shop.example.com", "/b"), "b");
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("infra/wild"));
    // `a` has none for this one, and that of `b` contains it at least.
    assert_eq!(out.cert("x.org").as_deref(), Some("b/own"));
    assert!(out.has_issue(
        "Ingress b/path",
        "certificate for shop.example.com not used, as an older Ingress in a serves it"
    ));
    // `a` still serves the rest of the host with its wildcard.
    assert_eq!(out.target("https", "shop.example.com", "/"), "a");
}

#[test]
fn a_path_on_a_gateway_hostname_does_not_change_its_certificate() {
    let build = || {
        Cluster::new()
            .services(&["infra", "team"])
            .secret("infra", "wild", &["*.example.com"])
            .secret("other", "cert", &["other.org"])
            .gateway(
                "infra",
                1,
                json!([listener("web", "HTTP", "a.example.com", "All")]),
            )
            .gateway("other", 2, json!([listener("tls", "HTTPS", "", "Same")]))
            .ingress(
                "infra",
                "wild",
                json!({ "tls": [{ "hosts": ["*.example.com"], "secretName": "wild" }] }),
            )
    };
    let cluster = build();
    let cert = cluster.translate().cert("a.example.com");
    assert_eq!(cert.as_deref(), Some("infra/wild"));
    // The route allows the path, as for the HTTP-01 challenges of cert-manager.
    let cluster = build()
        .route("team", "r", parent("infra"), &["a.example.com"], "/")
        .ingress(
            "team",
            "solver",
            json!({ "rules": rules(&[("a.example.com", "/.well-known/acme-challenge/t")]) }),
        );
    assert_eq!(cluster.translate().cert("a.example.com"), cert);
}

#[test]
fn of_several_wildcard_certificates_a_host_keeps_the_oldest() {
    let wildcard = |second: u32, ns: &str| {
        let (key, ingress) = object(json!({
            "metadata": { "name": "wild", "namespace": ns, "creationTimestamp": time(second) },
            "spec": {
                "ingressClassName": "axle",
                "tls": [{ "hosts": ["*.example.com"], "secretName": "wild" }]
            }
        }));
        (key, ingress)
    };
    // The host is from second 60, and both older and newer certificates come after each other.
    for (first, second) in [(20, 30), (61, 62), (30, 62)] {
        let mut cluster = Cluster::new()
            .services(&["app"])
            .secret("a", "wild", &["*.example.com"])
            .secret("b", "wild", &["*.example.com"])
            .ingress(
                "app",
                "i",
                json!({ "rules": rules(&[("shop.example.com", "/")]) }),
            );
        cluster.snap.ingresses.extend([wildcard(first, "a")]);
        let cert = cluster.translate().cert("shop.example.com");
        assert_eq!(cert.as_deref(), Some("a/wild"));
        cluster.snap.ingresses.extend([wildcard(second, "b")]);
        assert_eq!(cluster.translate().cert("shop.example.com"), cert);
    }
}

#[test]
fn for_others_a_certificate_counts_by_the_names_it_contains() {
    let tls = |host| json!({ "tls": [{ "hosts": [host], "secretName": "cert" }] });
    let cluster = Cluster::new()
        .services(&["c"])
        .secret("a", "cert", &["shop.example.com"])
        .secret("b", "cert", &["*.example.com"])
        // The first one is named for the wildcard, but does not contain it.
        .ingress("a", "i", tls("*.example.com"))
        .ingress("b", "i", tls("x.example.com"))
        .ingress(
            "c",
            "i",
            json!({ "rules": rules(&[("shop.example.com", "/"), ("y.example.com", "/")]) }),
        );
    let out = cluster.translate();
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("a/cert"));
    assert_eq!(out.cert("y.example.com").as_deref(), Some("b/cert"));
}

#[test]
fn a_name_that_nothing_uses_does_not_change_who_brings_the_certificate() {
    let mut cluster = Cluster::new()
        .services(&["a", "b"])
        .secret("a", "first", &["other.org", "*.example.com"])
        .secret("a", "cert", &["*.example.com"])
        .gateway(
            "a",
            1,
            json!([
                listener("other", "HTTPS", "other.org", "Same"),
                listener("tls", "HTTPS", "", "Same")
            ]),
        )
        .route("a", "r", parent("a"), &["*.example.com"], "/")
        .gateway("b", 55, json!([listener("web", "HTTP", "*.com", "Same")]));
    let gateway = cluster.snap.gateways.get_mut(&ResourceKey::new("a", "gw"));
    let listener = &mut Arc::make_mut(gateway.unwrap()).spec.listeners[0];
    let refs = &mut listener.tls.as_mut().unwrap().certificate_refs;
    refs[0].name = "first".into();
    let cert = cluster.translate().cert("x.example.com");
    assert_eq!(cert.as_deref(), Some("a/cert"));
    // The host is refused, and requests for it still reach the wildcard of `a`.
    let cluster = cluster.secret("evil", "own", &["x.example.com"]).ingress(
        "evil",
        "i",
        json!({
            "tls": [{ "hosts": ["x.example.com"], "secretName": "own" }],
            "rules": rules(&[("x.example.com", "/")])
        }),
    );
    let out = cluster.translate();
    assert_eq!(out.target("https", "x.example.com", "/"), "a");
    assert_eq!(out.cert("x.example.com"), cert);
}

#[test]
fn a_route_loses_a_hostname_only_where_others_have_it() {
    let named = |host| json!([listener("web", "HTTP", host, "All")]);
    let mut cluster = Cluster::new()
        .services(&["a", "b", "team"])
        .gateway("a", 1, named(""))
        .gateway("b", 2, named("*.example.com"))
        .route(
            "team",
            "r",
            parent("a"),
            &["shop.example.com", "x.org"],
            "/",
        );
    let key = ResourceKey::new("team", "r");
    let mut route = (*cluster.snap.http_routes[&key]).clone();
    let second = serde_json::from_value(parent("b")).unwrap();
    route.spec.parent_refs.push(second);
    cluster.snap.http_routes.insert(key, route.into());
    let out = cluster.translate();
    // The second Gateway serves what the first one cannot.
    assert_eq!(out.target("http", "shop.example.com", "/"), "team");
    assert_eq!(out.target("http", "x.org", "/"), "team");
    let parents = &out.status("team/httproutes/r")["parents"];
    let accepted = find_condition(&parents[0]["conditions"], "Accepted");
    assert_eq!(accepted.0, "True");
    let message = parents[0]["conditions"][0]["message"].as_str().unwrap();
    assert!(
        message
            .ends_with("but not used for shop.example.com over HTTP: it belongs to Gateway b/gw"),
        "{message}"
    );
}

#[test]
fn a_route_does_not_turn_off_https_of_an_ingress_in_its_namespace() {
    let ingress = json!({
        "tls": [{ "hosts": ["shop.example.com"], "secretName": "own" }],
        "rules": rules(&[("shop.example.com", "/")])
    });
    let build = |ns: &str| {
        Cluster::new()
            .services(&["infra", "team", "other"])
            .secret("team", "own", &["shop.example.com"])
            .secret("other", "own", &["shop.example.com"])
            .gateway("infra", 1, json!([listener("web", "HTTP", "", "All")]))
            .route(
                "team",
                "solver",
                parent("infra"),
                &["shop.example.com"],
                "/.well-known/acme-challenge/t",
            )
            .ingress(ns, "app", ingress.clone())
    };
    let cluster = build("team");
    let out = cluster.translate();
    for scheme in ["http", "https"] {
        assert_eq!(out.target(scheme, "shop.example.com", "/"), "team");
    }
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("team/own"));
    // The route still keeps other namespaces out on both.
    let cluster = build("other");
    let out = cluster.translate();
    for scheme in ["http", "https"] {
        assert_eq!(out.target(scheme, "shop.example.com", "/"), "404");
    }
}

#[test]
fn an_owner_of_a_host_can_add_routes_whatever_others_added_before() {
    let acme = "/.well-known/acme-challenge/t";
    let mut cluster = Cluster::new()
        .services(&["infra", "team", "evil"])
        .gateway("infra", 1, json!([listener("web", "HTTP", "", "All")]))
        .ingress(
            "team",
            "app",
            json!({ "rules": rules(&[("shop.example.com", "/app"), ("*.example.com", "/")]) }),
        )
        .created("team", "app", 20)
        .ingress(
            "evil",
            "path",
            json!({ "rules": rules(&[("shop.example.com", "/evil")]) }),
        )
        .created("evil", "path", 30)
        .ingress("infra", "default", json!({ "defaultBackend": backend() }));
    cluster.ctrl.default_backend_ingress = Some(ResourceKey::new("infra", "default"));
    let cluster = cluster
        .route(
            "team",
            "solver",
            parent("infra"),
            &["shop.example.com"],
            acme,
        )
        .route(
            "evil",
            "steal",
            parent("infra"),
            &["shop.example.com"],
            "/x",
        );
    let out = cluster.translate();
    let get = |path: &str| out.target("http", "shop.example.com", path);
    assert_eq!(out.route_accepted("team", "solver"), accepted());
    assert_eq!(get(acme), "team");
    assert_eq!(get("/app"), "team");
    // The host still belongs to the Ingress, with the wildcard of its namespace behind it.
    assert_eq!(get("/"), "team");
    assert_eq!(get("/evil"), "evil");
    assert_eq!(out.route_accepted("evil", "steal").0, "False");
    assert!(out.has_issue(
        "HTTPRoute evil/steal",
        "it belongs to an older Ingress in another namespace"
    ));
    let default = cluster.route("team", "x", parent("infra"), &["x.org"], "/x");
    let default = default.ingress("team", "y", json!({ "rules": rules(&[("x.org", "/y")]) }));
    let default = default.created("team", "y", 40);
    assert_eq!(default.translate().target("http", "x.org", "/"), "infra");
}

#[test]
fn an_owner_by_a_route_can_add_one_for_the_other_protocol() {
    let rule = json!({ "rules": rules(&[("shop.example.com", "/evil")]) });
    let on = |section: &str| json!({ "name": "gw", "namespace": "infra", "sectionName": section });
    let cluster = Cluster::new()
        .services(&["infra", "team", "evil"])
        .secret("infra", "cert", &["*.example.com"])
        .gateway(
            "infra",
            1,
            json!([
                listener("web", "HTTP", "", "All"),
                listener("tls", "HTTPS", "", "All")
            ]),
        )
        .route("team", "app", on("tls"), &["shop.example.com"], "/")
        .created("team", "app", 20)
        .route("evil", "app", on("tls"), &["shop.example.com"], "/x")
        .created("evil", "app", 30)
        .ingress("evil", "i", rule)
        .created("evil", "i", 40);
    let acme = "/.well-known/acme-challenge/t";
    let cluster = cluster.route("team", "solver", on("web"), &["shop.example.com"], acme);
    let out = cluster.translate();
    assert_eq!(out.route_accepted("team", "solver"), accepted());
    assert_eq!(out.target("http", "shop.example.com", acme), "team");
    // A third namespace cannot, as the Ingress is older than its route.
    let cluster = cluster.services(&["other"]);
    let cluster = cluster.route("other", "r", on("web"), &["shop.example.com"], "/y");
    let cluster = cluster
        .created("other", "r", 45)
        .created("team", "solver", 50);
    let out = cluster.translate();
    assert_eq!(out.route_accepted("other", "r").0, "False");
    assert_eq!(out.route_accepted("team", "solver"), accepted());
}

#[test]
fn letting_ingresses_use_gateway_hostnames_does_not_make_routes_older() {
    let mut cluster = Cluster::new()
        .services(&["infra", "team", "evil"])
        .gateway("infra", 1, json!([listener("web", "HTTP", "", "All")]))
        .ingress(
            "team",
            "app",
            json!({ "rules": rules(&[("shop.example.com", "/app")]) }),
        )
        .route("evil", "r", parent("infra"), &["shop.example.com"], "/")
        .created("evil", "r", 70);
    cluster.ctrl.allow_ingress_on_gateway_hosts = true;
    let out = cluster.translate();
    assert_eq!(out.target("http", "shop.example.com", "/app"), "team");
    assert_eq!(out.target("http", "shop.example.com", "/"), "404");
    assert_eq!(out.route_accepted("evil", "r").0, "False");
}

/// As the README warns, a hostname that moves from an Ingress to a route needs a listener for it.
#[test]
fn a_hostname_that_moved_to_a_route_can_go_to_others_with_the_old_ingress() {
    let rule = |path| json!({ "rules": rules(&[("shop.example.com", path)]) });
    let build = |has_listener: bool| {
        let mut listeners = vec![listener("web", "HTTP", "", "All")];
        if has_listener {
            listeners.push(listener("shop", "HTTP", "shop.example.com", "All"));
        }
        Cluster::new()
            .services(&["infra", "team", "evil"])
            .gateway("infra", 1, json!(listeners))
            .ingress("team", "old", rule("/"))
            .created("team", "old", 20)
            .ingress("evil", "i", rule("/evil"))
            .created("evil", "i", 30)
            .route(
                "team",
                "new",
                parent("infra"),
                &["shop.example.com"],
                "/new",
            )
    };
    for has_listener in [false, true] {
        let mut cluster = build(has_listener);
        let get = |cluster: &Cluster, path: &str| {
            let out = cluster.translate();
            out.target("http", "shop.example.com", path)
        };
        assert_eq!(get(&cluster, "/new"), "team");
        assert_eq!(get(&cluster, "/"), "team");
        let old = ResourceKey::new("team", "old");
        cluster.snap.ingresses.remove(&old).unwrap();
        let expected = if has_listener { "team" } else { "404" };
        assert_eq!(get(&cluster, "/new"), expected);
    }
}

#[test]
fn the_namespace_of_a_route_brings_the_certificate_that_the_gateway_lacks() {
    let tls = |name: &str| json!({ "tls": [{ "hosts": [name], "secretName": "cert" }] });
    let build = |gateway_names: &[&str]| {
        Cluster::new()
            .services(&["team"])
            .secret("infra", "cert", gateway_names)
            .secret("team", "cert", &["shop.example.com"])
            .secret("other", "cert", &["*.example.com"])
            .gateway("infra", 1, json!([listener("tls", "HTTPS", "", "All")]))
            .route("team", "app", parent("infra"), &["shop.example.com"], "/")
            // Older than that of the team.
            .ingress("other", "i", tls("*.example.com"))
            .created("other", "i", 2)
            .ingress("team", "i", tls("shop.example.com"))
    };
    let cert = |names: &[&str]| build(names).translate().cert("shop.example.com");
    assert_eq!(cert(&["infra.org"]).as_deref(), Some("team/cert"));
    assert_eq!(cert(&["*.example.com"]).as_deref(), Some("infra/cert"));

    // Also if its route is only for HTTP, whether others add one for HTTPS or not. An Ingress beside the
    // Gateway comes later, as its certificate can be for other names.
    let at = |section: &str| json!({ "name": "gw", "namespace": "infra", "sectionName": section });
    for with_others in [false, true] {
        let listeners = json!([
            listener("web", "HTTP", "", "All"),
            listener("tls", "HTTPS", "", "All")
        ]);
        let mut cluster = build(&["infra.org"])
            .services(&["team", "other"])
            .gateway("infra", 1, listeners)
            .route("team", "app", at("web"), &["shop.example.com"], "/")
            .ingress("infra", "i", tls("shop.example.com"));
        if with_others {
            let host = ["shop.example.com"];
            cluster = cluster
                .route("other", "late", at("tls"), &host, "/late")
                .created("other", "late", 60);
        }
        let cert = cluster.translate().cert("shop.example.com");
        assert_eq!(cert.as_deref(), Some("team/cert"), "{with_others}");
    }
}

#[test]
fn a_certificate_that_contains_the_name_comes_before_an_older_default() {
    let tls = |hosts: &[&str]| json!({ "tls": [{ "hosts": hosts, "secretName": "cert" }] });
    let cluster = Cluster::new()
        .services(&["team"])
        .secret("a", "cert", &["other.org"])
        .secret("certs", "cert", &["*.example.com"])
        .ingress("a", "default", tls(&[]))
        .created("a", "default", 1)
        .ingress(
            "team",
            "app",
            json!({ "rules": rules(&[("shop.example.com", "/")]) }),
        )
        .created("team", "app", 2)
        // Such as one that was deleted and created again by Helm.
        .ingress("certs", "wild", tls(&["*.example.com", "x.org"]))
        .created("certs", "wild", 3);
    let out = cluster.translate();
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("certs/cert"));
    assert_eq!(out.cert("x.org").as_deref(), Some("a/cert"));
    assert!(out.has_issue(
        "Ingress certs/wild",
        "certificate for x.org not used, as it does not contain this name"
    ));
    // The same for the default certificate of a Gateway.
    let cluster = cluster
        .gateway("a", 1, json!([listener("tls", "HTTPS", "", "Same")]))
        .route("a", "r", parent("a"), &["a.example.com", "a.org"], "/");
    let out = cluster.translate();
    assert_eq!(out.cert("a.example.com").as_deref(), Some("certs/cert"));
    assert_eq!(out.cert("a.org").as_deref(), Some("a/cert"));
}

#[test]
fn a_route_tells_why_its_only_listener_does_not_take_it() {
    for (from, cause) in [
        ("Same", "does not allow namespace team"),
        (
            "Selector",
            "takes no routes: allowedRoutes.namespaces has no selector, or one beyond a limit",
        ),
    ] {
        let cluster = Cluster::new()
            .services(&["team"])
            .gateway("infra", 1, json!([listener("web", "HTTP", "*.org", from)]))
            .route("team", "r", parent("infra"), &["x.org", "x.com"], "/");
        let out = cluster.translate();
        let lost = format!("not used for x.org over HTTP: listener web of Gateway gw {cause}");
        assert!(out.has_issue("HTTPRoute team/r", &lost));
        assert_eq!(
            out.route_accepted("team", "r"),
            ("False".into(), "NotAllowedByListeners".into())
        );
        let status = out.status("team/httproutes/r");
        let message = &status["parents"][0]["conditions"][0]["message"];
        let expected = format!("Route did not attach to listener: {lost}");
        assert_eq!(message.as_str(), Some(expected.as_str()));
    }
}

#[test]
fn a_route_tells_which_listeners_exclude_it() {
    let cluster = Cluster::new()
        .services(&["infra", "platform"])
        .secret("infra", "cert", &["*.example.com"])
        .gateway(
            "infra",
            1,
            json!([
                listener("web", "HTTP", "", "All"),
                listener("tls", "HTTPS", "*.example.com", "Same"),
                listener("open", "HTTPS", "open.example.com", "All")
            ]),
        )
        .route(
            "platform",
            "redirect",
            json!({ "name": "gw", "namespace": "infra", "sectionName": "web" }),
            &[],
            "/",
        )
        .route(
            "platform",
            "one",
            json!({ "name": "gw", "namespace": "infra", "sectionName": "web" }),
            &["a.example.com"],
            "/",
        );
    let out = cluster.translate();
    let cause = "listener tls of Gateway gw does not allow namespace platform";
    let lost = format!("not used for *.example.com over HTTP: {cause}");
    assert!(out.has_issue("HTTPRoute platform/redirect", &lost));
    assert_eq!(out.route_accepted("platform", "redirect"), accepted());
    let message = |name: &str| {
        let status = out.status(&format!("platform/httproutes/{name}"));
        let message = &status["parents"][0]["conditions"][0]["message"];
        message.as_str().unwrap().to_string()
    };
    assert_eq!(
        message("redirect"),
        format!("Route accepted by Axle, but {lost}")
    );
    assert_eq!(out.target("http", "a.example.com", "/"), "404");
    assert_eq!(out.target("http", "open.example.com", "/"), "platform");
    assert_eq!(out.target("http", "other.org", "/"), "platform");
    assert_eq!(
        out.route_accepted("platform", "one"),
        ("False".into(), "NotAllowedByListeners".into())
    );
    assert!(message("one").ends_with(cause));
}

#[test]
fn a_route_tells_a_limited_number_of_lost_hostnames() {
    let mut listeners = vec![listener("web", "HTTP", "", "All")];
    listeners.extend((0..40).map(|i| {
        let host = format!("h{i}.example.com");
        listener(&format!("l{i}"), "HTTP", &host, "Same")
    }));
    let mut cluster = Cluster::new()
        .services(&["team"])
        .gateway("infra", 1, json!(listeners))
        .route("team", "r", parent("infra"), &[], "/");
    let route = cluster.snap.http_routes.values_mut().next().unwrap();
    let parents = &mut Arc::make_mut(route).spec.parent_refs;
    parents.push(parents[0].clone());
    let out = cluster.translate();
    assert!((10..=20).contains(&out.out.issues.len()));
    let status = out.status("team/httproutes/r");
    for parent in [0, 1] {
        let condition = &status["parents"][parent]["conditions"][0];
        let message = condition["message"].as_str().unwrap();
        assert_eq!(condition["status"], "True");
        assert!(message.len() < 1300, "{message}");
        assert!(message.ends_with("not used for other hostnames"));
    }
}

/// A Gateway with a listener for all namespaces, and one for `a.example.com` with this selector.
fn selecting(selector: Value) -> Cluster {
    let mut some = listener("some", "HTTP", "a.example.com", "Selector");
    some["allowedRoutes"]["namespaces"]["selector"] = selector;
    let hosts = &["a.example.com", "b.example.com"];
    Cluster::new()
        .services(&["blue", "red", "plain"])
        .namespace(
            "blue",
            json!({ "team": "blue", "env": "prod", "x/y": null }),
        )
        .namespace("red", json!({ "team": "red", "env": "prod" }))
        .namespace("plain", json!({}))
        .gateway(
            "infra",
            1,
            json!([listener("web", "HTTP", "", "All"), some]),
        )
        .route("blue", "r", parent("infra"), hosts, "/blue")
        .route("red", "r", parent("infra"), hosts, "/red")
        .route("plain", "r", parent("infra"), hosts, "/plain")
}

#[test]
fn a_listener_takes_routes_of_the_namespaces_it_selects() {
    let expression = |key: &str, operator: &str, values: &[&str]| json!({ "key": key, "operator": operator, "values": values });
    let one = |expression: Value| json!({ "matchExpressions": [expression] });
    for (selector, expected) in [
        (json!({}), &["blue", "red", "plain"][..]),
        (json!({ "matchLabels": { "team": "blue" } }), &["blue"]),
        (
            json!({ "matchLabels": { "team": "blue", "env": "test" } }),
            &[],
        ),
        (json!({ "matchLabels": { "x/y": "" } }), &["blue"]),
        (json!({ "matchLabels": { "team": null } }), &[]),
        (one(expression("team", "In", &["red", "green"])), &["red"]),
        (
            one(expression("team", "NotIn", &["red"])),
            &["blue", "plain"],
        ),
        (one(expression("team", "Exists", &[])), &["blue", "red"]),
        (one(expression("team", "DoesNotExist", &[])), &["plain"]),
        (
            json!({
                "matchLabels": { "env": "prod" },
                "matchExpressions": [
                    expression("team", "Exists", &[]),
                    expression("team", "NotIn", &["blue"])
                ]
            }),
            &["red"],
        ),
    ] {
        let cluster = selecting(selector.clone());
        let out = cluster.translate();
        assert_eq!(out.listener("infra", "some", "Programmed").0, "True");
        for ns in ["blue", "red", "plain"] {
            let path = format!("/{ns}");
            let is_expected = expected.contains(&ns);
            let target = out.target("http", "a.example.com", &path);
            let context = format!("{ns} with {selector}");
            assert_eq!(target, if is_expected { ns } else { "404" }, "{context}");
            assert_eq!(out.target("http", "b.example.com", &path), ns, "{context}");
            let lost = "not used for a.example.com over HTTP: listener some of Gateway gw does \
                        not allow namespace";
            let object = format!("HTTPRoute {ns}/r");
            assert_eq!(out.has_issue(&object, lost), !is_expected, "{context}");
        }
    }
}

#[test]
fn a_listener_that_cannot_select_namespaces_takes_no_routes_and_says_so() {
    let labels: serde_json::Map<String, Value> =
        (0..1001).map(|i| (format!("l{i}"), json!(""))).collect();
    let expression = |operator: &str, values: Value| json!({ "matchExpressions": [{ "key": "team", "operator": operator, "values": values }] });
    let mut unreadable = selecting(json!({}));
    unreadable.snap.unreadable.insert("namespaces");
    let mut unknown = selecting(json!({}));
    let namespaces = unknown.snap.gateways.values_mut().next().unwrap();
    let listener = &mut Arc::make_mut(namespaces).spec.listeners[1];
    let allowed = listener.allowed_routes.as_mut().unwrap();
    allowed.namespaces.as_mut().unwrap().from = Some("Others".into());
    for (cluster, reason) in [
        (selecting(Value::Null), "has no selector"),
        (
            selecting(expression("in", json!(["blue"]))),
            "invalid operator",
        ),
        (selecting(expression("In", json!([]))), "invalid operator"),
        (
            selecting(expression("Exists", json!(["blue"]))),
            "or values",
        ),
        (unreadable, "no permission"),
        (unknown, r#"from "Others" is not supported"#),
    ] {
        let cluster = cluster.ingress(
            "red",
            "i",
            json!({ "rules": rules(&[("a.example.com", "/")]) }),
        );
        let out = cluster.translate();
        assert!(
            out.has_issue("Gateway infra/gw listener some", reason),
            "{reason}"
        );
        // It keeps its hostname.
        assert_eq!(out.listener("infra", "some", "Accepted"), accepted());
        assert_eq!(out.listener("infra", "some", "Programmed").0, "False");
        assert_eq!(out.target("http", "a.example.com", "/blue"), "404");
        assert_eq!(out.target("http", "b.example.com", "/blue"), "blue");
        let lost = "over HTTP: listener some of Gateway gw takes no routes";
        assert!(out.has_issue("HTTPRoute blue/r", lost), "{reason}");
    }

    // Labels that are not kept could be what excludes a namespace.
    let absent = expression("DoesNotExist", json!([]));
    let cluster = selecting(absent).namespace("plain", Value::Object(labels));
    let out = cluster.translate();
    assert_eq!(out.target("http", "a.example.com", "/plain"), "404");
    // The same for one that is not known yet.
    let mut cluster = selecting(json!({}));
    let red = ResourceKey::new("", "red");
    cluster.snap.namespaces.remove(&red);
    let out = cluster.translate();
    assert_eq!(out.target("http", "a.example.com", "/red"), "404");
    assert_eq!(out.target("http", "a.example.com", "/blue"), "blue");
}

#[test]
fn a_route_for_http_does_not_change_the_certificate_of_an_ingress() {
    let build = || {
        Cluster::new()
            .services(&["infra", "team"])
            .secret("infra", "cert", &["other.org"])
            .secret("certs", "wild", &["*.example.com"])
            .gateway(
                "infra",
                1,
                json!([
                    listener("web", "HTTP", "", "All"),
                    listener("tls", "HTTPS", "", "Same")
                ]),
            )
            .ingress(
                "certs",
                "wild",
                json!({ "tls": [{ "hosts": ["*.example.com"], "secretName": "wild" }] }),
            )
            .created("certs", "wild", 2)
            .ingress(
                "team",
                "app",
                json!({ "rules": rules(&[("shop.example.com", "/")]) }),
            )
    };
    let acme = "/.well-known/acme-challenge/t";
    // The route is there before the Ingress, and after it.
    for second in [50, 70] {
        let cluster = build()
            .route(
                "team",
                "solver",
                parent("infra"),
                &["shop.example.com"],
                acme,
            )
            .created("team", "solver", second);
        let out = cluster.translate();
        assert_eq!(out.target("http", "shop.example.com", acme), "team");
        assert_eq!(out.target("https", "shop.example.com", "/"), "team");
        assert_eq!(
            out.cert("shop.example.com").as_deref(),
            Some("certs/wild"),
            "{second}"
        );
        // One of its own still comes first.
        let own = cluster
            .secret("team", "own", &["shop.example.com"])
            .ingress(
                "team",
                "app",
                json!({
                    "tls": [{ "hosts": ["shop.example.com"], "secretName": "own" }],
                    "rules": rules(&[("shop.example.com", "/")])
                }),
            );
        let cert = own.translate().cert("shop.example.com");
        assert_eq!(cert.as_deref(), Some("team/own"), "{second}");
    }
}

#[test]
fn a_default_backend_counts_as_the_last_path_of_its_ingress() {
    let with_default =
        json!({ "defaultBackend": backend(), "rules": rules(&[("h.example.com", "/api")]) });
    let cluster = Cluster::new()
        .services(&["a", "b"])
        .ingress("a", "i", with_default)
        .ingress(
            "b",
            "i",
            json!({ "rules": rules(&[("h.example.com", "/"), ("h.example.com", "/b")]) }),
        );
    let out = cluster.translate();
    assert_eq!(out.target("http", "h.example.com", "/"), "a");
    assert_eq!(out.target("http", "h.example.com", "/b"), "b");
    assert!(out.has_issue("Ingress b/i", "path / is already served"));
}

#[test]
fn a_route_without_hostnames_leaves_other_hosts_to_the_global_default_backend() {
    let mut cluster = Cluster::new()
        .services(&["infra", "team"])
        .gateway(
            "infra",
            1,
            json!([
                listener("any", "HTTP", "", "All"),
                listener("web", "HTTP", "gw.example.com", "All")
            ]),
        )
        .route("team", "any", parent("infra"), &[], "/team")
        .ingress("infra", "default", json!({ "defaultBackend": backend() }));
    cluster.ctrl.default_backend_ingress = Some(ResourceKey::new("infra", "default"));
    let out = cluster.translate();
    assert_eq!(out.target("http", "unknown.org", "/team"), "team");
    assert_eq!(out.target("http", "unknown.org", "/"), "infra");
    assert_eq!(out.target("http", "gw.example.com", "/"), "404");
}

#[test]
fn a_listener_without_a_usable_certificate_keeps_its_hosts_and_serves_nothing() {
    let cluster = Cluster::new()
        .services(&["infra", "evil"])
        .gateway("infra", 1, json!([listener("tls", "HTTPS", "", "Same")]))
        .route("infra", "shop", parent("infra"), &["shop.example.com"], "/")
        .ingress(
            "evil",
            "i",
            json!({ "rules": rules(&[("shop.example.com", "/")]) }),
        );
    let out = cluster.translate();
    for scheme in ["http", "https"] {
        assert_eq!(out.target(scheme, "shop.example.com", "/"), "404");
    }
    assert!(out.has_issue("Ingress evil/i", "belongs to Gateway infra/gw"));
    assert_eq!(out.route_accepted("infra", "shop").0, "False");
}

#[test]
fn of_identical_matches_the_oldest_wins_whatever_the_kind() {
    let grpc = |age| {
        let (key, route) = object(json!({
            "metadata": { "name": "r", "namespace": "a", "creationTimestamp": time(age) },
            "spec": {
                "parentRefs": [parent("infra")],
                "rules": [{ "backendRefs": [{ "name": "app", "port": 80 }] }]
            }
        }));
        let mut cluster = Cluster::new()
            .services(&["infra", "a", "b"])
            .gateway(
                "infra",
                1,
                json!([listener("web", "HTTP", "h.example.com", "All")]),
            )
            .route("b", "r", parent("infra"), &[], "/");
        cluster.snap.grpc_routes.insert(key, route);
        let key = ResourceKey::new("b", "r");
        let mut route = (*cluster.snap.http_routes[&key]).clone();
        route.spec.rules[0].matches[0].method = Some("POST".into());
        cluster.snap.http_routes.insert(key, route.into());
        cluster
    };
    for (age, winner) in [(40, "a"), (55, "b")] {
        let cluster = grpc(age);
        let out = cluster.translate();
        let router = &out.state.router;
        let found = router.find_for_protocol(false, Some("h.example.com"), &Method::POST, "/x");
        let index = out.cluster.services.iter().position(|s| s == winner);
        let address = format!("http://10.0.0.{}:80", index.unwrap() + 1);
        assert_eq!(found.unwrap().endpoint.backends[0].hosts[0], address);
    }

    // The path of an older Ingress is not lost to a route on the same listener either.
    let cluster = Cluster::new()
        .services(&["infra", "evil"])
        .gateway(
            "infra",
            1,
            json!([listener("web", "HTTP", "h.example.com", "All")]),
        )
        .ingress(
            "infra",
            "i",
            json!({ "rules": rules(&[("h.example.com", "/")]) }),
        )
        .route("evil", "r", parent("infra"), &[], "/");
    let mut cluster = cluster;
    let key = ResourceKey::new("infra", "i");
    let mut older = (*cluster.snap.ingresses[&key]).clone();
    older.metadata.creation_timestamp = Some(time(40));
    cluster.snap.ingresses.insert(key, older.into());
    let out = cluster.translate();
    assert_eq!(out.target("http", "h.example.com", "/"), "infra");
}

#[test]
fn hosts_of_an_ingress_beyond_the_limit_do_not_reach_others() {
    let mut cluster = Cluster::new()
        .services(&["a", "b"])
        .ingress(
            "a",
            "1",
            json!({ "rules": rules(&[("one.example.com", "/one")]) }),
        )
        .ingress(
            "a",
            "2",
            json!({
                "defaultBackend": backend(),
                "rules": rules(&[("two.example.com", "/x"), ("two.example.com", "/y")])
            }),
        )
        .ingress(
            "b",
            "wild",
            json!({ "rules": rules(&[("*.example.com", "/")]) }),
        )
        .ingress("b", "default", json!({ "defaultBackend": backend() }));
    // Beyond the limit too, but the host is that of `a`.
    cluster = cluster.ingress(
        "c",
        "late",
        json!({ "defaultBackend": backend(), "rules": rules(&[("one.example.com", "/c"); 2]) }),
    );
    cluster.ctrl.default_backend_ingress = Some(ResourceKey::new("b", "default"));
    cluster.ctrl.max_namespace_routes = 3;
    let out = cluster.translate();
    assert!(out.has_issue("Ingress a/2", "--max-namespace-routes"));
    assert_eq!(out.target("http", "one.example.com", "/one"), "a");
    assert_eq!(out.target("http", "one.example.com", "/"), "b");
    assert_eq!(out.target("http", "two.example.com", "/x"), "404");
    assert_eq!(out.target("http", "three.example.com", "/"), "b");
}

#[test]
fn gateways_can_be_limited_to_namespaces() {
    let mut cluster = Cluster::new()
        .services(&["infra", "team"])
        .gateway(
            "team",
            1,
            json!([listener("web", "HTTP", "a.example.com", "Same")]),
        )
        .route("team", "r", parent("team"), &[], "/team")
        .gateway(
            "infra",
            2,
            json!([listener("web", "HTTP", "*.example.com", "Same")]),
        )
        .route("infra", "r", parent("infra"), &[], "/");
    cluster.ctrl.gateway_namespaces = Some(vec!["infra".into()]);
    let out = cluster.translate();
    assert_eq!(out.target("http", "a.example.com", "/team"), "infra");
    let refused = ("False".to_string(), "NamespaceNotAllowed".to_string());
    let status = out.status("team/gateways/gw");
    assert_eq!(find_condition(&status["conditions"], "Accepted"), refused);
    assert_eq!(out.listener("team", "web", "Accepted"), refused);
    assert_eq!(out.route_accepted("team", "r").0, "False");
}

#[test]
fn a_listener_with_one_unsupported_kind_serves_the_others() {
    let kinds = |kinds: &[&str]| {
        let mut l = listener("web", "HTTP", "a.example.com", "Same");
        let kinds: Vec<Value> = kinds.iter().map(|k| json!({ "kind": k })).collect();
        l["allowedRoutes"]["kinds"] = json!(kinds);
        json!([l])
    };
    let build = |k: &[&str]| {
        Cluster::new()
            .services(&["infra"])
            .gateway("infra", 1, kinds(k))
            .route("infra", "r", parent("infra"), &[], "/")
    };
    let cluster = build(&["HTTPRoute", "TCPRoute"]);
    let out = cluster.translate();
    let refs = ("False".to_string(), "InvalidRouteKinds".to_string());
    assert_eq!(out.listener("infra", "web", "ResolvedRefs"), refs);
    assert_eq!(out.listener("infra", "web", "Programmed").0, "True");
    assert_eq!(out.target("http", "a.example.com", "/"), "infra");
    let cluster = build(&["TCPRoute"]);
    let out = cluster.translate();
    assert_eq!(out.listener("infra", "web", "ResolvedRefs"), refs);
    assert_eq!(out.listener("infra", "web", "Programmed").0, "False");
}

#[test]
fn hosts_without_paths_and_certificate_names_count_against_the_limit() {
    let hosts: Vec<Value> = (0..90)
        .map(|i| json!({ "host": format!("h{i}.example.com") }))
        .collect();
    let mut cluster = Cluster::new()
        .services(&["a"])
        .ingress("a", "1", json!({ "rules": hosts }))
        .ingress(
            "a",
            "2",
            json!({ "rules": rules(&vec![("x.example.com", "/"); 11]) }),
        );
    cluster.ctrl.max_namespace_routes = 100;
    let out = cluster.translate();
    assert!(!out.has_issue("Ingress a/1", ""));
    assert!(out.has_issue("Ingress a/2", "--max-namespace-routes"));
    let scopes = out.out.config.host_scopes.as_ref().unwrap();
    // The host of the second one gets a 404 rather than what others have for a wildcard.
    assert_eq!(scopes.http.len(), 91);
    // Its address stays, as only the limit is in the way.
    let status = out.status("a/ingresses/2");
    assert_eq!(status["loadBalancer"]["ingress"][0]["ip"], "192.0.2.1");

    let names: Vec<String> = (0..160).map(|i| format!("n{i}.example.com")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    for tls in [
        json!([{ "secretName": "cert" }]),
        json!([{ "secretName": "cert", "hosts": names }]),
    ] {
        let mut cluster =
            Cluster::new()
                .secret("a", "cert", &names)
                .ingress("a", "i", json!({ "tls": tls }));
        cluster.ctrl.max_namespace_routes = 10;
        assert!(cluster.translate().out.issues.is_empty());
        cluster.ctrl.max_namespace_routes = 9;
        assert!(cluster.translate().out.tls_certs.is_empty());
    }

    let mut cluster = Cluster::new().services(&["a"]).gateway(
        "a",
        1,
        json!([listener("web", "HTTP", "", "Same")]),
    );
    let hostnames: Vec<String> = (0..60).map(|i| format!("h{i}.example.com")).collect();
    let (key, route) = object(json!({
        "metadata": { "name": "empty", "namespace": "a" },
        "spec": { "parentRefs": [parent("a")], "hostnames": hostnames }
    }));
    cluster.snap.http_routes.insert(key, route);
    cluster.ctrl.max_namespace_routes = 61;
    assert_eq!(cluster.translate().route_accepted("a", "empty"), accepted());
    cluster.ctrl.max_namespace_routes = 60;
    let out = cluster.translate();
    assert_eq!(out.route_accepted("a", "empty").1, "RouteLimitExceeded");
}

#[test]
fn a_listener_without_hostname_reserves_only_what_its_routes_use() {
    let cluster = Cluster::new()
        .services(&["infra", "shop", "team"])
        .secret("infra", "cert", &["shop.example.com"])
        .secret("team", "own", &["shop.example.com", "blog.example.com"])
        .gateway(
            "infra",
            1,
            json!([
                listener("web", "HTTP", "", "All"),
                listener("tls", "HTTPS", "", "All")
            ]),
        )
        .route("shop", "shop", parent("infra"), &["shop.example.com"], "/cart")
        .ingress(
            "team",
            "blog",
            json!({
                "tls": [{ "secretName": "own" }],
                "rules": rules(&[("blog.example.com", "/"), ("shop.example.com", "/login"), ("", "/")])
            }),
        );
    let out = cluster.translate();
    for scheme in ["http", "https"] {
        assert_eq!(out.target(scheme, "blog.example.com", "/"), "team");
        assert_eq!(out.target(scheme, "shop.example.com", "/cart"), "shop");
        assert_eq!(out.target(scheme, "shop.example.com", "/login"), "404");
        assert_eq!(out.target(scheme, "unknown.org", "/"), "team");
    }
    assert_eq!(out.cert("blog.example.com").as_deref(), Some("team/own"));
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("infra/cert"));

    // A route without hostnames reserves requests for hostnames that nothing else uses.
    let cluster = cluster.route("infra", "any", parent("infra"), &[], "/app");
    let out = cluster.translate();
    assert_eq!(out.target("http", "unknown.org", "/app"), "infra");
    assert_eq!(out.target("http", "unknown.org", "/"), "404");
    assert_eq!(out.target("http", "blog.example.com", "/"), "team");
    assert_eq!(out.target("http", "blog.example.com", "/app"), "team");
    assert!(out.has_issue(
        "Ingress team/blog",
        "host (any) belongs to Gateway infra/gw"
    ));
}

#[test]
fn a_gateway_that_appears_later_takes_over_its_hostname() {
    let cluster = Cluster::new()
        .services(&["infra", "team"])
        .ingress(
            "team",
            "x",
            json!({ "rules": rules(&[("a.example.com", "/")]) }),
        )
        .created("team", "x", 1);
    assert_eq!(
        cluster.translate().target("http", "a.example.com", "/"),
        "team"
    );
    let cluster = cluster
        .gateway(
            "infra",
            59,
            json!([listener("web", "HTTP", "a.example.com", "Same")]),
        )
        .route("infra", "r", parent("infra"), &[], "/");
    assert_eq!(
        cluster.translate().target("http", "a.example.com", "/"),
        "infra"
    );
}

#[test]
fn the_oldest_gateway_keeps_its_hostname_from_other_namespaces() {
    let web = |host| json!([listener("web", "HTTP", host, "Same")]);
    let cluster = Cluster::new()
        .services(&["a", "b", "c"])
        .gateway("a", 1, web("*.example.com"))
        .route("a", "r", parent("a"), &[], "/")
        .gateway("b", 2, web("shop.example.com"))
        .route("b", "r", parent("b"), &[], "/login")
        .gateway("c", 3, web("*.com"))
        .route("c", "r", parent("c"), &[], "/");
    let out = cluster.translate();
    assert_eq!(out.target("http", "shop.example.com", "/login"), "a");
    let conflict = ("False".to_string(), "HostnameConflict".to_string());
    assert_eq!(out.listener("b", "web", "Accepted"), conflict);
    assert_eq!(out.listener("b", "web", "Conflicted").0, "True");
    assert_eq!(out.listener("b", "web", "Programmed").0, "False");
    assert_eq!(
        out.route_accepted("b", "r"),
        ("False".into(), "NoMatchingListenerHostname".into())
    );
    // A wider hostname is fine, but does not include the narrower one.
    assert_eq!(out.listener("c", "web", "Accepted"), accepted());
    assert_eq!(out.target("http", "foo.com", "/"), "c");
    assert_eq!(out.target("http", "x.example.com", "/"), "a");
}

#[test]
fn a_certificate_does_not_replace_that_of_an_older_gateway() {
    let cluster = Cluster::new()
        .secret("a", "cert", &["*.example.com"])
        .secret("b", "cert", &["shop.example.com", "b.org"])
        .gateway(
            "a",
            1,
            json!([listener("tls", "HTTPS", "*.example.com", "Same")]),
        )
        .gateway("b", 2, json!([listener("tls", "HTTPS", "", "Same")]));
    let out = cluster.translate();
    assert_eq!(out.cert("shop.example.com").as_deref(), Some("a/cert"));
    assert_eq!(out.cert("b.org").as_deref(), Some("b/cert"));
}

#[test]
fn gateways_without_listener_hostnames_share_hostnames_by_age() {
    let web = || json!([listener("web", "HTTP", "", "Same")]);
    let cluster = Cluster::new()
        .services(&["a", "b"])
        .gateway("a", 2, web())
        .route("a", "shop", parent("a"), &["shop.example.com"], "/cart")
        .route("a", "wild", parent("a"), &["*.a.org"], "/")
        .gateway("b", 1, web())
        .route(
            "b",
            "blog",
            parent("b"),
            &["blog.example.com", "x.a.org"],
            "/",
        )
        .route("b", "any", parent("b"), &[], "/")
        .route("b", "shop", parent("b"), &["shop.example.com"], "/");
    let out = cluster.translate();
    assert_eq!(out.target("http", "blog.example.com", "/"), "b");
    assert_eq!(out.target("http", "x.a.org", "/"), "b");
    assert_eq!(out.target("http", "y.a.org", "/"), "a");
    // Of two routes with the same age, the first by name has it.
    assert_eq!(out.target("http", "shop.example.com", "/cart"), "a");
    assert_eq!(out.target("http", "shop.example.com", "/"), "404");
    assert_eq!(
        out.route_accepted("b", "shop"),
        ("False".into(), "NoMatchingListenerHostname".into())
    );
    assert_eq!(out.route_accepted("a", "wild"), accepted());
}

#[test]
fn a_route_reaches_only_the_most_specific_listener() {
    let cluster = Cluster::new()
        .services(&["infra", "evil", "any"])
        .secret("infra", "cert", &["*.example.com"])
        .gateway(
            "infra",
            1,
            json!([
                listener("any", "HTTP", "", "All"),
                listener("wild", "HTTP", "*.example.com", "All"),
                listener("admin", "HTTP", "admin.example.com", "Same"),
                listener("wild-tls", "HTTPS", "*.example.com", "All")
            ]),
        )
        .route(
            "infra",
            "admin",
            parent("infra"),
            &["admin.example.com"],
            "/app",
        )
        .route(
            "evil",
            "steal",
            parent("infra"),
            &["admin.example.com"],
            "/login",
        )
        .route("evil", "wild", parent("infra"), &["*.example.com"], "/")
        .route("any", "any", parent("infra"), &[], "/any");
    let out = cluster.translate();
    let admin = |scheme: &str, path: &str| out.target(scheme, "admin.example.com", path);
    assert_eq!(admin("http", "/app"), "infra");
    assert_eq!(admin("http", "/login"), "404");
    assert_eq!(admin("http", "/any"), "404");
    // Over HTTPS the wildcard listener answers in its place, but only with the routes it allows.
    assert_eq!(admin("https", "/app"), "infra");
    assert_eq!(admin("https", "/login"), "404");
    assert_eq!(admin("https", "/other"), "404");

    assert_eq!(out.target("http", "b.example.com", "/"), "evil");
    // A listener without hostname serves no names of others, but all the rest.
    assert_eq!(out.target("http", "unknown.org", "/any"), "any");
    assert_eq!(out.target("http", "unknown.org", "/"), "404");

    let attached = |name: &str| {
        let listeners = &out.status("infra/gateways/gw")["listeners"];
        let listener = listeners
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"] == name);
        listener.unwrap()["attachedRoutes"].as_u64().unwrap()
    };
    assert_eq!(attached("admin"), 1);
    assert_eq!(attached("wild"), 2);
}

#[test]
fn routes_without_hostnames_answer_for_every_listener_they_attach_to() {
    let cluster = Cluster::new()
        .services(&["infra"])
        .gateway(
            "infra",
            1,
            json!([
                listener("any", "HTTP", "", "Same"),
                listener("wild", "HTTP", "*.example.com", "Same"),
                listener("empty", "HTTP", "none.example.com", "All")
            ]),
        )
        .route("infra", "all", parent("infra"), &[], "/")
        .route(
            "infra",
            "one",
            json!({ "name": "gw", "sectionName": "wild" }),
            &["a.example.com"],
            "/a",
        );
    let mut cluster = cluster;
    // Keep `all` off the third listener, which then has no routes.
    let mut all = (*cluster.snap.http_routes[&ResourceKey::new("infra", "all")]).clone();
    let section = |name: &str| ParentReference {
        name: "gw".into(),
        section_name: Some(name.into()),
        ..Default::default()
    };
    all.spec.parent_refs = vec![section("any"), section("wild")];
    cluster
        .snap
        .http_routes
        .insert(ResourceKey::new("infra", "all"), all.into());
    let out = cluster.translate();
    assert_eq!(out.target("http", "other.org", "/"), "infra");
    assert_eq!(out.target("http", "a.example.com", "/b"), "infra");
    assert_eq!(out.target("http", "none.example.com", "/"), "404");
    assert_eq!(out.target("https", "a.example.com", "/"), "404");
}

#[test]
fn redirect_route_on_a_plain_listener_still_covers_https_hostnames() {
    let cluster = Cluster::new()
        .services(&["infra", "redirect"])
        .secret("infra", "cert", &["shop.example.com"])
        .gateway(
            "infra",
            1,
            json!([
                listener("web", "HTTP", "", "All"),
                listener("tls", "HTTPS", "shop.example.com", "All")
            ]),
        )
        .route(
            "infra",
            "app",
            json!({ "name": "gw", "sectionName": "tls" }),
            &[],
            "/",
        )
        .route(
            "redirect",
            "all",
            json!({ "name": "gw", "namespace": "infra", "sectionName": "web" }),
            &[],
            "/",
        );
    let out = cluster.translate();
    assert_eq!(out.target("https", "shop.example.com", "/"), "infra");
    assert_eq!(out.target("http", "shop.example.com", "/"), "redirect");
}

#[test]
fn listeners_on_ports_that_nothing_serves_are_not_programmed() {
    let at = |name: &str, protocol: &str, port: u16| {
        let mut l = listener(name, protocol, &format!("{name}.example.com"), "Same");
        l["port"] = json!(port);
        l
    };
    let mut cluster = Cluster::new()
        .services(&["infra"])
        .secret("infra", "cert", &["*.example.com"])
        .gateway(
            "infra",
            1,
            json!([
                at("public", "HTTP", 80),
                at("internal", "HTTP", 8081),
                at("alias", "HTTP", 8080),
                at("tls", "HTTPS", 8443)
            ]),
        )
        .route(
            "infra",
            "r",
            json!({ "name": "gw", "sectionName": "internal" }),
            &[],
            "/",
        );
    let out = cluster.translate();
    let unavailable = ("False".to_string(), "PortUnavailable".to_string());
    assert_eq!(out.listener("infra", "public", "Accepted"), accepted());
    assert_eq!(out.listener("infra", "internal", "Accepted"), unavailable);
    assert_eq!(out.listener("infra", "internal", "Programmed").0, "False");
    assert_eq!(out.listener("infra", "alias", "Accepted"), unavailable);
    assert_eq!(out.listener("infra", "tls", "Accepted"), accepted());
    assert_eq!(out.target("http", "internal.example.com", "/"), "404");
    assert_eq!(
        out.route_accepted("infra", "r"),
        ("False".into(), "NoMatchingParent".into())
    );
    assert_eq!(
        find_condition(&out.status("infra/gateways/gw")["conditions"], "Accepted"),
        ("True".into(), "ListenersNotValid".into())
    );
    assert!(out.has_issue("Gateway infra/gw listener internal", "--gateway-http-ports"));

    cluster.ctrl.gateway_http_ports = vec![8081, 8080];
    let out = cluster.translate();
    assert_eq!(out.listener("infra", "public", "Accepted"), unavailable);
    assert_eq!(out.listener("infra", "internal", "Accepted"), accepted());
    assert_eq!(out.listener("infra", "alias", "Accepted"), accepted());
    assert_eq!(out.target("http", "internal.example.com", "/"), "infra");

    // Without TLS there is no HTTPS listener, and `--listen` is the HTTP one.
    cluster.ctrl.gateway_http_ports.clear();
    cluster.ctrl.server.http_listen = None;
    cluster.ctrl.server.listen = "0.0.0.0:8081".into();
    let out = cluster.translate();
    assert_eq!(out.listener("infra", "tls", "Accepted"), unavailable);
    assert_eq!(out.listener("infra", "public", "Accepted"), accepted());

    // With TLS but no plain listener, only HTTPS is served.
    cluster.ctrl.tls_enabled = true;
    cluster.ctrl.server.listen = "0.0.0.0:8443".into();
    let out = cluster.translate();
    assert_eq!(out.listener("infra", "public", "Accepted"), unavailable);
    assert_eq!(out.listener("infra", "tls", "Accepted"), accepted());
}

#[test]
fn a_default_backend_stays_on_the_hosts_of_its_ingress() {
    let with_default = |hosts_and_paths: &[(&str, &str)]| json!({ "defaultBackend": backend(), "rules": rules(hosts_and_paths) });
    let cluster = Cluster::new()
        .services(&["infra", "a", "b", "c", "d"])
        .gateway(
            "infra",
            1,
            json!([listener("web", "HTTP", "gw.example.com", "Same")]),
        )
        .route("infra", "r", parent("infra"), &[], "/app")
        .ingress("a", "own-host", with_default(&[("a.example.com", "/api")]))
        .ingress("b", "no-rules", json!({ "defaultBackend": backend() }))
        .ingress(
            "c",
            "plain",
            json!({ "rules": rules(&[("c.example.com", "/api"), ("both.example.com", "/api")]) }),
        )
        .ingress("d", "shared", with_default(&[("both.example.com", "/d")]));
    let mut cluster = cluster;
    let out = cluster.translate();
    let get = |host: &str, path: &str| out.target("http", host, path);
    assert_eq!(get("a.example.com", "/"), "a");
    assert_eq!(get("c.example.com", "/"), "404");
    assert_eq!(get("unknown.org", "/"), "404");
    assert_eq!(get("gw.example.com", "/"), "404");
    assert_eq!(get("both.example.com", "/api"), "c");
    assert_eq!(get("both.example.com", "/"), "d");
    assert!(out.has_issue("Ingress b/no-rules", "--default-backend-ingress"));
    assert_eq!(
        out.status("b/ingresses/no-rules")["loadBalancer"]["ingress"],
        json!([])
    );

    cluster.ctrl.default_backend_ingress = Some(ResourceKey::new("b", "no-rules"));
    let out = cluster.translate();
    assert_eq!(out.target("http", "c.example.com", "/"), "b");
    assert_eq!(out.target("http", "unknown.org", "/"), "b");
    assert_eq!(out.target("http", "a.example.com", "/"), "a");
    assert_eq!(out.target("http", "gw.example.com", "/"), "404");
    assert!(!out.has_issue("Ingress b/no-rules", ""));

    // It never moves on to another Ingress.
    cluster.snap.services.remove(&ResourceKey::new("b", "app"));
    assert_eq!(
        cluster.translate().target("http", "c.example.com", "/"),
        "503"
    );
}

#[test]
fn an_ingress_rule_without_host_does_not_reach_hosts_of_others() {
    let cluster = Cluster::new()
        .services(&["a", "b"])
        .ingress("a", "shop", json!({ "rules": rules(&[("shop.example.com", "/cart"), ("*.a.org", "/"), ("x.a.org", "/x")]) }))
        .ingress("b", "any", json!({ "rules": rules(&[("", "/"), ("*.example.com", "/")]) }));
    let out = cluster.translate();
    let get = |host: &str, path: &str| out.target("http", host, path);
    assert_eq!(get("shop.example.com", "/cart"), "a");
    assert_eq!(
        get("shop.example.com", "/.well-known/acme-challenge/t"),
        "404"
    );
    assert_eq!(get("blog.example.com", "/"), "b");
    assert_eq!(get("unknown.org", "/"), "b");
    // The wildcard of the same namespace still answers for its narrower host.
    assert_eq!(get("x.a.org", "/x"), "a");
    assert_eq!(get("x.a.org", "/"), "a");
}

#[test]
fn ingresses_that_share_a_host_are_merged_by_path_and_age() {
    let mut cluster = Cluster::new().services(&["a", "b"]);
    cluster = cluster
        .ingress(
            "a",
            "i",
            json!({ "rules": rules(&[("h.example.com", "/"), ("h.example.com", "/x")]) }),
        )
        .ingress(
            "b",
            "i",
            json!({ "rules": rules(&[("h.example.com", "/x"), ("h.example.com", "/x/y")]) }),
        );
    let out = cluster.translate();
    assert_eq!(out.target("http", "h.example.com", "/x"), "a");
    assert_eq!(out.target("http", "h.example.com", "/x/y"), "b");
    assert!(out.has_issue("Ingress b/i", "path /x is already served"));
}

#[test]
fn one_secret_is_shared_by_everything_that_names_it() {
    let hosts: Vec<String> = (0..600).map(|i| format!("h{i}.example.org")).collect();
    let tls: Vec<Value> = hosts
        .iter()
        .flat_map(|h| {
            [
                json!({ "secretName": "big" }),
                json!({ "hosts": [h], "secretName": "big" }),
            ]
        })
        .take(1000)
        .collect();
    let listeners: Vec<Value> = (0..64)
        .map(|i| {
            let mut l = listener(
                &format!("l{i}"),
                "HTTPS",
                &format!("g{i}.example.com"),
                "Same",
            );
            l["tls"] = json!({ "certificateRefs": vec![json!({ "name": "big" }); 64] });
            l
        })
        .collect();
    let cluster = Cluster::new()
        .secret("a", "big", &["one.example.com", "two.example.com"])
        .gateway("a", 1, listeners.into())
        .ingress("a", "i", json!({ "tls": tls }));
    let out = cluster.translate();
    let cert = cluster.snap.secrets[&ResourceKey::new("a", "big")]
        .tls()
        .unwrap();
    assert!(out.out.tls_certs.iter().all(|c| Arc::ptr_eq(&c.cert, cert)));
    // The default one is enough for all names.
    assert_eq!(out.out.tls_certs.len(), 1);
    assert_eq!(out.cert("g1.example.com").as_deref(), Some("a/big"));
}

#[test]
fn oversized_objects_are_reported_and_others_keep_working() {
    let many: Vec<(&str, &str)> = vec![("big.example.com", "/"); 1001];
    let big_secret = json!({
        "metadata": { "name": "big", "namespace": "a" },
        "data": secret_data(&["big.example.com"], 1024 * 1024)
    });
    let mut cluster = Cluster::new()
        .services(&["a", "b"])
        .ingress("a", "big", json!({ "rules": rules(&many) }))
        .ingress(
            "a",
            "big-cert",
            json!({ "tls": [{ "secretName": "big" }], "rules": rules(&[("a.example.com", "/")]) }),
        )
        .ingress(
            "b",
            "ok",
            json!({ "rules": rules(&[("b.example.com", "/")]) }),
        )
        .gateway(
            "a",
            1,
            (0..65)
                .map(|i| listener(&format!("l{i}"), "HTTP", "", "Same"))
                .collect(),
        )
        .gateway(
            "b",
            2,
            json!([listener("web", "HTTP", "gw.example.com", "Same")]),
        );
    let (key, secret) = object(big_secret);
    cluster.snap.secrets.insert(key, secret);
    let (key, route) = object(json!({
        "metadata": { "name": "big", "namespace": "b" },
        "spec": { "parentRefs": [parent("b")], "rules": [{ "matches": vec![json!({}); 1001] }] }
    }));
    cluster.snap.http_routes.insert(key, route);

    let out = cluster.translate();
    assert!(out.has_issue("Ingress a/big", "more than 1000 paths"));
    assert!(out.has_issue(
        "Ingress a/big-cert",
        "Secret a/big tls.crt is larger than 128 KiB"
    ));
    assert!(out.has_issue("Gateway a/gw", "more than 64 listeners"));
    assert_eq!(
        find_condition(&out.status("a/gateways/gw")["conditions"], "Accepted"),
        ("False".into(), "Invalid".into())
    );
    assert!(out.has_issue("HTTPRoute b/big", "more than 1000 matches"));
    assert_eq!(
        out.route_accepted("b", "big"),
        ("False".into(), "UnsupportedValue".into())
    );
    assert_eq!(out.target("http", "gw.example.com", "/"), "404");
    assert_eq!(out.target("http", "big.example.com", "/"), "404");
    assert_eq!(out.target("http", "a.example.com", "/"), "a");
    assert_eq!(out.target("http", "b.example.com", "/"), "b");
}

#[test]
fn routes_are_limited_per_namespace() {
    let paths: Vec<String> = (0..30).map(|i| format!("/p{i}")).collect();
    let paths = |host| {
        let list: Vec<(&str, &str)> = paths.iter().map(|p| (host, p.as_str())).collect();
        json!({ "rules": rules(&list) })
    };
    let mut cluster = Cluster::new()
        .services(&["a", "b"])
        .ingress("a", "1", paths("one.example.com"))
        .ingress("a", "2", paths("two.example.com"))
        .ingress(
            "a",
            "3",
            json!({ "rules": rules(&[("three.example.com", "/")]) }),
        )
        .ingress("b", "1", paths("b.example.com"))
        .gateway(
            "b",
            1,
            json!([listener("web", "HTTP", "*.gw.example.com", "All")]),
        )
        .route("a", "r", parent("b"), &["x.gw.example.com"], "/");
    cluster.ctrl.max_namespace_routes = 31;
    let out = cluster.translate();
    let get = |host: &str| out.target("http", host, "/p0");
    // The route of the Gateway API comes first, then the oldest Ingresses that still fit.
    assert_eq!(get("x.gw.example.com"), "a");
    assert_eq!(get("one.example.com"), "a");
    assert_eq!(get("two.example.com"), "404");
    assert_eq!(get("three.example.com"), "404");
    assert_eq!(get("b.example.com"), "b");
    assert!(out.has_issue("Ingress a/2", "--max-namespace-routes"));

    cluster.ctrl.max_namespace_routes = 0;
    let out = cluster.translate();
    assert!(out.out.config.endpoints.is_empty());
    assert_eq!(
        out.listener("b", "web", "Accepted"),
        ("False".into(), "RouteLimitExceeded".into())
    );
}

#[test]
fn settings_are_shared_and_count_against_a_limit() {
    let values: Vec<Value> = (0..50)
        .map(|i| json!({ "name": format!("x-{i}"), "value": "v".repeat(100) }))
        .collect();
    let filter =
        json!({ "type": "RequestHeaderModifier", "requestHeaderModifier": { "add": values } });
    let paths = (0..100).map(|i| json!({ "path": { "value": format!("/{i}") } }));
    let origins: Vec<String> = (0..50)
        .map(|i| format!("http://{i}.{}", "o".repeat(100)))
        .collect();
    let (key, route) = object(json!({
        "metadata": { "name": "r", "namespace": "a", "creationTimestamp": time(50) },
        "spec": {
            "parentRefs": [parent("a")],
            "hostnames": ["r.example.com"],
            "rules": [{
                "matches": paths.collect::<Vec<_>>(),
                "filters": [filter],
                "backendRefs": [{ "name": "app", "port": 80 }]
            }]
        }
    }));
    let (ingress_key, ingress) = object(json!({
        "metadata": { "name": "i", "namespace": "a", "creationTimestamp": time(60),
            "annotations": { "axle.io/cors-allow-origins": origins.join(",") } },
        "spec": { "ingressClassName": "axle",
            "rules": rules(&[("i.example.com", "/")]) }
    }));
    let mut cluster = Cluster::new().services(&["a"]).gateway(
        "a",
        1,
        json!([listener("web", "HTTP", "", "Same")]),
    );
    cluster.snap.http_routes.insert(key, route);
    cluster.snap.ingresses.insert(ingress_key, ingress);
    let config = cluster.translate().out.config;
    assert_eq!(config.endpoints.len(), 101);
    let shared: BTreeSet<_> = config
        .endpoints
        .iter()
        .map(|ep| Arc::as_ptr(ep.shared.as_ref().unwrap()))
        .collect();
    assert_eq!(shared.len(), 2, "one for the route and one for the Ingress");

    // About 10 KB for the headers, 15 KB for the origins, and 6 KB for the paths.
    for (bytes, route_fits, ingress_fits) in
        [(50, true, true), (30, true, false), (10, false, false)]
    {
        cluster.ctrl.max_namespace_bytes = bytes * 1024 * SETTINGS_SHARE;
        let out = cluster.translate();
        let reason = "has settings that do not fit into --max-namespace-bytes";
        assert_eq!(
            out.has_issue("HTTPRoute a/r", reason),
            !route_fits,
            "{bytes}"
        );
        assert_eq!(
            out.has_issue("Ingress a/i", reason),
            !ingress_fits,
            "{bytes}"
        );
        let expected = match route_fits {
            true => accepted(),
            false => ("False".into(), "RouteLimitExceeded".into()),
        };
        assert_eq!(out.route_accepted("a", "r"), expected);
    }
}

/// An HTTPRoute `ns/name` for a Gateway `a/gw` with these rules.
fn route_with_rules(
    ns: &str,
    name: &str,
    second: u32,
    rules: Value,
) -> (ResourceKey, Arc<HttpRoute>) {
    object(json!({
        "metadata": { "name": name, "namespace": ns, "creationTimestamp": time(second) },
        "spec": {
            "parentRefs": [parent("a")],
            "hostnames": [format!("{name}.example.com")],
            "rules": rules
        }
    }))
}

#[test]
fn a_refused_route_names_the_limit_and_returns_what_it_was_charged() {
    let gateway = json!([listener("web", "HTTP", "", "Same")]);
    let mut cluster = Cluster::new().services(&["a"]).gateway("a", 1, gateway);
    for name in ["one", "two"] {
        let addresses = (1..=40).map(|i| format!("10.2.0.{i}"));
        let addresses = addresses.map(|a| json!({ "addresses": [a] }));
        let (key, service) = object(json!({
            "metadata": { "name": name, "namespace": "a" }, "spec": { "ports": [{ "port": 80 }] }
        }));
        cluster.snap.services.insert(key, service);
        let (key, slice) = object(json!({
            "metadata": { "name": name, "namespace": "a",
                "labels": { "kubernetes.io/service-name": name } },
            "endpoints": addresses.collect::<Vec<_>>(),
            "ports": [{ "port": 80 }]
        }));
        cluster.snap.endpoint_slices.insert(key, slice);
    }
    let both = json!([
        { "name": "one", "port": 80, "weight": 1 }, { "name": "two", "port": 80, "weight": 3 }
    ]);
    let header = |len: usize| {
        let add = json!([{ "name": "x", "value": "v".repeat(len) }]);
        json!([{ "type": "RequestHeaderModifier", "requestHeaderModifier": { "add": add } }])
    };
    // The addresses of both Services take 10 KB, and as much again in the list for a rule with both.
    let large = json!([
        { "backendRefs": both }, { "backendRefs": both }, { "backendRefs": both, "filters": header(60_000) }
    ]);
    let small = json!([{ "backendRefs": both }]);
    let too_large = json!([{ "backendRefs": both, "filters": header(66_000) }]);
    for (name, second, rules) in [
        ("large", 1, large),
        ("too-large", 2, too_large),
        ("small", 3, small),
    ] {
        let (key, route) = route_with_rules("a", name, second, rules);
        cluster.snap.http_routes.insert(key, route);
    }
    cluster.ctrl.max_namespace_bytes = 24 * 1024 * SETTINGS_SHARE;
    let out = cluster.translate();
    let refused = |name: &str, limit: &str| {
        let refused = ("False".to_string(), "RouteLimitExceeded".to_string());
        assert_eq!(out.route_accepted("a", name), refused);
        assert_eq!(out.route_message("a", name), format!("Route {limit}"));
    };
    refused(
        "large",
        "has settings that do not fit into --max-namespace-bytes of its namespace",
    );
    refused(
        "too-large",
        "has settings of more than 64 KiB for one Ingress, rule or match",
    );
    assert_eq!(out.route_accepted("a", "small"), accepted());

    // The addresses only did not fit next to what the first route gave back.
    let one = json!([{ "name": "one", "port": 80 }]);
    let app = json!([{ "name": "app", "port": 80 }]);
    let large = json!([{ "backendRefs": app, "filters": header(20_000) }, { "backendRefs": one }]);
    let small = json!([{ "backendRefs": one }]);
    cluster.snap.http_routes.clear();
    for (name, second, rules) in [("large", 1, large), ("small", 2, small)] {
        let (key, route) = route_with_rules("a", name, second, rules);
        cluster.snap.http_routes.insert(key, route);
    }
    let out = cluster.translate();
    assert_eq!(out.route_accepted("a", "large").1, "RouteLimitExceeded");
    assert_eq!(out.route_accepted("a", "small"), accepted());

    // One beyond its own cap says so, also if there is no room to compare its hostnames.
    let key = ResourceKey::new("a", "small");
    let route = Arc::make_mut(cluster.snap.http_routes.get_mut(&key).unwrap());
    route.metadata.over_limit = Some("has more than 1000 matches");
    route.spec.parent_refs = vec![route.spec.parent_refs[0].clone(); 32];
    route.spec.hostnames = (0..64).map(|i| format!("{i}.example.com")).collect();
    cluster.ctrl.max_namespace_routes = 1;
    let out = cluster.translate();
    assert_eq!(out.route_accepted("a", "small").0, "False");
    let message = out.route_message("a", "small");
    assert_eq!(message, "Route has more than 1000 matches");
}

#[test]
fn an_ingress_with_too_many_settings_is_refused_as_a_whole() {
    let origins = |count: usize| {
        let origins: Vec<String> = (0..count).map(|i| format!("https://{i}.org")).collect();
        origins.join(",")
    };
    for (count, fits) in [(500, true), (700, false)] {
        let mut cluster = Cluster::new().services(&["a"]).ingress(
            "a",
            "i",
            json!({ "rules": rules(&[("i.example.com", "/")]) }),
        );
        let key = ResourceKey::new("a", "i");
        let ingress = Arc::make_mut(cluster.snap.ingresses.get_mut(&key).unwrap());
        let annotations = &mut ingress.metadata.annotations;
        annotations.insert("axle.io/cors-allow-origins".into(), origins(count));
        let out = cluster.translate();
        let expected = if fits { "a" } else { "404" };
        assert_eq!(out.target("http", "i.example.com", "/"), expected);
        assert_eq!(out.has_issue("Ingress a/i", "more than 64 KiB"), !fits);
    }
}

#[test]
fn routes_to_one_service_share_its_addresses() {
    let mut cluster = Cluster::new().services(&["a"]);
    let addresses: Vec<Value> = (0..640)
        .map(|i| json!({ "addresses": [format!("10.1.{}.{}", i / 250, i % 250 + 1)] }))
        .collect();
    let (key, slice) = object(json!({
        "metadata": { "name": "app", "namespace": "a", "labels": { "kubernetes.io/service-name": "app" } },
        "endpoints": addresses,
        "ports": [{ "name": "route", "port": 80 }]
    }));
    cluster.snap.endpoint_slices.insert(key, slice);
    let hosts: Vec<(&str, &str)> = vec![("h.example.com", "/a"), ("h.example.com", "/b")];
    cluster = cluster.ingress("a", "i", json!({ "rules": rules(&hosts) }));
    let config = cluster.translate().out.config;
    let list = |i: usize| config.endpoints[i].backends[0].hosts.shared_id();
    assert_eq!(config.endpoints[0].backends[0].hosts.len(), 640);
    assert_eq!(list(0), list(1));

    cluster.ctrl.max_namespace_bytes = 60 * 1024 * SETTINGS_SHARE;
    let out = cluster.translate();
    assert_eq!(out.out.config.endpoints[0].static_status, Some(503));
    assert!(out.has_issue(
        "Ingress a/i",
        "a Service of it has settings that do not fit"
    ));
}

#[test]
fn paths_are_limited_in_length() {
    let [longest, too_long] = [1023, 1024].map(|n| format!("/{}", "x".repeat(n)));
    let paths = [
        ("a.example.com", longest.as_str()),
        ("a.example.com", &too_long),
    ];
    let cluster = Cluster::new()
        .services(&["a"])
        .ingress("a", "i", json!({ "rules": rules(&paths) }))
        .gateway("a", 1, json!([listener("web", "HTTP", "b.org", "Same")]))
        .route("a", "r", parent("a"), &[], &too_long);
    let out = cluster.translate();
    let endpoints = &out.out.config.endpoints;
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].path, longest);
    for object in ["Ingress a/i", "HTTPRoute a/r"] {
        assert!(
            out.has_issue(object, "is longer than 1024 bytes"),
            "{object}"
        );
    }
}

#[test]
fn issues_are_bounded_per_object() {
    let long = "\u{e9}".repeat(400);
    let paths: Vec<String> = (0..100).map(|i| format!("bad{i}{long}")).collect();
    let paths: Vec<(&str, &str)> = paths
        .iter()
        .map(|p| ("a.example.com", p.as_str()))
        .collect();
    let cluster = Cluster::new().ingress("a", "i", json!({ "rules": rules(&paths) }));
    let issues = cluster.translate().out.issues;
    assert_eq!(issues.len(), MAX_ISSUES_PER_OBJECT);
    assert!(issues
        .iter()
        .all(|i| i.reason.chars().count() == MAX_ISSUE_CHARS));
}
