//! What one namespace can do to another, and to the memory of Axle.

use super::*;
use crate::k8s::tls_secret::tests::secret_data;
use crate::k8s::types::{GatewayListener, KubeObject};
use crate::proxy::l7::GatewayState;
use serde_json::{json, Value};

/// A cluster with `GatewayClass` and `IngressClass` `axle`, where every Service has one address that
/// identifies it.
struct Cluster {
    snap: KubeSnapshot,
    ctrl: KubeControllerConfig,
    services: Vec<String>,
}

fn object<T: KubeObject>(value: Value) -> (ResourceKey, Arc<T>) {
    let mut object: T = serde_json::from_value(value).unwrap();
    object.bound();
    (ResourceKey::from_meta(object.meta()), Arc::new(object))
}

impl Cluster {
    fn new() -> Self {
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
    fn services(mut self, namespaces: &[&str]) -> Self {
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

    fn secret(mut self, ns: &str, name: &str, hosts: &[&str]) -> Self {
        let (key, secret) = object(json!({
            "metadata": { "name": name, "namespace": ns },
            "type": "kubernetes.io/tls",
            "data": secret_data(hosts, 0)
        }));
        self.snap.secrets.insert(key, secret);
        self
    }

    /// A Gateway `gw` created at the given second.
    fn gateway(mut self, ns: &str, age: u32, listeners: Value) -> Self {
        let (key, gw) = object(json!({
            "metadata": { "name": "gw", "namespace": ns, "creationTimestamp": time(age) },
            "spec": { "gatewayClassName": "axle", "listeners": listeners }
        }));
        self.snap.gateways.insert(key, gw);
        self
    }

    /// An HTTPRoute with one prefix path to the Service of its own namespace.
    fn route(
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

    fn ingress(mut self, ns: &str, name: &str, spec: Value) -> Self {
        let mut spec = spec;
        spec["ingressClassName"] = json!("axle");
        let (key, ingress) = object(json!({
            "metadata": { "name": name, "namespace": ns, "creationTimestamp": time(60) },
            "spec": spec
        }));
        self.snap.ingresses.insert(key, ingress);
        self
    }

    fn translate(&self) -> Outcome<'_> {
        let out = translate_snapshot(&self.snap, &self.ctrl);
        let state = GatewayState::from_config_for_check(&out.config).expect("must compile");
        Outcome {
            cluster: self,
            out,
            state,
        }
    }
}

fn time(seconds: u32) -> String {
    format!("2026-01-01T00:00:{seconds:02}Z")
}

fn backend() -> Value {
    json!({ "service": { "name": "app", "port": { "number": 80 } } })
}

/// Rules with one prefix path each.
fn rules(hosts_and_paths: &[(&str, &str)]) -> Value {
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

fn listener(name: &str, protocol: &str, host: &str, from: &str) -> Value {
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

fn parent(ns: &str) -> Value {
    json!({ "name": "gw", "namespace": ns })
}

struct Outcome<'a> {
    cluster: &'a Cluster,
    out: TranslatedState,
    state: GatewayState,
}

impl Outcome<'_> {
    /// The namespace whose Service gets a request, or the status Axle answers with.
    fn target(&self, scheme: &str, host: &str, path: &str) -> String {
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

    fn has_issue(&self, object: &str, text: &str) -> bool {
        self.out
            .issues
            .iter()
            .any(|i| i.object == object && i.reason.contains(text))
    }

    fn status(&self, resource: &str) -> &Value {
        let path = format!("/{resource}/status");
        let patch = self
            .out
            .status_patches
            .iter()
            .find(|p| p.status_path.ends_with(&path));
        &patch.expect("status patch").body["status"]
    }

    /// `(status, reason)` of a listener condition.
    fn listener(&self, gateway_ns: &str, name: &str, condition: &str) -> (String, String) {
        let listeners = self.status(&format!("{gateway_ns}/gateways/gw"))["listeners"].as_array();
        let listener = listeners.unwrap().iter().find(|l| l["name"] == name);
        find_condition(&listener.unwrap()["conditions"], condition)
    }

    fn route_accepted(&self, ns: &str, name: &str) -> (String, String) {
        let status = self.status(&format!("{ns}/httproutes/{name}"));
        find_condition(&status["parents"][0]["conditions"], "Accepted")
    }

    /// The Secret whose certificate a TLS client gets for `host`.
    fn cert(&self, host: &str) -> Option<String> {
        let entries: Vec<_> = self
            .out
            .tls_certs
            .iter()
            .map(|c| (c.hosts.as_slice(), c.default, Arc::clone(&c.cert.key)))
            .collect();
        let resolver = crate::tls::SniCertResolver::from_certified_keys(&entries).ok()?;
        let key = resolver.resolve_name(Some(host))?;
        self.cluster
            .snap
            .secrets
            .iter()
            .find(|(_, secret)| secret.tls().is_ok_and(|t| Arc::ptr_eq(&t.key, &key)))
            .map(|(k, _)| format!("{}/{}", k.namespace, k.name))
    }
}

fn find_condition(conditions: &Value, kind: &str) -> (String, String) {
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
fn a_route_on_one_protocol_does_not_turn_off_the_other() {
    for (plain, wild) in [("HTTP", "HTTPS"), ("HTTPS", "HTTP")] {
        let cluster = Cluster::new()
            .services(&["infra", "redirect"])
            .secret("infra", "cert", &["*.example.com"])
            .gateway(
                "infra",
                1,
                json!([
                    listener("any", plain, "", "All"),
                    listener("wild", wild, "*.example.com", "Same")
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
                "redirect",
                "solver",
                json!({ "name": "gw", "namespace": "infra", "sectionName": "any" }),
                &["a.example.com"],
                "/.well-known/acme-challenge/t",
            );
        let out = cluster.translate();
        let (plain, wild) = (plain.to_lowercase(), wild.to_lowercase());
        assert_eq!(out.target(&wild, "a.example.com", "/"), "infra", "{wild}");
        let challenge = "/.well-known/acme-challenge/t";
        assert_eq!(out.target(&plain, "a.example.com", challenge), "redirect");
        assert_eq!(out.target(&plain, "a.example.com", "/"), "404");
        assert_eq!(out.cert("a.example.com").as_deref(), Some("infra/cert"));
    }
}

#[test]
fn a_newer_gateway_does_not_take_the_routes_of_an_older_one() {
    let cluster = Cluster::new()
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
            2,
            json!([
                listener("web", "HTTP", "*.com", "Same"),
                listener("tls", "HTTPS", "*.com", "Same"),
                listener("exact", "HTTPS", "shop.example.com", "Same")
            ]),
        )
        .route("b", "all", parent("b"), &[], "/");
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
            "rules": [{ "filters": [{ "type": "ExtensionRef" }] }]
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
    // Routes in the namespace of the Gateway come first regardless of their age.
    let cluster = cluster.route("infra", "r", parent("infra"), &["shop.example.com"], "/");
    let out = cluster.translate();
    assert_ne!(out.target("http", "shop.example.com", "/x"), "b");
    assert!(out.has_issue("Ingress b/i", "belongs to Gateway infra/gw"));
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
    assert_eq!(scopes.http.len(), 90);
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
    let cluster = Cluster::new().services(&["infra", "team"]).ingress(
        "team",
        "x",
        json!({ "rules": rules(&[("a.example.com", "/")]) }),
    );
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
    // `b` is older, so its hostname goes to `b` only.
    assert_eq!(out.target("http", "shop.example.com", "/cart"), "b");
    assert_eq!(
        out.route_accepted("a", "shop"),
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
    // Over HTTPS the wildcard listener is the most specific one, and it allows both.
    assert_eq!(admin("https", "/login"), "evil");
    assert_eq!(admin("https", "/other"), "evil");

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
                listener("tls", "HTTPS", "shop.example.com", "Same")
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
    // One for each listener, named entry and name in the certificate, and the default.
    assert_eq!(out.out.tls_certs.len(), 64 + 500 + 2 + 1);
    let unnamed: Vec<_> = out.out.tls_certs.iter().filter(|c| c.default).collect();
    assert_eq!(unnamed.len(), 1);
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
fn large_settings_and_new_address_lists_count_as_more_routes() {
    let plain = EndpointConfig {
        hosts: vec!["a.example.com".into(), "b.example.com".into()],
        ..Default::default()
    };
    assert_eq!(endpoint_routes(&plain), 2);
    let mut large = plain.clone();
    large
        .request_headers
        .insert("x".into(), "v".repeat(10 * ROUTE_SETTINGS_BYTES));
    assert_eq!(endpoint_routes(&large), 12);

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
    cluster.ctrl.max_namespace_routes = 12;
    let config = cluster.translate().out.config;
    let list = |i: usize| config.endpoints[i].backends[0].hosts.shared_id();
    assert_eq!(config.endpoints[0].backends[0].hosts.len(), 640);
    assert_eq!(
        list(0),
        list(1),
        "routes to one Service share its addresses"
    );

    cluster.ctrl.max_namespace_routes = 11;
    let out = cluster.translate();
    assert_eq!(out.out.config.endpoints[0].static_status, Some(503));
    assert!(out.has_issue("Ingress a/i", "its Services do not fit"));
}

#[test]
fn issues_are_bounded_per_object() {
    let long = "\u{e9}".repeat(1000);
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

/// Reproducible choices for generated clusters.
struct Choices {
    state: u64,
    /// By namespace and names, as creating a certificate takes long.
    secrets: HashMap<(String, Vec<&'static str>), Arc<Secret>>,
}

impl Choices {
    fn below(&mut self, n: usize) -> usize {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        (self.state % n as u64) as usize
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
const PROBED_PATHS: &[&str] = &["/", "/app", "/login", "/.well-known/acme-challenge/t"];

fn matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some(suffix) => host.ends_with(suffix),
        None => pattern == host,
    }
}

/// How specific a pattern is, where the empty one stands for any host.
fn width(pattern: &str) -> usize {
    match pattern.starts_with('*') {
        true => pattern.len(),
        false if pattern.is_empty() => 0,
        false => usize::MAX,
    }
}

impl Choices {
    /// Ingresses, HTTPRoutes and Secrets of one namespace, created from the given second on.
    fn add_tenant(&mut self, cluster: &mut Cluster, ns: &str, first_second: usize) {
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
        let hosts: Vec<&str> = PATTERNS.iter().copied().chain([""]).collect();
        for i in 0..self.below(3) {
            let hosts = self.some(&hosts, 3);
            let hosts_and_paths: Vec<(&str, &str)> = hosts
                .into_iter()
                .map(|h| (h, self.of(PROBED_PATHS)))
                .collect();
            let mut spec = json!({ "ingressClassName": "axle", "rules": rules(&hosts_and_paths) });
            let tls: Vec<Value> = (0..self.below(3))
                .map(|_| {
                    let hosts = self.some(PATTERNS, 2);
                    json!({ "hosts": hosts, "secretName": self.of(&["s0", "s1"]) })
                })
                .collect();
            spec["tls"] = tls.into();
            if self.below(3) == 0 {
                spec["defaultBackend"] = backend();
            }
            // Tells the Ingresses apart from the routes.
            let spec = spec.to_string().replace(r#""number":80"#, r#""number":81"#);
            let spec: Value = serde_json::from_str(&spec).unwrap();
            let (key, ingress) = object(json!({
                "metadata": {
                    "name": format!("i{i}"),
                    "namespace": ns,
                    "creationTimestamp": time((first_second + self.below(10)) as u32)
                },
                "spec": spec
            }));
            cluster.snap.ingresses.insert(key, ingress);
        }
        for i in 0..self.below(3) {
            let mut parent = json!({ "name": "gw", "namespace": self.of(&["infra", "owner"]) });
            if self.below(2) == 0 {
                parent["sectionName"] = json!(self.of(&["l0", "l1", "l2"]));
            }
            let (key, route) = object(json!({
                "metadata": {
                    "name": format!("r{i}"),
                    "namespace": ns,
                    "creationTimestamp": time((first_second + self.below(10)) as u32)
                },
                "spec": {
                    "parentRefs": [parent],
                    "hostnames": self.some(PATTERNS, 2),
                    "rules": [{
                        "matches": [{ "path": { "type": "PathPrefix", "value": self.of(PROBED_PATHS) } }],
                        "backendRefs": [{ "name": "app", "port": 80 }]
                    }]
                }
            }));
            cluster.snap.http_routes.insert(key, route);
        }
    }

    fn cluster(&mut self) -> Cluster {
        let mut cluster = Cluster::new().services(&["infra", "owner", "evil"]);
        for ns in ["infra", "owner"] {
            self.add_tenant(&mut cluster, ns, 10);
            if ns == "owner" && self.below(2) == 0 {
                continue;
            }
            let hosts: Vec<&str> = PATTERNS.iter().copied().chain(["", "", ""]).collect();
            let listeners: Vec<Value> = (0..1 + self.below(3))
                .map(|i| {
                    let protocol = self.of(&["HTTP", "HTTPS"]);
                    let host = self.of(&hosts);
                    let mut l =
                        listener(&format!("l{i}"), protocol, host, self.of(&["All", "Same"]));
                    if protocol == "HTTPS" {
                        l["tls"] =
                            json!({ "certificateRefs": [{ "name": self.of(&["s0", "s1"]) }] });
                    }
                    l
                })
                .collect();
            cluster = cluster.gateway(ns, self.below(10) as u32, listeners.into());
        }
        cluster
    }
}

/// Who answers a request: the kind and namespace of the object, its pattern for the host, and the path.
#[derive(Debug, Clone, PartialEq)]
struct Answer {
    by_ingress: bool,
    namespace: String,
    pattern: String,
    path: String,
}

impl Outcome<'_> {
    fn answer(&self, scheme: &str, host: &str, path: &str) -> Option<Answer> {
        let is_tls = scheme == "https";
        let found = self
            .state
            .router
            .find_for_protocol(is_tls, Some(host), &Method::GET, path)?;
        let endpoint = found.endpoint;
        let patterns = endpoint.hosts.iter().filter(|p| matches(p, host));
        Some(Answer {
            by_ingress: endpoint.backends[0].hosts[0].ends_with(":81"),
            namespace: self.target(scheme, host, path),
            pattern: patterns
                .max_by_key(|p| width(p))
                .cloned()
                .unwrap_or_default(),
            path: endpoint.path.clone(),
        })
    }
}

/// Whether what `before` answered may change although the attacker is in another namespace. These are
/// all documented exceptions.
fn is_documented(out: &Outcome<'_>, scheme: &str, host: &str, before: &Answer) -> bool {
    let cluster = out.cluster;
    let is_accepted =
        |ns: &str, l: &GatewayListener| out.listener(ns, &l.name, "Accepted").0 == "True";
    let evil = |key: &ResourceKey| key.namespace == "evil";
    let takes = |pattern: &str| matches(pattern, host) && width(pattern) >= width(&before.pattern);
    let ingress_takes = cluster
        .snap
        .ingresses
        .iter()
        .filter(|(k, _)| evil(k))
        .any(|(_, ing)| {
            let rules = &ing.spec.as_ref().unwrap().rules;
            let hosts = rules.iter().map(|r| r.host.as_deref().unwrap_or(""));
            hosts
                .into_iter()
                .any(|h| h.is_empty() && before.pattern.is_empty() || takes(h))
        });
    // Ingresses share hosts, and a narrower host takes requests from a wildcard of another Ingress.
    if before.by_ingress && ingress_takes {
        return true;
    }

    let gateways = &cluster.snap.gateways;
    // The patterns that routes of the attacker serve the host with, if the most specific listener for
    // it takes routes from all namespaces.
    let evil_routes = || cluster.snap.http_routes.iter().filter(|(k, _)| evil(k));
    let evil_patterns = |scheme: &str| -> Vec<&str> {
        let mut patterns = Vec::new();
        for (_, route) in evil_routes() {
            let ns = route.spec.parent_refs[0].namespace.as_deref().unwrap();
            let Some(gw) = gateways.get(&ResourceKey::new(ns, "gw")) else {
                continue;
            };
            let host_of = |l: &'_ GatewayListener| l.hostname.clone().unwrap_or_default();
            let listeners: Vec<&GatewayListener> = gw
                .spec
                .listeners
                .iter()
                .filter(|l| l.protocol.eq_ignore_ascii_case(scheme) && is_accepted(ns, l))
                .filter(|l| host_of(l).is_empty() || matches(&host_of(l), host))
                .collect();
            let narrowest = listeners.iter().map(|l| width(&host_of(l))).max();
            for listener in listeners {
                let own = listener.hostname.as_deref().unwrap_or("");
                let from = listener.allowed_routes.as_ref().unwrap();
                let from = from.namespaces.as_ref().unwrap().from.as_deref();
                if Some(width(own)) != narrowest || from != Some("All") {
                    continue;
                }
                let hosts = route.spec.hostnames.iter().map(String::as_str);
                let hosts = hosts.filter(|h| matches(h, host));
                let widest = match route.spec.hostnames.is_empty() {
                    true => Some(""),
                    false => hosts.max_by_key(|h| width(h)),
                };
                patterns.extend(widest.map(|h| if width(h) > width(own) { h } else { own }));
            }
        }
        patterns
    };
    let is_as_narrow = |pattern: &str| width(pattern) >= width(&before.pattern);
    let has_listener = gateways.iter().any(|(key, gw)| {
        let mut listeners = gw.spec.listeners.iter();
        listeners.any(|l| {
            let is_match = l.hostname.as_deref().is_some_and(|h| matches(h, host));
            is_match && is_accepted(&key.namespace, l)
        })
    });
    // Routes on one listener share hostnames, as the Gateway API wants, also with the Ingresses in the
    // namespace of the Gateway.
    let is_shared = !before.by_ingress || has_listener;
    if is_shared && evil_patterns(scheme).into_iter().any(is_as_narrow) {
        return true;
    }
    // Only a listener hostname protects the narrower names under a wildcard. Such a name goes to the
    // Gateway of the route on both protocols.
    let is_exact = !before.pattern.is_empty() && !before.pattern.starts_with('*');
    let mut evil_patterns = ["http", "https"].into_iter().flat_map(evil_patterns);
    let takes_narrower = |p: &str| {
        let is_wildcard = p.starts_with('*');
        // The wildcard of a route takes no names from that of an Ingress.
        let spares = before.by_ingress && is_wildcard && !before.pattern.is_empty();
        is_as_narrow(p) && p != before.pattern && !spares
    };
    !is_exact && !has_listener && (ingress_takes || evil_patterns.any(takes_narrower))
}

/// A namespace that can only create Ingresses, HTTPRoutes, Services and Secrets takes nothing that
/// was served for another one, apart from what [`is_documented`] lists.
#[test]
fn a_namespace_takes_nothing_that_is_served_for_others() {
    let mut choices = Choices {
        state: 0,
        secrets: HashMap::new(),
    };
    let mut checked = 0;
    let mut excepted = 0;
    // Those at the end once found a case that the first ones do not.
    let rare = [
        5451, 11734, 13873, 100483, 110105, 111065, 112305, 112348, 204421, 308744, 318682, 517242,
    ];
    for seed in (1..=3000u64).chain(rare) {
        choices.state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut cluster = choices.cluster();
        let before_snapshot = cluster.snap.clone();
        choices.add_tenant(&mut cluster, "evil", 40);
        let with_attacker = std::mem::replace(&mut cluster.snap, before_snapshot);
        let attacked = Cluster {
            snap: with_attacker,
            ctrl: cluster.ctrl.clone(),
            services: cluster.services.clone(),
        };
        let (before, after) = (cluster.translate(), attacked.translate());
        for scheme in ["http", "https"] {
            for host in PROBED_HOSTS {
                let mut serves_all = false;
                for path in PROBED_PATHS {
                    let Some(was) = before.answer(scheme, host, path) else {
                        continue;
                    };
                    if is_documented(&after, scheme, host, &was) {
                        excepted += 1;
                        continue;
                    }
                    serves_all = true;
                    checked += 1;
                    let is = after.answer(scheme, host, path);
                    assert_eq!(
                        is.as_ref(),
                        Some(&was),
                        "seed {seed}: {scheme}://{host}{path}\n{:#?}",
                        attacked.describe()
                    );
                }
                if scheme == "https" && serves_all {
                    let was = before.cert(host);
                    if was.is_some() {
                        assert_eq!(
                            after.cert(host),
                            was,
                            "seed {seed}: certificate of {host}\n{:#?}",
                            attacked.describe()
                        );
                    }
                }
            }
        }
    }
    assert!(checked > 10_000, "{checked} checked, {excepted} excepted");
}

impl Cluster {
    /// The generated objects, for a failed check.
    fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (key, gw) in &self.snap.gateways {
            let created = gw.metadata.creation_timestamp.as_deref().unwrap_or("");
            for l in &gw.spec.listeners {
                let host = l.hostname.as_deref().unwrap_or("(any)");
                let from = l
                    .allowed_routes
                    .as_ref()
                    .unwrap()
                    .namespaces
                    .as_ref()
                    .unwrap();
                let certs = l.tls.as_ref().map(|t| t.certificate_refs[0].name.as_str());
                out.push(format!(
                    "{created} Gateway {} {} {} {host} from {:?} {certs:?}",
                    key.namespace, l.name, l.protocol, from.from
                ));
            }
        }
        for (key, r) in &self.snap.http_routes {
            let created = r.metadata.creation_timestamp.as_deref().unwrap_or("");
            let parent = &r.spec.parent_refs[0];
            let path = r.spec.rules[0].matches[0].path.as_ref().unwrap();
            out.push(format!(
                "{created} HTTPRoute {}/{} to {:?}/{:?} {:?} {:?}",
                key.namespace,
                key.name,
                parent.namespace,
                parent.section_name,
                r.spec.hostnames,
                path.value
            ));
        }
        for (key, ing) in &self.snap.ingresses {
            let created = ing.metadata.creation_timestamp.as_deref().unwrap_or("");
            let spec = ing.spec.as_ref().unwrap();
            let rules: Vec<_> = spec
                .rules
                .iter()
                .map(|r| (r.host.as_deref(), &r.http.as_ref().unwrap().paths[0].path))
                .collect();
            let tls: Vec<_> = spec
                .tls
                .iter()
                .map(|t| (&t.hosts, &t.secret_name))
                .collect();
            out.push(format!(
                "{created} Ingress {}/{} {rules:?} tls {tls:?} default {}",
                key.namespace,
                key.name,
                spec.default_backend.is_some()
            ));
        }
        for (key, secret) in &self.snap.secrets {
            let names = secret.tls().map(|t| t.dns_names.clone());
            out.push(format!("Secret {}/{} {names:?}", key.namespace, key.name));
        }
        out
    }
}
