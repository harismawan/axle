//! What one namespace can make `axle kube` occupy. Every field that a user controls is filled up to the
//! limits of a namespace, and the memory of a real process is measured while it loads the objects,
//! replaces its configuration, and reads all objects again.
//!
//! Estimates were wrong too often: what is short in an object can be repeated for each path, address or
//! listener.

use axle::k8s::limits::{DEFAULT_NAMESPACE_BYTES, DEFAULT_NAMESPACE_ROUTES, MAX_OBJECT_ENTRIES};
use axle::k8s::retained::OBJECT_FIELDS;
use axle::k8s::types::USED_ANNOTATIONS;
use base64::Engine as _;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

const GATEWAY_API: &str = "/apis/gateway.networking.k8s.io/v1";
const INGRESS_API: &str = "/apis/networking.k8s.io/v1";

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    bytes: usize,
    routes: usize,
}

/// Those of `axle kube` without flags.
pub(crate) const DEFAULT: Limits = Limits {
    bytes: DEFAULT_NAMESPACE_BYTES,
    routes: DEFAULT_NAMESPACE_ROUTES,
};

impl Limits {
    fn divided_by(self, share: usize) -> Self {
        Self {
            bytes: self.bytes / share,
            routes: self.routes / share,
        }
    }

    /// Routes of an object with many of them.
    fn per_object(&self) -> usize {
        self.routes / 5
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Ingress,
    HttpRoute,
    GrpcRoute,
    Gateway,
    Service,
    EndpointSlice,
    Secret,
    ReferenceGrant,
    ConfigMap,
    BackendTlsPolicy,
}

impl Kind {
    fn path(self) -> String {
        match self {
            Kind::Ingress => format!("{INGRESS_API}/ingresses"),
            Kind::HttpRoute => format!("{GATEWAY_API}/httproutes"),
            Kind::GrpcRoute => format!("{GATEWAY_API}/grpcroutes"),
            Kind::Gateway => format!("{GATEWAY_API}/gateways"),
            Kind::Service => "/api/v1/services".into(),
            Kind::EndpointSlice => "/apis/discovery.k8s.io/v1/endpointslices".into(),
            Kind::Secret => "/api/v1/secrets".into(),
            Kind::ReferenceGrant => format!("{GATEWAY_API}/referencegrants"),
            Kind::ConfigMap => "/api/v1/configmaps".into(),
            Kind::BackendTlsPolicy => format!("{GATEWAY_API}/backendtlspolicies"),
        }
    }

    /// An object that is used, with `entries` of what it can have most of.
    pub(crate) fn object(self, i: usize, entries: usize) -> Value {
        let mut object = match self {
            Kind::Ingress => {
                let paths = (0..entries).map(|j| {
                    let backend = json!({ "service": { "name": "app", "port": { "number": 80 } } });
                    json!({ "path": format!("/{j}"), "pathType": "Prefix", "backend": backend })
                });
                let paths: Vec<Value> = paths.collect();
                let rule = json!({ "host": format!("i{i}.org"), "http": { "paths": paths } });
                json!({ "spec": { "ingressClassName": "axle", "rules": [rule] } })
            }
            Kind::HttpRoute => {
                let path = |j| json!({ "type": "PathPrefix", "value": format!("/{j}") });
                let matches = (0..entries).map(|j| json!({ "path": path(j) }));
                json!({ "spec": {
                    "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "web" }],
                    "hostnames": [format!("r{i}.org")],
                    "rules": [{
                        "matches": matches.collect::<Vec<_>>(),
                        "backendRefs": [{ "name": "app", "port": 80 }]
                    }]
                } })
            }
            Kind::GrpcRoute => {
                let method = |j| json!({ "service": format!("s{j}"), "method": "m" });
                let matches = (0..entries).map(|j| json!({ "method": method(j) }));
                json!({ "spec": {
                    "parentRefs": [{ "name": "gw", "namespace": "infra", "sectionName": "web" }],
                    "hostnames": [format!("g{i}.org")],
                    "rules": [{
                        "matches": matches.collect::<Vec<_>>(),
                        "backendRefs": [{ "name": "app", "port": 80 }]
                    }]
                } })
            }
            Kind::Gateway => {
                let listeners = (0..entries.min(64)).map(|j| {
                    let hostname = format!("l{j}.w{i}.org");
                    json!({ "name": format!("l{j}"), "port": 80, "protocol": "HTTP", "hostname": hostname })
                });
                let listeners: Vec<Value> = listeners.collect();
                json!({ "spec": { "gatewayClassName": "axle", "listeners": listeners } })
            }
            Kind::Service => {
                let ports = (0..entries).map(|j| json!({ "name": format!("p{j}"), "port": j + 1 }));
                json!({ "spec": { "ports": ports.collect::<Vec<_>>() } })
            }
            Kind::EndpointSlice => {
                let endpoints = (0..entries).map(|j| json!({ "addresses": [address(i, j)] }));
                json!({
                    "metadata": { "labels": { "kubernetes.io/service-name": format!("s{i}") } },
                    "addressType": "IPv4",
                    "endpoints": endpoints.collect::<Vec<_>>(),
                    "ports": [{ "port": 8080 }]
                })
            }
            Kind::Secret => {
                let mut secret = certificate(&["a.org".into()], 1);
                secret["type"] = json!("kubernetes.io/tls");
                secret
            }
            Kind::ConfigMap => json!({ "data": { "ca.crt": ca_bundle(1) } }),
            Kind::BackendTlsPolicy => {
                let target =
                    |j| json!({ "group": "", "kind": "Service", "name": format!("s{i}x{j}") });
                let targets: Vec<Value> = (0..entries.min(16)).map(target).collect();
                let validation = json!({
                    "hostname": "a.org",
                    "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "ca" }]
                });
                json!({ "spec": { "targetRefs": targets, "validation": validation } })
            }
            Kind::ReferenceGrant => {
                let entry = json!({ "group": "", "kind": "Service", "namespace": "infra" });
                let to = json!({ "group": "", "kind": "Service" });
                let from = vec![entry; entries.min(64)];
                json!({ "spec": { "from": from, "to": [to] } })
            }
        };
        let meta = object["metadata"].as_object().cloned().unwrap_or_default();
        object["metadata"] = json!({
            "name": format!("o{i}"),
            "namespace": "evil",
            "uid": format!("00000000-0000-0000-0000-{i:012}"),
            "resourceVersion": "1",
            "generation": 1,
            "creationTimestamp": "2026-01-02T00:00:00Z"
        });
        object["metadata"].as_object_mut().unwrap().extend(meta);
        object
    }
}

fn address(i: usize, j: usize) -> String {
    format!("10.{}.{}.{}", i % 250, j / 250, 1 + j % 250)
}

/// A Secret with a certificate for these names, which is `chain` times in its file.
pub(crate) fn certificate(names: &[String], chain: usize) -> Value {
    type Known = Mutex<HashMap<(Vec<String>, usize), Value>>;
    static KNOWN: OnceLock<Known> = OnceLock::new();
    let known = KNOWN.get_or_init(Default::default);
    let key = (names.to_vec(), chain);
    if let Some(secret) = known.lock().get(&key) {
        return secret.clone();
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(names.to_vec()).unwrap();
    let encode = |text: String| base64::engine::general_purpose::STANDARD.encode(text);
    let secret = json!({ "data": {
        "tls.crt": encode(cert.cert.pem().repeat(chain)),
        "tls.key": encode(cert.signing_key.serialize_pem())
    } });
    known.lock().insert(key, secret.clone());
    secret
}

/// One of 300 different certificates.
fn ca_certificate(i: usize) -> &'static str {
    static KNOWN: OnceLock<Vec<String>> = OnceLock::new();
    let known = KNOWN.get_or_init(|| {
        let make = |i| {
            let names = vec![format!("ca{i}.org")];
            rcgen::generate_simple_self_signed(names).unwrap()
        };
        (0..300).map(make).map(|ca| ca.cert.pem()).collect()
    });
    &known[i]
}

/// This many different certificates.
fn ca_bundle(count: usize) -> String {
    ca_bundle_from(0, count)
}

/// The same from another one on.
pub(crate) fn ca_bundle_from(first: usize, count: usize) -> String {
    (first..first + count)
        .map(|i| ca_certificate(i % 300))
        .collect()
}

/// A Secret with a private key of the largest size that is accepted.
fn large_key() -> &'static Value {
    static KNOWN: OnceLock<Value> = OnceLock::new();
    KNOWN.get_or_init(|| {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use aws_lc_rs::rsa::{KeyPair, KeySize};
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let key: Pkcs8V1Der<'_> = KeyPair::generate(KeySize::Rsa8192)
            .unwrap()
            .as_der()
            .unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            encode(key.as_ref())
        );
        let rsa = &rcgen::PKCS_RSA_SHA256;
        let key = rcgen::KeyPair::from_pem_and_sign_algo(&pem, rsa).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.org".into()]).unwrap();
        let cert = cert.self_signed(&key).unwrap();
        json!({ "tls.crt": encode(cert.pem().as_bytes()), "tls.key": encode(pem.as_bytes()) })
    })
}

/// As text, because a `Value` takes many times as much memory.
pub(crate) type Objects = Vec<(Kind, Arc<str>)>;

pub(crate) fn text_of(object: &Value) -> Arc<str> {
    object.to_string().into()
}

/// Objects of one kind until they exceed the limits of the namespace a little.
fn fill(limits: Limits, kind: Kind, make: impl Fn(usize) -> Value) -> Objects {
    let (mut objects, mut bytes) = (Vec::new(), 0);
    while bytes < limits.bytes + limits.bytes / 10 && objects.len() < 3 * limits.routes {
        let object = text_of(&make(objects.len()));
        bytes += object.len() + 512;
        objects.push((kind, object));
    }
    objects
}

type Make = Box<dyn Fn(Limits) -> Objects + Send + Sync>;

struct Case {
    /// The fields it is about.
    fields: Vec<&'static str>,
    name: String,
    make: Make,
    /// Its objects are served as routes. Otherwise it is enough that they are in memory.
    is_served: bool,
}

/// Entries of all lists in an object.
fn list_entries(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.len() + items.iter().map(list_entries).sum::<usize>(),
        Value::Object(fields) => fields.values().map(list_entries).sum(),
        _ => 0,
    }
}

#[derive(Default)]
struct Cases {
    cases: Vec<Case>,
    /// Fields that have no size of their own.
    fixed: BTreeSet<&'static str>,
}

impl Cases {
    /// Fields that a user cannot make large, or that are only made of other ones.
    fn fixed(&mut self, _reason: &str, fields: &[&'static str]) {
        self.fixed.extend(fields);
    }

    /// Fields of routes that keep them from being served.
    fn not_served(&mut self, _reason: &str, fields: &[&str]) {
        let cases = self.cases.iter_mut();
        for case in cases.filter(|case| case.fields.iter().any(|field| fields.contains(field))) {
            case.is_served = false;
        }
    }

    /// Fill one field with each of the sizes, in many objects with one entry and few with many.
    fn field(
        &mut self,
        field: &'static str,
        kind: Kind,
        sizes: &[usize],
        edit: impl Fn(&mut Value, usize) + Copy + Send + Sync + 'static,
    ) {
        for &size in sizes {
            for is_deep in [false, true] {
                let shape = if is_deep { "deep" } else { "wide" };
                let make = move |limits: Limits| {
                    let object = |i: usize, entries: usize| {
                        let mut object = kind.object(i, entries);
                        edit(&mut object, size);
                        object
                    };
                    let mut entries = if is_deep { limits.per_object() } else { 1 };
                    while list_entries(&object(0, entries)) > MAX_OBJECT_ENTRIES {
                        entries = entries * 9 / 10;
                    }
                    fill(limits, kind, |i| object(i, entries))
                };
                self.cases.push(Case {
                    fields: vec![field],
                    name: format!("{field} {kind:?} {size} {shape}"),
                    make: Box::new(make),
                    is_served: matches!(kind, Kind::Ingress | Kind::HttpRoute | Kind::GrpcRoute),
                });
            }
        }
    }

    /// Fields that multiply each other.
    fn together(
        &mut self,
        fields: &[&'static str],
        make: impl Fn(Limits) -> Objects + Send + Sync + 'static,
    ) {
        self.cases.push(Case {
            fields: fields.to_vec(),
            name: fields.join(" x "),
            make: Box::new(make),
            is_served: true,
        });
    }
}

/// Text of a length, which starts with something of its own for each `i`.
pub(crate) fn text(i: usize, len: usize) -> String {
    let mut text = format!("a{i}");
    text.truncate(len.max(1));
    text + &"x".repeat(len.saturating_sub(format!("a{i}").len()))
}

/// A hostname of a length, of labels that are not too long.
fn hostname(i: usize, len: usize) -> String {
    let mut name = format!("h{i}");
    while name.len() + 5 < len {
        let label = (len - name.len() - 5).min(60);
        name = format!("{name}.{}", "x".repeat(label));
    }
    name + ".org"
}

pub(crate) fn each(object: &mut Value, list: &str, mut edit: impl FnMut(usize, &mut Value)) {
    let entries = object.pointer_mut(list).unwrap().as_array_mut().unwrap();
    entries.iter_mut().enumerate().for_each(|(i, e)| edit(i, e));
}

fn headers(size: usize, value: usize) -> Vec<Value> {
    let entry = |i| json!({ "name": text(i, 8), "value": "v".repeat(value) });
    (0..size).map(entry).collect()
}

const PATHS: &str = "/spec/rules/0/http/paths";
const MATCHES: &str = "/spec/rules/0/matches";

fn cases() -> Cases {
    use Kind::*;
    let mut c = Cases::default();

    c.fixed(
        "set by the API server, or as short as it allows",
        &[
            "ObjectMeta.namespace",
            "ObjectMeta.uid",
            "ObjectMeta.resource_version",
            "ObjectMeta.generation",
            "ObjectMeta.creation_timestamp",
            "ObjectMeta.over_limit",
            "Secret.secret_type",
            "Secret.tls",
            "Secret.ca",
            "ConfigMap.ca",
            "BackendTlsPolicy.api_version",
        ],
    );
    c.fixed(
        "only the operator writes cluster-scoped objects",
        &[
            "IngressClass.metadata",
            "IngressClass.spec",
            "IngressClassSpec.controller",
            "GatewayClass.metadata",
            "GatewayClass.spec",
            "GatewayClassSpec.controller_name",
            "Namespace.metadata",
        ],
    );
    c.fixed(
        "a number, a flag, or one of a few words",
        &[
            "ServiceSpec.service_type",
            "ServicePort.port",
            "ServicePort.protocol",
            "EndpointSlice.address_type",
            "EndpointConditions.ready",
            "EndpointConditions.serving",
            "EndpointConditions.terminating",
            "EndpointSlicePort.port",
            "EndpointSlicePort.protocol",
            "HttpIngressPath.path_type",
            "GatewayListener.port",
            "GatewayListener.protocol",
            "GatewayTlsConfig.mode",
            "GatewayTls.backend",
            "FrontendTlsPort.port",
            "RouteNamespaces.from",
            "ParentReference.port",
            "HttpHeaderMatch.match_type",
            "HttpQueryParamMatch.match_type",
            "HttpPathMatch.match_type",
            "HttpRouteMatch.method",
            "HttpRouteFilter.filter_type",
            "HttpRequestMirrorFilter.percent",
            "HttpRequestMirrorFilter.fraction",
            "Fraction.numerator",
            "Fraction.denominator",
            "BackendObjectReference.port",
            "HttpRequestRedirectFilter.scheme",
            "HttpRequestRedirectFilter.port",
            "HttpRequestRedirectFilter.status_code",
            "HttpPathModifier.modifier_type",
            "HttpBackendRef.port",
            "GrpcMethodMatch.match_type",
            "BackendTlsPolicySpec.options",
            "GrpcRouteFilter.filter_type",
        ],
    );
    c.fixed(
        "made of other fields",
        &[
            "Service.metadata",
            "Service.spec",
            "Secret.metadata",
            "EndpointSlice.metadata",
            "Ingress.metadata",
            "Ingress.spec",
            "Gateway.metadata",
            "Gateway.spec",
            "HttpRoute.metadata",
            "HttpRoute.spec",
            "HttpRoute.status",
            "GrpcRoute.metadata",
            "GrpcRoute.spec",
            "GrpcRoute.status",
            "ReferenceGrant.metadata",
            "ConfigMap.metadata",
            "BackendTlsPolicy.metadata",
            "BackendTlsPolicy.spec",
            "BackendTlsPolicy.status",
            "BackendTlsPolicySpec.validation",
            "ReferenceGrant.spec",
            "IngressRule.http",
            "HttpIngressPath.backend",
            "IngressBackend.service",
            "IngressServiceBackend.port",
            "GatewayListener.tls",
            "GatewaySpec.tls",
            "GatewayTls.frontend",
            "FrontendTls.default",
            "FrontendTlsPort.tls",
            "FrontendTlsConfig.validation",
            "GatewayListener.allowed_routes",
            "AllowedRoutes.namespaces",
            "RouteNamespaces.selector",
            "HttpRouteMatch.path",
            "HttpRouteFilter.request_header_modifier",
            "HttpRouteFilter.response_header_modifier",
            "HttpRouteFilter.request_redirect",
            "HttpRouteFilter.url_rewrite",
            "HttpRouteFilter.request_mirror",
            "HttpRequestMirrorFilter.backend_ref",
            "HttpRequestRedirectFilter.path",
            "HttpUrlRewriteFilter.path",
            "HttpRouteRule.timeouts",
            "GrpcRouteMatch.method",
            "GrpcRouteFilter.request_header_modifier",
            "GrpcRouteFilter.response_header_modifier",
            "GrpcRouteFilter.request_mirror",
        ],
    );

    for kind in [
        Ingress,
        HttpRoute,
        GrpcRoute,
        Gateway,
        Service,
        EndpointSlice,
        Secret,
        ReferenceGrant,
        ConfigMap,
        BackendTlsPolicy,
    ] {
        c.field("ObjectMeta.name", kind, &[253], |o, size| {
            let name = o["metadata"]["name"].as_str().unwrap()[1..].parse();
            o["metadata"]["name"] = json!(text(name.unwrap(), size));
        });
    }
    c.field("ObjectMeta.labels", EndpointSlice, &[63], |o, size| {
        o["metadata"]["labels"]["kubernetes.io/service-name"] = json!(text(1, size));
    });

    annotations(&mut c);
    ingresses(&mut c);
    services(&mut c);
    gateways(&mut c);
    routes(&mut c);
    policies(&mut c);
    pairs(&mut c);
    c.not_served(
        "of another class, or unsupported as a whole",
        &[
            "IngressSpec.ingress_class_name",
            "HttpRouteRule.filters",
            "GrpcRouteRule.filters",
            "HttpBackendRef.filters",
        ],
    );
    c.not_served("a `404` has no metrics", &["IngressSpec.rules"]);
    c
}

pub(crate) fn annotate(o: &mut Value, key: &str, value: String) {
    o["metadata"]["annotations"][key] = json!(value);
}

fn annotations(c: &mut Cases) {
    use Kind::Ingress;
    c.fixed("covered one by one", &["ObjectMeta.annotations"]);
    c.fixed(
        "only on cluster-scoped objects",
        &["ingressclass.kubernetes.io/is-default-class"],
    );
    c.field(
        "axle.io/cors-allow-origins",
        Ingress,
        &[1, 700],
        |o, size| {
            let origins: Vec<String> = (0..size).map(|i| format!("{i:x}")).collect();
            annotate(o, "axle.io/cors-allow-origins", origins.join(","));
        },
    );
    c.field("axle.io/add-prefix", Ingress, &[1000], |o, size| {
        annotate(o, "axle.io/add-prefix", format!("/{}", text(1, size)));
    });
    c.field("axle.io/strip-prefix", Ingress, &[1000], |o, size| {
        annotate(o, "axle.io/strip-prefix", format!("/{}", text(1, size)));
    });
    c.field("axle.io/rate-limit-rps", Ingress, &[1], |o, _| {
        annotate(o, "axle.io/rate-limit-rps", "10".into());
        annotate(o, "axle.io/rate-limit-burst", "10".into());
        annotate(o, "axle.io/rate-limit-strategy", "ip".into());
    });
    c.fixed(
        "covered with the rate",
        &["axle.io/rate-limit-burst", "axle.io/rate-limit-strategy"],
    );
    // They are only quoted if they are not valid.
    macro_rules! quoted {
        ($($key:literal)*) => {
            $(c.field($key, Ingress, &[4000], |o, size| annotate(o, $key, text(1, size)));)*
        };
    }
    quoted!(
        "axle.io/backend-protocol" "axle.io/max-body-bytes" "axle.io/preserve-host"
        "axle.io/retries" "axle.io/timeout" "kubernetes.io/ingress.class"
    );
}

fn ingresses(c: &mut Cases) {
    use Kind::Ingress;
    c.field(
        "IngressSpec.ingress_class_name",
        Ingress,
        &[253],
        |o, size| {
            o["spec"]["ingressClassName"] = json!(text(1, size));
        },
    );
    c.field("IngressSpec.default_backend", Ingress, &[1], |o, _| {
        o["spec"]["defaultBackend"] =
            json!({ "service": { "name": "app", "port": { "number": 80 } } });
    });
    c.field("IngressSpec.tls", Ingress, &[1000], |o, size| {
        o["spec"]["tls"] = json!(vec![json!({}); size]);
    });
    c.field("IngressTls.secret_name", Ingress, &[250], |o, size| {
        let entry = |i| json!({ "secretName": text(i, size) });
        o["spec"]["tls"] = json!((0..1000).map(entry).collect::<Vec<_>>());
    });
    c.field("IngressTls.hosts", Ingress, &[5, 250], |o, size| {
        let name = o["metadata"]["name"].as_str().unwrap()[1..].parse::<usize>();
        let first = name.unwrap() * 1000;
        let hosts: Vec<String> = (first..first + 1000).map(|i| hostname(i, size)).collect();
        o["spec"]["tls"] = json!([{ "hosts": hosts, "secretName": "cert" }]);
    });
    c.field("IngressSpec.rules", Ingress, &[1000], |o, size| {
        let first = o["metadata"]["name"].as_str().unwrap()[1..].parse::<usize>();
        let first = first.unwrap() * 1000;
        let rule = |i| json!({ "host": format!("{i}.org") });
        o["spec"]["rules"] = json!((first..first + size).map(rule).collect::<Vec<_>>());
    });
    c.field("IngressRule.host", Ingress, &[250], |o, size| {
        let name = o["metadata"]["name"].as_str().unwrap()[1..].parse();
        o["spec"]["rules"][0]["host"] = json!(hostname(name.unwrap(), size));
    });
    c.field("HttpIngressRuleValue.paths", Ingress, &[1], |_, _| {});
    c.field("HttpIngressPath.path", Ingress, &[1000], |o, size| {
        each(o, PATHS, |i, p| {
            p["path"] = json!(format!("/{}", text(i, size)))
        });
    });
    c.field("IngressServiceBackend.name", Ingress, &[63], |o, size| {
        each(o, PATHS, |i, p| {
            p["backend"]["service"]["name"] = json!(text(i, size));
        });
    });
    c.field("ServiceBackendPort.name", Ingress, &[15], |o, size| {
        each(o, PATHS, |i, p| {
            p["backend"]["service"]["port"] = json!({ "name": text(i, size) });
        });
    });
    c.field("ServiceBackendPort.number", Ingress, &[1], |o, _| {
        each(o, PATHS, |i, p| {
            p["backend"]["service"]["port"] = json!({ "number": i + 1 });
        });
    });
}

fn services(c: &mut Cases) {
    use Kind::*;
    const PORTS: &str = "/spec/ports";
    c.field("ServiceSpec.ports", Service, &[1], |o, _| {
        each(o, PORTS, |i, p| *p = json!({ "port": i }));
    });
    c.field("ServiceSpec.cluster_ip", Service, &[39], |o, _| {
        o["spec"]["clusterIP"] = json!("2001:db8:1111:2222:3333:4444:5555:6666");
    });
    c.field("ServicePort.name", Service, &[63], |o, size| {
        each(o, PORTS, |i, p| p["name"] = json!(text(i, size)));
    });
    c.field("ServicePort.target_port", Service, &[15], |o, size| {
        each(o, PORTS, |i, p| p["targetPort"] = json!(text(i, size)));
    });
    c.field("ServicePort.app_protocol", Service, &[250], |o, size| {
        each(o, PORTS, |i, p| p["appProtocol"] = json!(text(i, size)));
    });

    const ENDPOINTS: &str = "/endpoints";
    c.field("EndpointSlice.endpoints", EndpointSlice, &[1], |o, _| {
        each(o, ENDPOINTS, |_, e| *e = json!({}));
    });
    c.field(
        "EndpointSliceEndpoint.addresses",
        EndpointSlice,
        &[1, 100],
        |o, size| {
            each(o, ENDPOINTS, |i, e| {
                let addresses = (0..size).map(|j| address(i, j));
                e["addresses"] = json!(addresses.collect::<Vec<_>>());
            });
        },
    );
    c.field(
        "EndpointSliceEndpoint.conditions",
        EndpointSlice,
        &[1],
        |o, _| {
            each(o, ENDPOINTS, |_, e| e["conditions"] = json!({}));
        },
    );
    c.field("EndpointSlice.ports", EndpointSlice, &[1000], |o, size| {
        o["ports"] = json!(vec![json!({}); size]);
    });
    c.field("EndpointSlicePort.name", EndpointSlice, &[63], |o, size| {
        let port = |i| json!({ "name": text(i, size) });
        o["ports"] = json!((0..1000).map(port).collect::<Vec<_>>());
    });
    c.field(
        "EndpointSlicePort.app_protocol",
        EndpointSlice,
        &[250],
        |o, size| {
            let port = |i| json!({ "appProtocol": text(i, size) });
            o["ports"] = json!((0..1000).map(port).collect::<Vec<_>>());
        },
    );

    c.field("ReferenceGrantSpec.from", ReferenceGrant, &[1], |o, _| {
        each(o, "/spec/from", |_, f| {
            *f = json!({ "kind": "", "namespace": "" })
        });
    });
    c.field("ReferenceGrantSpec.to", ReferenceGrant, &[64], |o, size| {
        o["spec"]["to"] = json!(vec![json!({ "kind": "" }); size]);
    });
    c.field(
        "ReferenceGrantFrom.namespace",
        ReferenceGrant,
        &[63],
        |o, size| {
            each(o, "/spec/from", |i, f| {
                f["namespace"] = json!(text(i, size))
            });
        },
    );
    c.field(
        "ReferenceGrantTo.name",
        ReferenceGrant,
        &[253],
        |o, size| {
            let to = |i| json!({ "kind": "Service", "name": text(i, size) });
            o["spec"]["to"] = json!((0..64).map(to).collect::<Vec<_>>());
        },
    );
    c.fixed(
        "like the names in them",
        &[
            "ReferenceGrantFrom.group",
            "ReferenceGrantFrom.kind",
            "ReferenceGrantTo.group",
            "ReferenceGrantTo.kind",
        ],
    );

    let secret = |o: &mut Value, names: Vec<String>, chain| {
        o["data"] = certificate(&names, chain)["data"].take();
    };
    c.field("Secret.data", Secret, &[1000], move |o, size| {
        secret(o, (0..size).map(|i| format!("{i}.a")).collect(), 1);
    });
    c.field("Secret.data", Secret, &[240], move |o, size| {
        secret(o, (0..size).map(|i| hostname(i, 250)).collect(), 1);
    });
    c.field("Secret.data", Secret, &[150], move |o, size| {
        secret(o, vec!["a.org".into()], size);
    });
    c.field("Secret.data", Secret, &[8192], |o, _| {
        o["data"] = large_key().clone();
    });
}

fn policies(c: &mut Cases) {
    use Kind::{BackendTlsPolicy, ConfigMap, HttpRoute, Ingress, Secret, Service};
    c.field("ConfigMap.data", ConfigMap, &[1, 100, 300], |o, size| {
        o["data"]["ca.crt"] = json!(ca_bundle(size));
    });
    c.field("Secret.data", Secret, &[300], |o, size| {
        let ca = base64::engine::general_purpose::STANDARD.encode(ca_bundle(size));
        o["data"]["ca.crt"] = json!(ca);
    });
    c.field(
        "BackendTlsPolicySpec.target_refs",
        BackendTlsPolicy,
        &[1],
        |o, _| {
            each(o, "/spec/targetRefs", |_, t| *t = json!({}));
        },
    );
    c.field(
        "PolicyTargetReference.name",
        BackendTlsPolicy,
        &[253],
        |o, size| {
            each(o, "/spec/targetRefs", |i, t| {
                t["name"] = json!(text(i, size))
            });
        },
    );
    c.field(
        "PolicyTargetReference.section_name",
        BackendTlsPolicy,
        &[253],
        |o, size| {
            each(o, "/spec/targetRefs", |i, t| {
                t["sectionName"] = json!(text(i, size))
            });
        },
    );
    c.fixed(
        "like the name",
        &["PolicyTargetReference.group", "PolicyTargetReference.kind"],
    );
    c.field(
        "BackendTlsValidation.hostname",
        BackendTlsPolicy,
        &[250],
        |o, size| {
            o["spec"]["validation"]["hostname"] = json!(hostname(1, size));
        },
    );
    c.field(
        "BackendTlsValidation.well_known_ca_certificates",
        BackendTlsPolicy,
        &[250],
        |o, size| {
            o["spec"]["validation"]["wellKnownCACertificates"] = json!(text(1, size));
        },
    );
    c.field(
        "BackendTlsValidation.subject_alt_names",
        BackendTlsPolicy,
        &[1000],
        |o, size| {
            o["spec"]["validation"]["subjectAltNames"] = json!(vec![json!({}); size]);
        },
    );
    c.field(
        "PolicyStatus.ancestors",
        BackendTlsPolicy,
        &[16],
        |o, size| {
            let condition = json!({ "type": "Accepted", "status": "True", "reason": "Accepted",
            "message": "", "lastTransitionTime": "2026-01-01T00:00:00Z", "observedGeneration": 1 });
            let ancestor = json!({ "ancestorRef": { "name": "a" }, "controllerName": "other.io/a",
            "conditions": vec![condition; 8] });
            o["status"] = json!({ "ancestors": vec![ancestor; size] });
        },
    );

    /// A Service for each route, with its own policy.
    fn verified(limits: Limits, scheme: &'static str, ca: impl Fn(usize) -> Value) -> Objects {
        let mut config_map = ConfigMap.object(0, 1);
        config_map["metadata"]["name"] = json!("ca");
        let mut objects: Objects = vec![(ConfigMap, text_of(&config_map))];
        for i in 0..limits.routes {
            let mut service = Service.object(i, 1);
            service["spec"]["ports"][0]["appProtocol"] = json!(scheme);
            service["spec"]["clusterIP"] = json!(address(1, i));
            let mut policy = BackendTlsPolicy.object(i, 1);
            policy["spec"]["targetRefs"][0]["name"] = json!(format!("o{i}"));
            policy["spec"]["validation"]["hostname"] = json!(format!("h{i}.org"));
            policy["spec"]["validation"]
                .as_object_mut()
                .unwrap()
                .extend(ca(i).as_object().unwrap().clone());
            let mut route = HttpRoute.object(i, 1);
            let backend = json!({ "name": format!("o{i}"), "port": 1 });
            route["spec"]["rules"][0]["backendRefs"] = json!([backend]);
            objects.extend([
                (Service, text_of(&service)),
                (BackendTlsPolicy, text_of(&policy)),
                (HttpRoute, text_of(&route)),
            ]);
        }
        objects
    }
    let public = json!({ "caCertificateRefs": [], "wellKnownCACertificates": "System" });
    c.together(
        &[
            "BackendTlsValidation.ca_certificate_refs",
            "BackendTlsValidation.hostname",
        ],
        |limits| verified(limits, "http", |_| json!({})),
    );
    c.together(
        &["ServicePort.app_protocol", "BackendTlsValidation.hostname"],
        |limits| verified(limits, "h2c", |_| json!({})),
    );
    c.together(
        &[
            "BackendTlsValidation.well_known_ca_certificates",
            "BackendTlsValidation.hostname",
        ],
        move |limits| verified(limits, "http", |_| public.clone()),
    );
    // Lists of several bundles are copied for each policy.
    c.together(
        &["ConfigMap.data", "BackendTlsValidation.ca_certificate_refs"],
        |limits| {
            let bundle = |i: usize| {
                let mut bundle = ConfigMap.object(i, 1);
                // As many as one backend may have together.
                bundle["data"]["ca.crt"] = json!(ca_bundle(10 + i));
                (ConfigMap, text_of(&bundle))
            };
            let mut objects: Objects = (0..32).map(bundle).collect();
            // A different combination for each policy.
            let references = |i: usize| {
                let bundles = (0..16).map(|j| (i + j * (1 + 2 * (i / 32))) % 32);
                let reference =
                    |b| json!({ "group": "", "kind": "ConfigMap", "name": format!("o{b}") });
                json!({ "caCertificateRefs": bundles.map(reference).collect::<Vec<_>>() })
            };
            objects.extend(verified(limits, "http", references));
            objects
        },
    );
    // Many Services for a rule, which rewrites long prefixes for each of its matches.
    for (is_deep, is_verified) in [(false, false), (true, false), (false, true)] {
        c.together(
            &[
                "HttpRouteRule.backend_refs",
                "HttpPathModifier.replace_prefix_match",
                "HttpPathMatch.value",
            ],
            move |limits| {
                let mut objects = Objects::new();
                // The Services of a rule take about 100 KiB for each match.
                let matches = if is_deep { limits.bytes / (240 * 1024) } else { 1 };
                let count = if is_verified { (limits.routes / 10).min(64) } else { 64 };
                if is_verified {
                    let services = Limits { routes: count, ..limits };
                    let verified = verified(services, "http", |_| json!({}));
                    objects.extend(verified.into_iter().filter(|(kind, _)| *kind != HttpRoute));
                } else {
                    for i in 0..count {
                        let mut service = Service.object(i, 1);
                        service["spec"]["clusterIP"] = json!(address(1, i));
                        objects.push((Service, text_of(&service)));
                    }
                }
                objects.extend(fill(limits, HttpRoute, |i| {
                    let mut route = HttpRoute.object(i, matches);
                    let path = json!({
                        "type": "ReplacePrefixMatch", "replacePrefixMatch": format!("/{}", text(i, 1000))
                    });
                    filter(&mut route, "URLRewrite", "urlRewrite", json!({ "path": path }));
                    each(&mut route, MATCHES, |j, m| {
                        m["path"]["value"] = json!(format!("/{}", text(j, 1000)));
                    });
                    let to = |j| json!({ "name": format!("o{j}"), "port": 1 });
                    let backends: Vec<Value> = (0..count).map(to).collect();
                    route["spec"]["rules"][0]["backendRefs"] = json!(backends);
                    route
                }));
                objects
            },
        );
    }
    for (field, count) in [
        ("axle.io/backend-ca-secret", 1),
        ("axle.io/backend-server-name", 1),
    ] {
        c.field(field, Ingress, &[count], move |o, _| {
            let i = o["metadata"]["name"].as_str().unwrap()[1..].to_string();
            annotate(o, "axle.io/backend-server-name", format!("h{i}.org"));
            if field == "axle.io/backend-ca-secret" {
                annotate(o, field, "ca".into());
            }
        });
    }
}

fn gateways(c: &mut Cases) {
    use Kind::Gateway;
    const LISTENERS: &str = "/spec/listeners";
    c.field(
        "GatewaySpec.gateway_class_name",
        Gateway,
        &[253],
        |o, size| {
            o["spec"]["gatewayClassName"] = json!(text(1, size));
        },
    );
    c.field("GatewaySpec.listeners", Gateway, &[1], |o, _| {
        each(o, LISTENERS, |i, l| {
            *l = json!({ "name": i.to_string(), "port": 80, "protocol": "HTTP" });
        });
    });
    c.field("GatewayListener.name", Gateway, &[253], |o, size| {
        each(o, LISTENERS, |i, l| l["name"] = json!(text(i, size)));
    });
    c.field("GatewayListener.hostname", Gateway, &[250], |o, size| {
        let name = o["metadata"]["name"].as_str().unwrap()[1..].parse::<usize>();
        let first = name.unwrap() * 64;
        each(o, LISTENERS, |i, l| {
            l["hostname"] = json!(hostname(first + i, size))
        });
    });
    let refs = |o: &mut Value, make: &dyn Fn(usize) -> Value| {
        each(o, LISTENERS, |_, l| {
            l["protocol"] = json!("HTTPS");
            l["port"] = json!(443);
            let refs: Vec<Value> = (0..64).map(make).collect();
            l["tls"] = json!({ "certificateRefs": refs });
        });
    };
    c.field(
        "GatewayTlsConfig.certificate_refs",
        Gateway,
        &[1],
        move |o, _| {
            refs(o, &|_| json!({ "name": "cert" }));
        },
    );
    c.field(
        "SecretObjectReference.name",
        Gateway,
        &[253],
        move |o, size| {
            refs(o, &|i| json!({ "name": text(i, size) }));
        },
    );
    c.field(
        "SecretObjectReference.namespace",
        Gateway,
        &[63],
        move |o, size| {
            refs(
                o,
                &|i| json!({ "name": "cert", "namespace": text(i, size) }),
            );
        },
    );
    c.field(
        "SecretObjectReference.group",
        Gateway,
        &[253],
        move |o, size| {
            refs(o, &|i| json!({ "name": "cert", "group": text(i, size) }));
        },
    );
    c.field(
        "SecretObjectReference.kind",
        Gateway,
        &[63],
        move |o, size| {
            refs(o, &|i| json!({ "name": "cert", "kind": text(i, size) }));
        },
    );
    c.field("AllowedRoutes.kinds", Gateway, &[8], |o, size| {
        each(o, LISTENERS, |_, l| {
            l["allowedRoutes"] = json!({ "kinds": vec![json!({ "kind": "" }); size] });
        });
    });
    c.field("RouteGroupKind.group", Gateway, &[253], |o, size| {
        each(o, LISTENERS, |_, l| {
            let kind = |i| json!({ "group": text(i, size), "kind": "HTTPRoute" });
            l["allowedRoutes"] = json!({ "kinds": (0..8).map(kind).collect::<Vec<_>>() });
        });
    });
    c.fixed("like its group", &["RouteGroupKind.kind"]);
    let select = |o: &mut Value, selector: Value| {
        each(o, LISTENERS, |_, l| {
            let namespaces = json!({ "from": "Selector", "selector": selector });
            l["allowedRoutes"] = json!({ "namespaces": namespaces });
        });
    };
    c.field(
        "LabelSelector.match_labels",
        Gateway,
        &[250],
        move |o, size| {
            let labels = (0..size).map(|i| (i.to_string(), json!("")));
            let labels: serde_json::Map<String, Value> = labels.collect();
            select(o, json!({ "matchLabels": labels }));
        },
    );
    c.field(
        "LabelSelector.match_expressions",
        Gateway,
        &[250],
        move |o, size| {
            let expressions = vec![json!({ "key": "", "operator": "Exists" }); size];
            select(o, json!({ "matchExpressions": expressions }));
        },
    );
    c.field(
        "LabelSelectorRequirement.values",
        Gateway,
        &[250],
        move |o, size| {
            let expression = json!({ "key": "a", "operator": "In", "values": vec!["a"; size] });
            select(o, json!({ "matchExpressions": [expression] }));
        },
    );
    c.field(
        "LabelSelectorRequirement.key",
        Gateway,
        &[316],
        move |o, size| {
            let expression = |i| json!({ "key": text(i, size), "operator": "Exists" });
            let expressions: Vec<Value> = (0..16).map(expression).collect();
            select(o, json!({ "matchExpressions": expressions }));
        },
    );
    c.fixed("like the key", &["LabelSelectorRequirement.operator"]);

    let references = |size: usize| {
        let reference = |i| json!({ "group": "", "kind": "ConfigMap", "name": text(i, 253) });
        json!((0..size).map(reference).collect::<Vec<_>>())
    };
    c.field(
        "FrontendTls.per_port",
        Gateway,
        &[1, 1000],
        move |o, size| {
            let port = |i| json!({ "port": i + 1, "tls": {} });
            let ports: Vec<Value> = (0..size).map(port).collect();
            o["spec"]["tls"] = json!({ "frontend": { "default": {}, "perPort": ports } });
        },
    );
    c.field("FrontendValidation.ca_certificate_refs", Gateway, &[16], move |o, size| {
        let port = |i| json!({
            "port": i + 1, "tls": { "validation": { "caCertificateRefs": references(size) } }
        });
        let ports: Vec<Value> = (0..64).map(port).collect();
        o["spec"]["tls"] = json!({ "frontend": { "default": {}, "perPort": ports } });
    });
    c.field("FrontendValidation.mode", Gateway, &[4000], |o, size| {
        let validation = json!({ "caCertificateRefs": [], "mode": text(1, size) });
        o["spec"]["tls"] = json!({ "frontend": { "default": { "validation": validation } } });
    });
    c.field(
        "GatewayTlsConfig.frontend_validation",
        Gateway,
        &[16],
        move |o, size| {
            each(o, LISTENERS, |_, l| {
                l["tls"] =
                    json!({ "frontendValidation": { "caCertificateRefs": references(size) } });
            });
        },
    );
    // Each hostname has a CA of its own, and routes.
    c.together(
        &["ConfigMap.data", "GatewayTlsConfig.frontend_validation"],
        |limits| {
            let mut secret = Kind::Secret.object(0, 1);
            secret["metadata"]["name"] = json!("cert");
            let mut objects = vec![(Kind::Secret, text_of(&secret))];
            for i in 0..limits.routes.min(300) {
                let mut ca = Kind::ConfigMap.object(i, 1);
                ca["data"]["ca.crt"] = json!(ca_certificate(i));
                objects.push((Kind::ConfigMap, text_of(&ca)));
            }
            // A listener counts like each of its routes, and with 8 KiB of the settings. The routes come last
            // and need the rest of them.
            for i in 0..limits.routes / 150 {
                let mut gateway = Gateway.object(i, 60);
                each(&mut gateway, LISTENERS, |j, l| {
                    let ca = format!("o{}", (i * 60 + j) % 300);
                    let reference = json!({ "group": "", "kind": "ConfigMap", "name": ca });
                    l["protocol"] = json!("HTTPS");
                    l["port"] = json!(443);
                    l["tls"] = json!({
                        "certificateRefs": [{ "name": "cert" }],
                        "frontendValidation": { "caCertificateRefs": [reference] }
                    });
                });
                let mut route = Kind::HttpRoute.object(i, 1);
                route["spec"]["parentRefs"] = json!([{ "name": format!("o{i}") }]);
                route["spec"]["hostnames"] = json!([]);
                objects.extend([
                    (Gateway, text_of(&gateway)),
                    (Kind::HttpRoute, text_of(&route)),
                ]);
            }
            objects
        },
    );
}

/// A filter of the first rule, which applies to all of its matches.
fn filter(o: &mut Value, filter_type: &str, key: &str, value: Value) {
    let mut filter = json!({ "type": filter_type });
    filter[key] = value;
    let rule = &mut o["spec"]["rules"][0];
    match rule["filters"].as_array_mut() {
        Some(filters) => filters.push(filter),
        None => rule["filters"] = json!([filter]),
    }
}

fn routes(c: &mut Cases) {
    use Kind::*;
    let parents = |o: &mut Value, make: &dyn Fn(usize) -> Value| {
        let parents = (0..32).map(|i| {
            let mut parent = json!({ "name": "gw", "namespace": "infra", "sectionName": "web" });
            // The first one takes the route.
            let changed = if i == 0 { json!({}) } else { make(i) };
            let changed = changed.as_object().unwrap().clone();
            parent.as_object_mut().unwrap().extend(changed);
            parent
        });
        o["spec"]["parentRefs"] = json!(parents.collect::<Vec<_>>());
    };
    for (kind, fields) in [
        (
            HttpRoute,
            ["HttpRouteSpec.parent_refs", "HttpRouteSpec.hostnames"],
        ),
        (
            GrpcRoute,
            ["GrpcRouteSpec.parent_refs", "GrpcRouteSpec.hostnames"],
        ),
    ] {
        c.field(fields[0], kind, &[1], move |o, _| {
            parents(o, &|i| json!({ "sectionName": format!("l{i}") }));
        });
        c.field(fields[1], kind, &[5, 250], |o, size| {
            let name = o["metadata"]["name"].as_str().unwrap()[1..].parse::<usize>();
            let first = name.unwrap() * 64;
            let hostnames = (first..first + 64).map(|i| hostname(i, size));
            o["spec"]["hostnames"] = json!(hostnames.collect::<Vec<_>>());
            // Each of them counts for each match.
            let matches = o.pointer_mut(MATCHES).unwrap().as_array_mut().unwrap();
            matches.truncate((matches.len() / 64).max(1));
        });
    }
    c.field(
        "ParentReference.section_name",
        HttpRoute,
        &[253],
        move |o, size| {
            parents(o, &|i| json!({ "sectionName": text(i, size) }));
        },
    );
    c.field("ParentReference.name", HttpRoute, &[253], move |o, size| {
        parents(o, &|i| json!({ "name": text(i, size) }));
    });
    c.field(
        "ParentReference.namespace",
        HttpRoute,
        &[63],
        move |o, size| {
            parents(o, &|i| json!({ "namespace": text(i, size) }));
        },
    );
    c.field(
        "ParentReference.group",
        HttpRoute,
        &[253],
        move |o, size| {
            parents(o, &|i| json!({ "group": text(i, size) }));
        },
    );
    c.field("ParentReference.kind", HttpRoute, &[63], move |o, size| {
        parents(o, &|i| json!({ "kind": text(i, size) }));
    });
    c.field("HttpRouteStatus.parents", HttpRoute, &[32], |o, size| {
        let condition = json!({ "type": "Accepted", "status": "True", "reason": "Accepted",
            "message": "", "lastTransitionTime": "2026-01-01T00:00:00Z", "observedGeneration": 1 });
        let parent = json!({ "parentRef": { "name": "a" }, "controllerName": "other.io/a",
            "conditions": vec![condition; 8] });
        o["status"] = json!({ "parents": vec![parent; size] });
    });

    c.field("HttpRouteSpec.rules", HttpRoute, &[1], |o, _| {
        let count = o.pointer(MATCHES).unwrap().as_array().unwrap().len();
        o["spec"]["rules"] = json!(vec![json!({}); count]);
    });
    c.field("GrpcRouteSpec.rules", GrpcRoute, &[1], |o, _| {
        let count = o.pointer(MATCHES).unwrap().as_array().unwrap().len();
        o["spec"]["rules"] = json!(vec![json!({}); count]);
    });
    c.field("HttpRouteRule.matches", HttpRoute, &[1], |o, _| {
        each(o, MATCHES, |_, m| *m = json!({}));
    });
    c.field("GrpcRouteRule.matches", GrpcRoute, &[1], |o, _| {
        each(o, MATCHES, |_, m| *m = json!({}));
    });
    c.field("HttpPathMatch.value", HttpRoute, &[1000], |o, size| {
        each(o, MATCHES, |i, m| {
            m["path"]["value"] = json!(format!("/{}", text(i, size)));
        });
    });
    c.field("GrpcMethodMatch.service", GrpcRoute, &[250], |o, size| {
        each(o, MATCHES, |i, m| {
            m["method"]["service"] = json!(text(i, size))
        });
    });
    c.field("GrpcMethodMatch.method", GrpcRoute, &[250], |o, size| {
        each(o, MATCHES, |i, m| {
            m["method"]["method"] = json!(text(i, size))
        });
    });
    c.field(
        "HttpRouteMatch.headers",
        HttpRoute,
        &[16, 150],
        |o, size| {
            each(o, MATCHES, |_, m| m["headers"] = json!(headers(size, 1)));
        },
    );
    c.field(
        "GrpcRouteMatch.headers",
        GrpcRoute,
        &[16, 150],
        |o, size| {
            each(o, MATCHES, |_, m| m["headers"] = json!(headers(size, 1)));
        },
    );
    c.field(
        "HttpHeaderMatch.value",
        HttpRoute,
        &[1000, 4000],
        |o, size| {
            each(o, MATCHES, |_, m| m["headers"] = json!(headers(1, size)));
        },
    );
    c.field("HttpHeaderMatch.name", HttpRoute, &[250], |o, size| {
        each(o, MATCHES, |_, m| {
            let header = |i| json!({ "name": text(i, size), "value": "" });
            m["headers"] = json!((0..16).map(header).collect::<Vec<_>>());
        });
    });
    c.field(
        "HttpRouteMatch.query_params",
        HttpRoute,
        &[16, 150],
        |o, size| {
            each(o, MATCHES, |_, m| {
                m["queryParams"] = json!(headers(size, 1))
            });
        },
    );
    c.field(
        "HttpQueryParamMatch.value",
        HttpRoute,
        &[1000],
        |o, size| {
            each(o, MATCHES, |_, m| {
                m["queryParams"] = json!(headers(4, size))
            });
        },
    );
    c.field("HttpQueryParamMatch.name", HttpRoute, &[250], |o, size| {
        each(o, MATCHES, |_, m| {
            let param = |i| json!({ "name": text(i, size), "value": "" });
            m["queryParams"] = json!((0..16).map(param).collect::<Vec<_>>());
        });
    });

    for (kind, fields) in [
        (
            HttpRoute,
            ["HttpRouteRule.filters", "HttpRouteRule.backend_refs"],
        ),
        (
            GrpcRoute,
            ["GrpcRouteRule.filters", "GrpcRouteRule.backend_refs"],
        ),
    ] {
        c.field(fields[0], kind, &[1000], |o, size| {
            o["spec"]["rules"][0]["filters"] = json!(vec![json!({ "type": "" }); size]);
        });
        c.field(fields[1], kind, &[64], |o, size| {
            let backends = vec![json!({ "name": "app", "port": 80 }); size];
            o["spec"]["rules"][0]["backendRefs"] = json!(backends);
        });
    }
    const MODIFIERS: [(&str, &str); 2] = [
        ("RequestHeaderModifier", "requestHeaderModifier"),
        ("ResponseHeaderModifier", "responseHeaderModifier"),
    ];
    for kind in [HttpRoute, GrpcRoute] {
        c.field("HttpHeaderFilter.set", kind, &[250], |o, size| {
            for (name, key) in MODIFIERS {
                filter(o, name, key, json!({ "set": headers(size, 1) }));
            }
        });
        c.field("HttpHeaderFilter.add", kind, &[250], |o, size| {
            for (name, key) in MODIFIERS {
                filter(o, name, key, json!({ "add": headers(size, 1) }));
            }
        });
        c.field("HttpHeaderFilter.remove", kind, &[350], |o, size| {
            let names: Vec<String> = (0..size).map(|i| format!("a{i}")).collect();
            for (name, key) in MODIFIERS {
                filter(o, name, key, json!({ "remove": names }));
            }
        });
    }
    c.field("HttpHeader.value", HttpRoute, &[2000, 4000], |o, size| {
        for (name, key) in MODIFIERS {
            filter(o, name, key, json!({ "add": headers(1, size) }));
        }
    });
    c.field("HttpHeader.name", HttpRoute, &[250], |o, size| {
        let header = |i| json!({ "name": text(i, size), "value": "" });
        let add: Vec<Value> = (0..8).map(header).collect();
        for (name, key) in MODIFIERS {
            filter(o, name, key, json!({ "add": add }));
        }
    });
    c.field(
        "HttpRequestRedirectFilter.hostname",
        HttpRoute,
        &[250],
        |o, size| {
            let redirect = json!({ "hostname": hostname(1, size) });
            filter(o, "RequestRedirect", "requestRedirect", redirect);
            o["spec"]["rules"][0]["backendRefs"] = json!([]);
        },
    );
    c.field(
        "HttpUrlRewriteFilter.hostname",
        HttpRoute,
        &[250],
        |o, size| {
            let rewrite = json!({ "hostname": hostname(1, size) });
            filter(o, "URLRewrite", "urlRewrite", rewrite);
        },
    );
    c.field("HttpPathModifier.replace_full_path", HttpRoute, &[1000], |o, size| {
        let path = json!({ "type": "ReplaceFullPath", "replaceFullPath": format!("/{}", text(1, size)) });
        filter(o, "URLRewrite", "urlRewrite", json!({ "path": path }));
    });
    c.field("HttpPathModifier.replace_prefix_match", HttpRoute, &[1000], |o, size| {
        let path = json!({ "type": "ReplacePrefixMatch", "replacePrefixMatch": format!("/{}", text(1, size)) });
        filter(o, "URLRewrite", "urlRewrite", json!({ "path": path }));
    });
    c.field(
        "BackendObjectReference.name",
        HttpRoute,
        &[63],
        |o, size| {
            let backend = json!({ "name": text(1, size), "port": 80 });
            filter(
                o,
                "RequestMirror",
                "requestMirror",
                json!({ "backendRef": backend }),
            );
        },
    );
    c.fixed(
        "like the name",
        &[
            "BackendObjectReference.group",
            "BackendObjectReference.kind",
            "BackendObjectReference.namespace",
        ],
    );

    let backends = |o: &mut Value, make: &dyn Fn(usize) -> Value| {
        o["spec"]["rules"][0]["backendRefs"] = json!((0..64).map(make).collect::<Vec<_>>());
    };
    c.field("HttpBackendRef.name", HttpRoute, &[63], move |o, size| {
        backends(o, &|i| json!({ "name": text(i, size), "port": 80 }));
    });
    c.field(
        "HttpBackendRef.namespace",
        HttpRoute,
        &[63],
        move |o, size| {
            backends(o, &|i| json!({ "name": "app", "namespace": text(i, size) }));
        },
    );
    c.field("HttpBackendRef.group", HttpRoute, &[250], move |o, size| {
        backends(o, &|i| json!({ "name": "app", "group": text(i, size) }));
    });
    c.field("HttpBackendRef.kind", HttpRoute, &[63], move |o, size| {
        backends(o, &|i| json!({ "name": "app", "kind": text(i, size) }));
    });
    c.field("HttpBackendRef.weight", HttpRoute, &[1], move |o, _| {
        backends(
            o,
            &|i| json!({ "name": "app", "port": 80, "weight": 999_983 - i }),
        );
    });
    c.field(
        "HttpBackendRef.filters",
        HttpRoute,
        &[16],
        move |o, size| {
            backends(
                o,
                &|_| json!({ "name": "app", "filters": vec![json!({}); size] }),
            );
        },
    );
    c.field(
        "HttpRouteTimeouts.request",
        HttpRoute,
        &[4000],
        |o, size| {
            o["spec"]["rules"][0]["timeouts"] = json!({ "request": text(1, size) });
        },
    );
    c.field(
        "HttpRouteTimeouts.backend_request",
        HttpRoute,
        &[4000],
        |o, size| {
            o["spec"]["rules"][0]["timeouts"] = json!({ "backendRequest": text(1, size) });
        },
    );
}

/// A Service with addresses in the namespace, which are fewer than count as a route.
fn addresses(service: &str, count: usize) -> (Kind, Arc<str>) {
    let mut slice = Kind::EndpointSlice.object(1, count);
    slice["metadata"]["name"] = json!(format!("slice-{service}"));
    slice["metadata"]["labels"]["kubernetes.io/service-name"] = json!(service);
    slice["ports"] = json!([]);
    (Kind::EndpointSlice, text_of(&slice))
}

fn pairs(c: &mut Cases) {
    use Kind::*;
    fn service(name: &str, ports: usize) -> (Kind, Arc<str>) {
        let mut object = Service.object(1, ports);
        object["metadata"]["name"] = json!(name);
        (Service, text_of(&object))
    }

    for shape in ["wide", "deep"] {
        let rewrite = move |with_mirror: bool, limits: Limits| {
            let entries = if shape == "deep" {
                limits.per_object()
            } else {
                1
            };
            let mut objects = vec![service("many", 1)];
            objects.push(addresses("many", 63));
            objects.extend(fill(limits, HttpRoute, |i| {
                let mut route = HttpRoute.object(i, entries);
                let path = json!({ "type": "ReplaceFullPath", "replaceFullPath": format!("/{}", text(i, 1000)) });
                filter(&mut route, "URLRewrite", "urlRewrite", json!({ "path": path }));
                let backend = json!({ "name": "many", "port": 1 });
                route["spec"]["rules"][0]["backendRefs"] = json!([backend]);
                if with_mirror {
                    let mirror = json!({ "backendRef": backend });
                    filter(&mut route, "RequestMirror", "requestMirror", mirror);
                }
                route
            }));
            objects
        };
        for (with_mirror, name) in [
            (
                false,
                "HttpPathModifier.replace_full_path x EndpointSliceEndpoint.addresses",
            ),
            (
                true,
                "HttpRequestMirrorFilter.backend_ref x EndpointSliceEndpoint.addresses",
            ),
        ] {
            c.cases.push(Case {
                fields: Vec::new(),
                name: format!("{name} {shape}"),
                make: Box::new(move |limits| rewrite(with_mirror, limits)),
                is_served: true,
            });
        }
    }
    // Each port of a Service has a list of addresses of its own.
    c.together(
        &["ServiceSpec.ports", "EndpointSliceEndpoint.addresses"],
        |limits| {
            let mut objects = Vec::new();
            for s in 0..5 {
                let name = format!("many{s}");
                objects.push(service(&name, 1000));
                objects.push(addresses(&name, 63));
            }
            objects.extend(fill(limits, Ingress, |i| {
                let mut ingress = Ingress.object(i, limits.per_object());
                each(&mut ingress, PATHS, |j, p| {
                    let port = json!({ "number": 1 + (i * limits.per_object() + j) % 1000 });
                    let backend = json!({ "name": format!("many{}", i % 5), "port": port });
                    p["backend"]["service"] = backend;
                });
                ingress
            }));
            objects
        },
    );
    // Weights that have no common divisor.
    c.together(
        &["HttpBackendRef.weight", "EndpointSliceEndpoint.addresses"],
        |limits| {
            let mut objects = Vec::new();
            for s in 0..64usize {
                let name = format!("many{s}");
                objects.push(service(&name, 1));
                objects.push(addresses(&name, 63 * limits.bytes / DEFAULT.bytes));
            }
            objects.extend(fill(limits, HttpRoute, |i| {
                let mut route = HttpRoute.object(i, 1);
                let backend = |s: usize| {
                    json!({ "name": format!("many{s}"), "port": 1, "weight": 999_983 - i - 7 * s })
                };
                let backends: Vec<Value> = (0..64).map(backend).collect();
                route["spec"]["rules"][0]["backendRefs"] = json!(backends);
                route
            }));
            objects
        },
    );
    // Different Services share requests for each match, as the replacement depends on its path.
    c.together(
        &[
            "HttpPathModifier.replace_prefix_match",
            "HttpRouteRule.backend_refs",
        ],
        |limits| {
            let mut objects: Objects = (0..64).map(|s| service(&format!("many{s}"), 1)).collect();
            objects.extend((0..64).map(|s| addresses(&format!("many{s}"), 1)));
            objects.extend(fill(limits, HttpRoute, |i| {
                let mut route = HttpRoute.object(i, 2);
                let backend = |s: usize| json!({ "name": format!("many{s}"), "port": 1 });
                let backends: Vec<Value> = (0..16).map(|s| backend(s + i % 48)).collect();
                route["spec"]["rules"][0]["backendRefs"] = json!(backends);
                let path = json!({ "type": "ReplacePrefixMatch", "replacePrefixMatch": "" });
                filter(
                    &mut route,
                    "URLRewrite",
                    "urlRewrite",
                    json!({ "path": path }),
                );
                route
            }));
            objects
        },
    );
    for (count, shape) in [(16, "many"), (2, "few")] {
        let make = move |limits: Limits| {
            fill(limits, HttpRoute, |i| {
                let mut route = HttpRoute.object(i, 1);
                for _ in 0..count {
                    let mirror = json!({ "backendRef": { "name": "app", "port": 80 } });
                    filter(&mut route, "RequestMirror", "requestMirror", mirror);
                }
                route
            })
        };
        c.cases.push(Case {
            fields: Vec::new(),
            name: format!("HttpRouteRule.filters x HttpRouteFilter.request_mirror {shape}"),
            make: Box::new(make),
            is_served: true,
        });
    }
    // Every parentRef matches all listeners, and each of them all hostnames.
    for shape in ["shared", "own"] {
        let make = move |limits: Limits| {
            let gateway = if shape == "own" { "evil" } else { "infra" };
            let mut objects = Vec::new();
            if shape == "own" {
                let mut own = Gateway.object(1, 64);
                own["metadata"]["name"] = json!("gw");
                each(&mut own, "/spec/listeners", |i, l| {
                    l["hostname"] = json!(format!("*.{}", ["x"; 64][i..].join(".")));
                });
                objects.push((Gateway, text_of(&own)));
            }
            objects.extend(fill(limits, HttpRoute, |i| {
                let mut route = HttpRoute.object(i, 1);
                let parent = |_| json!({ "name": "gw", "namespace": gateway });
                route["spec"]["parentRefs"] = json!((0..32).map(parent).collect::<Vec<_>>());
                let suffix = vec!["x"; 64].join(".");
                let hostname = |j| format!("h{}.{suffix}", i * 64 + j);
                // With more, not even one route fits if all listeners match.
                let count = if shape == "own" { 4 } else { 64 };
                let count = (count * limits.routes / DEFAULT.routes).max(1);
                route["spec"]["hostnames"] = json!((0..count).map(hostname).collect::<Vec<_>>());
                route
            }));
            objects
        };
        c.cases.push(Case {
            fields: Vec::new(),
            name: format!("HttpRouteSpec.parent_refs x GatewaySpec.listeners x HttpRouteSpec.hostnames {shape}"),
            make: Box::new(make),
            is_served: true,
        });
    }
    // As much as possible of everything that is kept for each route, and Secrets for the rest.
    c.together(
        &[
            "IngressRule.host",
            "HttpIngressPath.path",
            "axle.io/add-prefix",
            "Secret.data",
        ],
        |limits| {
            let mut objects: Objects = (0..limits.routes)
                .map(|i| {
                    let mut ingress = Ingress.object(i, 1);
                    ingress["spec"]["rules"][0]["host"] = json!(hostname(i, 250));
                    each(&mut ingress, PATHS, |_, p| {
                        p["path"] = json!(format!("/{}", text(i, 1000)));
                    });
                    annotate(
                        &mut ingress,
                        "axle.io/add-prefix",
                        format!("/{}", text(1, 1000)),
                    );
                    annotate(&mut ingress, "axle.io/rate-limit-rps", "10".into());
                    (Ingress, text_of(&ingress))
                })
                .collect();
            let names: Vec<String> = (0..240).map(|i| hostname(i, 250)).collect();
            objects.extend(fill(limits, Secret, |i| {
                let mut secret = Secret.object(i, 1);
                secret["data"] = certificate(&names, 1)["data"].take();
                secret
            }));
            objects
        },
    );
    // Names of certificates, and hosts that are served with them.
    c.together(&["Secret.data", "IngressSpec.tls"], |limits| {
        let mut objects = Vec::new();
        let count = limits.bytes / 90_000;
        for s in 0..count {
            let names: Vec<String> = (0..240).map(|i| hostname(s * 1000 + i, 250)).collect();
            let mut secret = Secret.object(s, 1);
            secret["data"] = certificate(&names, 1)["data"].take();
            let mut ingress = Ingress.object(s, 1);
            ingress["spec"]["tls"] = json!([{ "secretName": format!("o{s}") }]);
            objects.extend([(Secret, text_of(&secret)), (Ingress, text_of(&ingress))]);
        }
        objects
    });
    c.together(
        &["HttpPathMatch.value", "HttpRouteSpec.hostnames"],
        |limits| {
            fill(limits, HttpRoute, |i| {
                let mut route = HttpRoute.object(i, 4);
                each(&mut route, MATCHES, |j, m| {
                    m["path"]["value"] = json!(format!("/{}", text(j, 1000)));
                });
                let hostnames = (0..64).map(|j| hostname(i * 64 + j, 250));
                route["spec"]["hostnames"] = json!(hostnames.collect::<Vec<_>>());
                route
            })
        },
    );
}

/// Every field and annotation needs a case or a reason, so that a new one is not forgotten.
#[test]
fn every_field_of_an_object_has_a_case() {
    let cases = cases();
    let with_case = cases.cases.iter().flat_map(|case| &case.fields);
    let covered: BTreeSet<&str> = with_case.chain(&cases.fixed).copied().collect();
    let fields = OBJECT_FIELDS
        .iter()
        .flat_map(|(ty, fields)| fields.iter().map(move |field| format!("{ty}.{field}")));
    let known: BTreeSet<String> = fields
        .chain(USED_ANNOTATIONS.iter().map(|key| key.to_string()))
        .collect();
    let known: BTreeSet<&str> = known.iter().map(String::as_str).collect();
    let missing: Vec<_> = known.difference(&covered).collect();
    assert!(missing.is_empty(), "fields without a case: {missing:?}");
    let unknown: Vec<_> = covered.difference(&known).collect();
    assert!(unknown.is_empty(), "cases without a field: {unknown:?}");
}

/// A Kubernetes API that serves fixed lists, and changes on demand.
#[derive(Default)]
struct Api {
    lists: Mutex<HashMap<String, Vec<Arc<str>>>>,
    watches: Mutex<Vec<(String, mpsc::UnboundedSender<String>)>>,
    /// Generation in the last status of the object that shows when a configuration is in use.
    observed: AtomicU64,
    /// How often a status of an Ingress was written.
    ingress_statuses: AtomicU64,
}

impl Api {
    async fn serve(self: Arc<Self>, servers: &mut JoinSet<()>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        servers.spawn(async move {
            let mut connections = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                connections.spawn(Arc::clone(&self).connection(stream));
            }
        });
        format!("http://{address}")
    }

    async fn connection(self: Arc<Self>, stream: TcpStream) -> Option<()> {
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        loop {
            let mut request = String::new();
            reader.read_line(&mut request).await.ok()?;
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.ok()? == 0 {
                    return None;
                }
                let line = line.trim().to_ascii_lowercase();
                if line.is_empty() {
                    break;
                }
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().ok()?;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).await.ok()?;
            let target = request.split(' ').nth(1)?.to_string();
            let (path, query) = target.split_once('?').unwrap_or((&target, ""));
            let param = |name: &str| {
                let value = query.split('&').find_map(|p| p.strip_prefix(name));
                value.and_then(|v| v.parse::<usize>().ok())
            };
            if query.contains("watch=true") {
                let (sender, mut events) = mpsc::unbounded_channel();
                self.watches.lock().push((path.to_string(), sender));
                let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
                writer.write_all(head.as_bytes()).await.ok()?;
                while let Some(event) = events.recv().await {
                    let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                    writer.write_all(chunk.as_bytes()).await.ok()?;
                }
                writer.write_all(b"0\r\n\r\n").await.ok()?;
                continue;
            }
            let mut status = "200 OK";
            let one = query.strip_prefix("fieldSelector=metadata.name%3D");
            let body = if let Some(name) = one.filter(|query| !query.contains('&')) {
                let name = json!(name);
                let metadata = format!(r#""name":{name}"#);
                let is_wanted = |object: &&Arc<str>| object.contains(&metadata);
                let lists = self.lists.lock();
                let ingresses = lists.get(&Kind::Ingress.path());
                let ingresses = ingresses.filter(|_| path.ends_with("/ingresses"));
                match ingresses.and_then(|list| list.iter().find(is_wanted)) {
                    Some(ingress) => format!(r#"{{"items":[{ingress}]}}"#),
                    // Of the others, nobody else writes the status.
                    None => format!(r#"{{"items":[{{"metadata":{{"name":{name}}}}}]}}"#),
                }
            } else if request.starts_with("GET") {
                let lists = self.lists.lock();
                match lists.get(path) {
                    Some(items) => {
                        let (start, limit) = (param("continue=").unwrap_or(0), param("limit="));
                        let end = items.len().min(start + limit.unwrap_or(500));
                        let next = match end < items.len() {
                            true => format!(r#","continue":"{end}""#),
                            false => String::new(),
                        };
                        let items = items[start..end].join(",");
                        format!(
                            r#"{{"metadata":{{"resourceVersion":"1"{next}}},"items":[{items}]}}"#
                        )
                    }
                    None => {
                        status = "404 Not Found";
                        "{}".into()
                    }
                }
            } else {
                if path.contains("/httproutes/marker/") {
                    let body: Value = serde_json::from_slice(&body).ok()?;
                    let condition = &body["status"]["parents"][0]["conditions"][0];
                    let generation = condition["observedGeneration"].as_u64()?;
                    self.observed.store(generation, Ordering::Release);
                }
                if path.contains("/ingresses/") {
                    self.ingress_statuses.fetch_add(1, Ordering::Release);
                }
                "{}".into()
            };
            let length = body.len();
            let response = format!("HTTP/1.1 {status}\r\ncontent-length: {length}\r\n\r\n{body}");
            writer.write_all(response.as_bytes()).await.ok()?;
        }
    }

    fn emit(&self, path: &str, event: Value) {
        for (watched, events) in self.watches.lock().iter() {
            if watched == path {
                let _ = events.send(format!("{event}\n"));
            }
        }
    }
}

/// A route of the operator, whose status tells which configuration is in use.
pub(crate) fn marker(generation: u64) -> Value {
    let mut route = Kind::HttpRoute.object(0, 1);
    route["metadata"]["name"] = json!("marker");
    route["metadata"]["namespace"] = json!("infra");
    route["metadata"]["generation"] = json!(generation);
    route["metadata"]["creationTimestamp"] = json!("2026-01-01T00:00:00Z");
    route["spec"]["hostnames"] = json!(["marker1.org", format!("marker{generation}.org")]);
    route["spec"]["rules"][0]["timeouts"] = json!({ "request": "3600s" });
    route["spec"]["rules"][0]["matches"] = json!([]);
    route
}

/// The measured process, with its kubeconfig and log.
struct Child(std::process::Child, [std::path::PathBuf; 2]);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        for file in &self.1 {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// What happens in a measured process, besides reading and using the objects.
#[derive(Clone, Copy, PartialEq)]
enum Traffic {
    None,
    /// Requests that wait for an answer, and others that read the metrics all the time.
    WaitingAndScrapes(usize),
}

struct Measured {
    /// Peaks in MiB: after the first load, with a second configuration next to the first one, and after
    /// all objects were read again.
    peaks: [f64; 3],
    /// What it holds after that.
    kept: f64,
    log: String,
    routes: usize,
}

/// None that the system gives to connections, as there are thousands of them meanwhile.
pub(crate) fn free_port() -> u16 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let start = u64::from(std::process::id()) * 7;
    let mut ports = std::iter::repeat_with(|| {
        let port = 20_000 + (start + NEXT.fetch_add(1, Ordering::Relaxed)) % 10_000;
        port as u16
    });
    let is_free = |port: &u16| std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok();
    ports.find(is_free).unwrap()
}

/// Closed connections must not stay in TIME_WAIT, or so many of them use up the ports of the machine.
async fn connect(port: u16) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.set_zero_linger()?;
    Ok(stream)
}

/// Accepts requests, and never answers them.
async fn slow_backend(servers: &mut JoinSet<()>) -> (u16, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let arrived = Arc::new(AtomicU64::new(0));
    let count = Arc::clone(&arrived);
    servers.spawn(async move {
        let mut kept = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            let _ = stream.set_zero_linger();
            kept.push(stream);
        }
    });
    (port, arrived)
}

/// Read the metrics, and count the routes in them.
async fn scrape(port: u16) -> std::io::Result<usize> {
    let mut stream = connect(port).await?;
    let request = "GET /__metrics HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).await?;
    let mut lines = BufReader::new(stream).lines();
    let mut routes = 0;
    while let Some(line) = lines.next_line().await? {
        routes += usize::from(line.starts_with("axle_endpoint_duration_seconds_sum"));
    }
    Ok(routes)
}

/// `axle kube` with a namespace `evil`, next to one of the operator with a Gateway and a slow backend.
pub(crate) struct Axle {
    child: Child,
    api: Arc<Api>,
    /// They end with this, and what they serve is freed.
    _servers: JoinSet<()>,
    pub(crate) http_port: u16,
    admin_port: u16,
    /// Requests at the slow backend.
    arrived: Arc<AtomicU64>,
}

impl Axle {
    pub(crate) async fn start(
        limits: Limits,
        objects: Objects,
        change: impl FnOnce(&mut std::process::Command),
    ) -> Result<Self, String> {
        let mut servers = JoinSet::new();
        let (slow_port, arrived) = slow_backend(&mut servers).await;
        let api = Arc::new(Api::default());
        let mut infra = Kind::Gateway.object(0, 40);
        infra["metadata"]["name"] = json!("gw");
        infra["metadata"]["namespace"] = json!("infra");
        infra["metadata"]["creationTimestamp"] = json!("2026-01-01T00:00:00Z");
        let web = json!({
            "name": "web", "port": 80, "protocol": "HTTP",
            "allowedRoutes": { "namespaces": { "from": "All" } }
        });
        let listeners = infra["spec"]["listeners"].as_array_mut().unwrap();
        listeners.push(web);
        let class = |field: &str, controller: &str| {
            let mut class = json!({ "metadata": { "name": "axle" }, "spec": {} });
            class["spec"][field] = json!(controller);
            text_of(&class)
        };
        let mut lists: HashMap<String, Vec<Arc<str>>> = HashMap::from([
            (
                format!("{GATEWAY_API}/gatewayclasses"),
                vec![class("controllerName", "axle.io/gateway-controller")],
            ),
            (
                format!("{INGRESS_API}/ingressclasses"),
                vec![class("controller", "axle.io/ingress-controller")],
            ),
            (Kind::Gateway.path(), vec![text_of(&infra)]),
            (
                Kind::Service.path(),
                vec![
                    text_of(&service("evil", "app")),
                    text_of(&service("infra", "app")),
                ],
            ),
            (
                Kind::EndpointSlice.path(),
                vec![
                    text_of(&slice("evil", "app", &["10.0.0.1".into()], 80)),
                    text_of(&slice("infra", "app", &["127.0.0.1".into()], slow_port)),
                ],
            ),
            (Kind::HttpRoute.path(), vec![text_of(&marker(1))]),
        ]);
        for kind in [
            Kind::Ingress,
            Kind::GrpcRoute,
            Kind::Secret,
            Kind::ReferenceGrant,
            Kind::ConfigMap,
            Kind::BackendTlsPolicy,
        ] {
            lists.insert(kind.path(), Vec::new());
        }
        for (kind, object) in objects {
            lists.get_mut(&kind.path()).unwrap().push(object);
        }
        *api.lists.lock() = lists;

        let url = Arc::clone(&api).serve(&mut servers).await;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let file = |name: &str| {
            let name = format!("axle_memory_{}_{number}.{name}", std::process::id());
            std::env::temp_dir().join(name)
        };
        let (kubeconfig, log) = (file("json"), file("log"));
        let config = json!({
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "contexts": [{ "name": "c", "context": { "cluster": "c", "user": "c" } }],
            "clusters": [{ "name": "c", "cluster": { "server": url } }],
            "users": [{ "name": "c", "user": {} }]
        });
        std::fs::write(&kubeconfig, config.to_string()).map_err(|e| e.to_string())?;
        let (http_port, admin_port) = (free_port(), free_port());
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_axle"));
        command
            .args(["kube", "--no-leader-election", "--log-level=warn", "--tls"])
            .args(["--listen=127.0.0.1:0", "--allow-loopback-endpoints"])
            .arg(format!("--http-listen=127.0.0.1:{http_port}"))
            .arg(format!("--admin-listen=127.0.0.1:{admin_port}"))
            .args(["--gateway-http-ports=80", "--gateway-https-ports=443"])
            .arg(format!("--kubeconfig={}", kubeconfig.display()))
            .arg(format!("--max-namespace-bytes={}", limits.bytes))
            .arg(format!("--max-namespace-routes={}", limits.routes))
            .stdout(std::fs::File::create(&log).map_err(|e| e.to_string())?)
            .stderr(Stdio::null());
        change(&mut command);
        let child = command.spawn().map_err(|e| e.to_string())?;
        let axle = Self {
            child: Child(child, [kubeconfig, log]),
            api,
            _servers: servers,
            http_port,
            admin_port,
            arrived,
        };
        axle.observe(1).await?;
        Ok(axle)
    }

    pub(crate) fn memory(&self, field: &str) -> Result<f64, String> {
        let status = format!("/proc/{}/status", self.child.0.id());
        let status = std::fs::read_to_string(&status).map_err(|_| "the process ended")?;
        let line = status.lines().find_map(|l| l.strip_prefix(field));
        let line = line.ok_or("the process ended")?;
        let kib: f64 = line.trim_end_matches("kB").trim().parse().unwrap();
        Ok(kib / 1024.0)
    }

    /// In MiB.
    pub(crate) fn peak(&self) -> Result<f64, String> {
        self.memory("VmHWM:")
    }

    pub(crate) fn log(&self) -> Result<String, String> {
        std::fs::read_to_string(&self.child.1[1]).map_err(|e| e.to_string())
    }

    /// A request whose answer nobody reads.
    pub(crate) async fn send(&self, request: &[u8]) -> Result<TcpStream, String> {
        let mut stream = connect(self.http_port).await.map_err(|e| e.to_string())?;
        let sent = stream.write_all(request).await;
        sent.map_err(|e| e.to_string())?;
        Ok(stream)
    }

    /// Wait until about this many requests are at the slow backend. Some can fail on a busy machine.
    pub(crate) async fn wait_for_arrivals(&self, count: usize) -> Result<(), String> {
        for _ in 0..3000 {
            if 100 * self.arrived.load(Ordering::Relaxed) as usize >= 95 * count {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let arrived = self.arrived.load(Ordering::Relaxed);
        Err(format!(
            "only {arrived} of {count} requests reached the backend"
        ))
    }

    /// Wait until the configuration with this generation of the marker is in use.
    pub(crate) async fn observe(&self, generation: u64) -> Result<(), String> {
        for _ in 0..6000 {
            self.peak()?;
            if self.api.observed.load(Ordering::Acquire) >= generation {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Err(format!("no status for generation {generation}"))
    }

    /// Replace an object, or add it, and tell it to whoever watches.
    pub(crate) fn apply(&self, kind: Kind, object: &Value) {
        let name = |object: &Value| {
            let meta = &object["metadata"];
            (meta["namespace"].clone(), meta["name"].clone())
        };
        let mut lists = self.api.lists.lock();
        let list = lists.get_mut(&kind.path()).unwrap();
        let known = list
            .iter_mut()
            .find(|known| name(&serde_json::from_str(known).unwrap()) == name(object));
        match known {
            Some(known) => *known = text_of(object),
            None => list.push(text_of(object)),
        }
        drop(lists);
        let event = json!({ "type": "MODIFIED", "object": object });
        self.api.emit(&kind.path(), event);
    }

    /// Number of routes that are served.
    pub(crate) async fn routes(&self) -> Result<usize, String> {
        scrape(self.admin_port).await.map_err(|e| e.to_string())
    }
}

pub(crate) fn service(namespace: &str, name: &str) -> Value {
    json!({ "metadata": { "name": name, "namespace": namespace },
        "spec": { "ports": [{ "port": 80 }] } })
}

/// The addresses of a Service of this name.
pub(crate) fn slice(namespace: &str, name: &str, addresses: &[String], port: u16) -> Value {
    json!({
        "metadata": { "name": name, "namespace": namespace,
            "labels": { "kubernetes.io/service-name": name } },
        "addressType": "IPv4",
        "endpoints": addresses.iter().map(|a| json!({ "addresses": [a] })).collect::<Vec<_>>(),
        "ports": [{ "port": port }]
    })
}

async fn measure(limits: Limits, objects: Objects, traffic: Traffic) -> Result<Measured, String> {
    let axle = Axle::start(limits, objects, |command| {
        if traffic == Traffic::None {
            // Give back what is freed at once, to see what is kept.
            command
                .env("MIMALLOC_PURGE_DELAY", "0")
                .env("MIMALLOC_ARENA_EAGER_COMMIT", "0")
                .env("MIMALLOC_ABANDONED_PAGE_PURGE", "1");
        }
        // The counters of a route have a part for each thread, up to 16.
        let threads = if traffic == Traffic::None { "2" } else { "16" };
        command.env("TOKIO_WORKER_THREADS", threads);
    });
    let axle = axle.await?;
    let api = &axle.api;
    let mut scrapes = JoinSet::new();
    let mut waiting = Vec::new();
    if let Traffic::WaitingAndScrapes(count) = traffic {
        let request = format!(
            "GET /{} HTTP/1.1\r\nhost: marker1.org\r\ncookie: {}\r\n\r\n",
            "p".repeat(500),
            "c".repeat(1000)
        );
        for _ in 0..count {
            waiting.push(axle.send(request.as_bytes()).await?);
        }
        axle.wait_for_arrivals(count).await?;
        let admin_port = axle.admin_port;
        for _ in 0..2 {
            // With pauses, as the status is written by the thread that also answers these.
            scrapes.spawn(async move {
                let mut start = Instant::now();
                while scrape(admin_port).await.is_ok() {
                    tokio::time::sleep(start.elapsed().max(Duration::from_millis(50))).await;
                    start = Instant::now();
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let first = axle.peak()?;
    axle.apply(Kind::HttpRoute, &marker(2));
    axle.observe(2).await?;
    let second = axle.peak()?;
    api.lists.lock().get_mut(&Kind::HttpRoute.path()).unwrap()[0] = text_of(&marker(3));
    let kinds: Vec<String> = api.lists.lock().keys().cloned().collect();
    let expired = json!({ "type": "ERROR", "object": { "code": 410, "reason": "Expired" } });
    for path in &kinds {
        api.emit(path, expired.clone());
    }
    axle.observe(3).await?;
    let third = axle.peak()?;
    // Until the allocator has given back what was only needed for a moment.
    let mut kept = axle.memory("RssAnon:")?;
    if traffic == Traffic::None {
        loop {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let now = axle.memory("RssAnon:")?;
            if now > kept - 0.2 {
                break;
            }
            kept = now;
        }
    }
    let routes = axle.routes().await?;
    Ok(Measured {
        peaks: [first, second, third],
        kept,
        log: axle.log()?,
        routes,
    })
}

/// Of a case whose objects are routes. The marker is one of them.
const MIN_ROUTES: usize = 3;

/// Measure all cases, `slots` at a time. Those that need too much are measured again, up to `attempts`
/// times and when less is going on, as what the allocator does not give back differs, and only adds to
/// what is really kept.
async fn check_all(
    limits: Limits,
    traffic: Traffic,
    slots: usize,
    attempts: usize,
    is_allowed: impl Fn(&Measured) -> bool,
) {
    // What the allocator does not give back only adds to it, by as much as some cases take in total.
    let mut empty = f64::MAX;
    for _ in 0..5 {
        empty = empty.min(measure(limits, Vec::new(), traffic).await.unwrap().kept);
    }
    println!("nothing: {empty:.1} kept");
    // Otherwise nothing was measured, for example because a limit refuses all objects.
    let min_kept = empty + 6.0 * (limits.bytes as f64 / DEFAULT.bytes as f64);
    let is_allowed = |case: &Case, measured: &Measured| {
        let is_used = match case.is_served {
            true => measured.routes >= MIN_ROUTES,
            false => measured.kept > min_kept,
        };
        if !is_used {
            println!("NOT USED {}", case.name);
        }
        is_used && is_allowed(measured)
    };
    let filter = std::env::var("AXLE_MEMORY_FILTER").unwrap_or_default();
    let mut cases = cases().cases;
    cases.retain(|case| {
        filter.split(',').any(|part| case.name.contains(part))
            && (traffic != Traffic::None || case.name != MOSTLY_BUFFERS)
    });
    for attempt in 0..attempts {
        let slots = if attempt == 0 { slots } else { 4 };
        cases = measure_all(limits, traffic, slots, cases, is_allowed).await;
    }
    let over: Vec<&String> = cases.iter().map(|case| &case.name).collect();
    assert!(over.is_empty(), "failed or too much: {over:#?}");
}

/// Returns the cases that failed or need too much.
async fn measure_all(
    limits: Limits,
    traffic: Traffic,
    slots: usize,
    cases: Vec<Case>,
    is_allowed: impl Fn(&Case, &Measured) -> bool,
) -> Vec<Case> {
    let slots = Arc::new(Semaphore::new(slots));
    let mut running = JoinSet::new();
    for case in cases {
        let slots = Arc::clone(&slots);
        running.spawn(async move {
            let _slot = slots.acquire_owned().await.unwrap();
            let make = move || ((case.make)(limits), case);
            let (objects, case) = tokio::task::spawn_blocking(make).await.unwrap();
            let start = Instant::now();
            let measured = measure(limits, objects, traffic).await;
            let name = format!("{} ({:.0?})", case.name, start.elapsed());
            match &measured {
                Ok(measured) => {
                    let ([first, second, third], kept) = (measured.peaks, measured.kept);
                    let peaks = format!("{third:.0} MiB (load {first:.0}, reload {second:.0})");
                    let routes = measured.routes;
                    println!("{peaks}, {kept:.1} kept, {routes} routes  {name}");
                }
                Err(reason) => println!("FAILED {name}: {reason}"),
            }
            (measured, case)
        });
    }
    let mut over = Vec::new();
    while let Some(result) = running.join_next().await {
        let (measured, case) = result.unwrap();
        if !measured.is_ok_and(|measured| is_allowed(&case, &measured)) {
            over.push(case);
        }
    }
    over
}

fn cores() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get())
}

/// With small limits, so that it is fast. What only matters for a moment, such as buffers for reading, is
/// as large as usual then, so this is about what is kept.
#[tokio::test(flavor = "multi_thread")]
async fn every_field_takes_about_what_it_is_charged_for() {
    let limits = DEFAULT.divided_by(16);
    let idle = measure(limits, Vec::new(), Traffic::None)
        .await
        .unwrap()
        .kept;
    println!("idle {idle:.1} MiB");
    let max = idle + MAX_KEPT_MIB;
    // No more, as other tests that run meanwhile depend on time.
    let slots = cores().min(8);
    check_all(limits, Traffic::None, slots, 12, |m| m.kept <= max).await;
}

/// Only measured at full size. Large certificates leave between 13 and 37 MiB of free memory with the
/// allocator for the same objects, which says nothing with small limits. Each of the fields has a case.
const MOSTLY_BUFFERS: &str = "Secret.data x IngressSpec.tls";

/// For 2 MiB of objects, 1 MiB of settings and 312 routes. At full size it is 16 times as much, and 23 MiB
/// for the process and 70 MiB for 1000 waiting requests come on top, which is 509 MiB. One namespace may take
/// 512 MiB of the 768 in the manifest, and the rest is reserve. That this is so was measured for the worst
/// case, which keeps 24 MiB here and had a peak of 470 MiB at full size.
const MAX_KEPT_MIB: f64 = 26.0;

/// Tests with the default limits take gigabytes together, so only one of them runs at a time.
pub(crate) static FULL_SIZE: Semaphore = Semaphore::const_new(1);

/// Takes about 15 minutes, besides the build. For the numbers in `deploy/k8s/README.md`:
/// `cargo test --profile ci-release --locked --test suite k8s_memory -- --ignored --nocapture`,
/// best with a memory limit, such as with `systemd-run --user --scope -p MemoryMax=4G`. Cases whose names
/// contain one of the texts in `AXLE_MEMORY_FILTER`, with commas between them, can be run alone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes, see above"]
async fn a_namespace_at_the_default_limits_fits_into_the_memory_of_the_manifest() {
    /// The rest of the 768 MiB is reserve.
    const MAX_MIB: f64 = 512.0;
    let _slot = FULL_SIZE.acquire().await.unwrap();
    let idle = measure(DEFAULT, Vec::new(), Traffic::None)
        .await
        .unwrap()
        .peaks[2];
    println!("idle {idle:.0} MiB");
    let traffic = Traffic::WaitingAndScrapes(1000);
    check_all(DEFAULT, traffic, 1, 1, |m| m.peaks[2] <= MAX_MIB).await;
}

/// Objects as they are usual, of which a large namespace has many.
fn ordinary_namespace() -> Objects {
    let mut objects = Vec::new();
    let host = |i: usize| format!("service-{i}.team.example.com");
    for i in 0..500 {
        let mut ingress = Kind::Ingress.object(i, 4);
        ingress["metadata"]["name"] = json!(format!("service-{i}"));
        ingress["metadata"]["annotations"] = json!({
            "axle.io/timeout": "60s",
            "axle.io/max-body-bytes": "50m",
            "axle.io/cors-allow-origins": "https://www.example.com,https://admin.example.com",
            "cert-manager.io/cluster-issuer": "letsencrypt",
            "kubectl.kubernetes.io/last-applied-configuration": "x".repeat(1500)
        });
        ingress["spec"]["rules"][0]["host"] = json!(host(i));
        let secret = format!("certificate-{}", i % 200);
        ingress["spec"]["tls"] = json!([{ "hosts": [host(i)], "secretName": secret }]);
        each(&mut ingress, PATHS, |j, path| {
            path["path"] = json!(format!("/api/v{j}/resources"));
            path["backend"]["service"]["name"] = json!(format!("service-{i}"));
        });
        let mut service = Kind::Service.object(i, 2);
        service["metadata"]["name"] = json!(format!("service-{i}"));
        service["spec"]["ports"][0] = json!({ "name": "p0", "port": 80, "targetPort": "http" });
        service["spec"]["clusterIP"] = json!("10.96.12.34");
        objects.extend([
            (Kind::Ingress, text_of(&ingress)),
            (Kind::Service, text_of(&service)),
        ]);
    }
    for i in 0..200 {
        let mut secret = Kind::Secret.object(i, 1);
        secret["metadata"]["name"] = json!(format!("certificate-{i}"));
        // As large as with a chain of three RSA certificates.
        let names: Vec<String> = (i..500).step_by(200).map(host).collect();
        secret["data"] = certificate(&names, 9)["data"].take();
        objects.push((Kind::Secret, text_of(&secret)));
    }
    for i in 0..2000 {
        let mut slice = Kind::EndpointSlice.object(i, 20);
        slice["metadata"]["labels"]["kubernetes.io/service-name"] =
            json!(format!("service-{}", i % 500));
        slice["ports"] = json!([{ "name": "p0", "port": 8080, "protocol": "TCP" }]);
        each(&mut slice, "/endpoints", |j, endpoint| {
            endpoint["addresses"] = json!([address(i / 50, 100 * (i % 50) + j)]);
            endpoint["conditions"] =
                json!({ "ready": true, "serving": true, "terminating": false });
            endpoint["nodeName"] = json!("node-1.example.com");
            endpoint["targetRef"] = json!({ "kind": "Pod", "name": format!("service-{i}-{j}") });
        });
        objects.push((Kind::EndpointSlice, text_of(&slice)));
    }
    objects
}

/// Even with half of the usual limits.
#[tokio::test(flavor = "multi_thread")]
async fn an_ordinary_large_namespace_is_accepted_completely() {
    let limits = DEFAULT.divided_by(2);
    let traffic = Traffic::WaitingAndScrapes(1);
    let measured = measure(limits, ordinary_namespace(), traffic)
        .await
        .unwrap();
    println!("ordinary namespace: {:.0} MiB", measured.peaks[2]);
    assert_eq!(measured.log, "", "warnings");
    // With the one that shows which configuration is in use.
    assert_eq!(measured.routes, 500 * 4 + 1);
}

/// Whoever may write the status of an Ingress can put anything into it, which the leader reads for several
/// objects at the same time.
#[tokio::test(flavor = "multi_thread")]
async fn a_status_takes_little_whatever_is_in_it() {
    const INGRESSES: usize = 8;
    let junk = vec![json!({ "ip": "10.0.0.1" }); 60_000];
    let objects = || -> Objects {
        let ingress = |i: usize| {
            let mut ingress = Kind::Ingress.object(i, 1);
            ingress["metadata"]["name"] = json!(format!("ingress-{i}"));
            ingress["metadata"]["namespace"] = json!(format!("n{i}"));
            ingress["status"] = json!({ "loadBalancer": { "ingress": junk } });
            (Kind::Ingress, text_of(&ingress))
        };
        (0..INGRESSES).map(ingress).collect()
    };
    let peak = async |flags: &[&str], statuses: usize| {
        let axle = Axle::start(DEFAULT, objects(), |command| {
            command.args(flags).env("TOKIO_WORKER_THREADS", "2");
            command.env("MIMALLOC_PURGE_DELAY", "0");
        });
        let axle = axle.await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while (axle.api.ingress_statuses.load(Ordering::Acquire) as usize) < statuses {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        axle.peak().unwrap()
    };
    let without = peak(&[], 0).await;
    let with = peak(&["--publish-address=192.0.2.1"], INGRESSES).await;
    println!("{with:.0} MiB with statuses, {without:.0} MiB without");
    assert!(
        with < without + 60.0,
        "{with:.0} MiB, {without:.0} MiB without"
    );
}
