use super::endpoints::{resolve_ingress_backend, tls_secret, BackendResolveErr};
use super::gateway::{add_certs_of_route_wildcards, offer_names_of_unnamed_listeners};
use super::routes::StagedMatch;
use super::*;
use crate::k8s::types::{IngressRule, IngressSpec, IngressTls};

/// An Ingress that fits into the limits, before it is known which of its hosts it may serve.
pub(super) struct UsableIngress<'a> {
    pub(super) ns: &'a str,
    /// Precedence, the oldest first.
    pub(super) age: MetaKey<'a>,
    /// Valid hosts, where `None` is a rule for all of them.
    pub(super) rules: Vec<(Option<String>, &'a [HttpIngressPath])>,
    object: String,
    ingress: &'a Ingress,
    spec: &'a IngressSpec,
    has_invalid_host: bool,
    /// It does not fit into the limit, so that nothing is left but the hosts, which get a `404`.
    is_over_limit: bool,
}

impl<'a> UsableIngress<'a> {
    fn tls(&self) -> &'a [IngressTls] {
        match self.is_over_limit {
            true => &[],
            false => &self.spec.tls,
        }
    }

    fn default_backend(&self) -> Option<&'a IngressBackend> {
        let backend = self.spec.default_backend.as_ref();
        backend.filter(|_| !self.is_over_limit)
    }
}

/// The Ingresses for this controller, sorted by age.
#[derive(Default)]
pub(super) struct SelectedIngresses<'a> {
    pub(super) usable: Vec<UsableIngress<'a>>,
    /// Those of which not even the hosts are known or fit.
    refused: Vec<&'a Ingress>,
}

pub(super) fn select_ingresses<'a>(
    ctx: &TranslatorCtx<'_>,
    snapshot: &'a KubeSnapshot,
) -> SelectedIngresses<'a> {
    let named_class_exists = snapshot
        .ingress_classes
        .values()
        .any(|ic| ic.metadata.name.as_deref() == Some(ctx.ctrl.ingress_class.as_str()));

    let matching_class_names: HashSet<String> = snapshot
        .ingress_classes
        .values()
        .filter_map(|ic| {
            let name = ic.metadata.name.as_deref()?;
            let controller = ic.spec.as_ref().and_then(|s| s.controller.as_deref());
            // Only match an IngressClass whose controller matches ours (never hijack another controller's class)
            if controller == Some(ctx.ctrl.ingress_controller_name.as_str()) {
                Some(name.to_string())
            } else {
                None
            }
        })
        .collect();

    let is_default_ingress_class = snapshot.ingress_classes.values().any(|ic| {
        let owned = ic.spec.as_ref().and_then(|s| s.controller.as_deref())
            == Some(ctx.ctrl.ingress_controller_name.as_str());
        let is_default = ic
            .metadata
            .annotations
            .get("ingressclass.kubernetes.io/is-default-class")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        owned && is_default
    });

    let mut ingresses: Vec<&Ingress> = snapshot
        .ingresses
        .values()
        .map(Arc::as_ref)
        .filter(|ing| {
            let Some(spec) = &ing.spec else {
                return false;
            };
            if !in_watched_namespace(ctx, &ing.metadata) {
                return false;
            }
            match spec
                .ingress_class_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    ing.metadata
                        .annotations
                        .get("kubernetes.io/ingress.class")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                }) {
                Some(cls) => {
                    matching_class_names.contains(cls)
                        || (!named_class_exists && cls == ctx.ctrl.ingress_class)
                }
                None => is_default_ingress_class,
            }
        })
        .collect();

    // Deterministic K8s ordering: oldest creationTimestamp, then namespace, then name
    ingresses.sort_by_key(|ing| sort_meta_key(&ing.metadata));

    let mut selected = SelectedIngresses::default();
    for ingress in ingresses {
        let ns = ingress.metadata.namespace.as_deref().unwrap_or("default");
        let name = ingress.metadata.name.as_deref().unwrap_or("");
        let object = format!("Ingress {ns}/{name}");
        let Some(spec) = &ingress.spec else {
            continue;
        };
        if let Some(reason) = ingress.metadata.over_limit {
            ctx.issue(&object, reason);
            selected.refused.push(ingress);
            continue;
        }
        // Counted for the whole Ingress, so that it is used completely or not at all.
        let is_over_limit = !ctx.charge(ns, ingress_routes(ctx, ingress, spec, ns));
        if is_over_limit {
            ctx.issue(
                &object,
                "does not fit into --max-namespace-routes of its namespace",
            );
            if !ctx.charge_refused_hosts(ns, spec.rules.len()) {
                selected.refused.push(ingress);
                continue;
            }
        }
        let mut has_invalid_host = false;
        let mut rules = Vec::with_capacity(spec.rules.len());
        for rule in &spec.rules {
            let paths = rule.http.as_ref().map_or(&[][..], |http| &http.paths);
            let host = rule
                .host
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty());
            match host.map(normalize_route_host).transpose() {
                Ok(host) if is_over_limit => rules.push((host, &[][..])),
                Ok(host) => rules.push((host, paths)),
                Err(reason) => {
                    has_invalid_host = true;
                    let host = host.unwrap_or_default();
                    ctx.issue(&object, format!("invalid host {host:?}: {reason}"));
                }
            }
        }
        selected.usable.push(UsableIngress {
            ns,
            age: sort_meta_key(&ingress.metadata),
            rules,
            object,
            ingress,
            spec,
            has_invalid_host,
            is_over_limit,
        });
    }
    selected
}

/// What an Ingress counts as in [`TranslatorCtx::charge`].
fn ingress_routes(
    ctx: &TranslatorCtx<'_>,
    ingress: &Ingress,
    spec: &IngressSpec,
    ns: &str,
) -> usize {
    let settings: usize = ingress.metadata.annotations.values().map(String::len).sum();
    // A rule without paths still needs an entry for its host.
    let paths = |r: &IngressRule| r.http.as_ref().map_or(1, |h| h.paths.len().max(1));
    let paths: usize = spec.rules.iter().map(paths).sum();
    let defaults = match &spec.default_backend {
        Some(_) => spec.rules.len(),
        None => 0,
    };
    let cert_names = |tls: &IngressTls| match tls.hosts.len() {
        0 => {
            let secret = tls.secret_name.as_deref().unwrap_or("");
            tls_secret(ctx.snapshot, ns, secret).map_or(0, |cert| cert.dns_names.len())
        }
        hosts => hosts,
    };
    let names: usize = spec.tls.iter().map(cert_names).sum();
    (paths + defaults) * (1 + settings / ROUTE_SETTINGS_BYTES) + names.div_ceil(ROUTE_NAMES)
}

/// Add the routes of the Ingresses and all certificates that are left.
///
/// Certificates go by the order in which they are added. That of a hostname comes from whoever serves
/// it, and certificates without explicit hostnames are for what is left.
pub(super) fn translate_ingresses<'a>(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc<'a>,
    selected: SelectedIngresses<'a>,
) {
    for ingress in selected.refused {
        // Keep the address, as DNS records may depend on it while the limit is raised.
        emit_ingress_status(ctx, acc, ingress, IngressUse::Served);
    }
    let certs = IngressCerts::new(ctx, &selected.usable);
    for (index, ing) in selected.usable.iter().enumerate() {
        let used = translate_ingress(ctx, acc, ing, index, &certs);
        emit_ingress_status(ctx, acc, ing.ingress, used);
    }
    let listener_certs = std::mem::take(&mut acc.unnamed_listener_certs);
    offer_names_of_unnamed_listeners(&listener_certs, acc);
    for (index, ing) in selected.usable.iter().enumerate() {
        offer_certs(ctx, acc, ing, index);
    }
    add_certs_of_route_wildcards(&listener_certs, acc);
}

/// The certificates that Ingresses bring along, by namespace.
struct IngressCerts<'a>(HashMap<&'a str, NamespaceCerts>);

#[derive(Default)]
struct NamespaceCerts {
    /// By the hosts of `spec.tls`, that of the oldest Ingress for each.
    named: HashMap<String, (CertSource, Arc<TlsCert>)>,
    unnamed: Vec<(CertSource, Arc<TlsCert>)>,
}

impl<'a> IngressCerts<'a> {
    fn new(ctx: &TranslatorCtx<'_>, ingresses: &[UsableIngress<'a>]) -> Self {
        let mut by_namespace: HashMap<&'a str, NamespaceCerts> = HashMap::new();
        for (index, ing) in ingresses.iter().enumerate() {
            for tls in ing.tls() {
                let Some(name) = tls.secret_name.as_deref().filter(|s| !s.is_empty()) else {
                    continue;
                };
                // Only from its own namespace, unlike a Gateway.
                let cert = match tls_secret(ctx.snapshot, ing.ns, name) {
                    Ok(cert) => (CertSource::Ingress(index), Arc::clone(cert)),
                    Err(reason) => {
                        ctx.issue(&ing.object, format!("Secret {}/{name} {reason}", ing.ns));
                        continue;
                    }
                };
                let certs = by_namespace.entry(ing.ns).or_default();
                if tls.hosts.is_empty() {
                    certs.unnamed.push(cert.clone());
                }
                for host in tls.hosts.iter().filter_map(|h| normalize_sni_host(h)) {
                    certs.named.entry(host).or_insert_with(|| cert.clone());
                }
            }
        }
        Self(by_namespace)
    }

    /// The certificate that a namespace has for one of its hosts.
    fn find(&self, namespace: &str, host: &str) -> Option<&(CertSource, Arc<TlsCert>)> {
        let certs = self.0.get(namespace)?;
        certs
            .named
            .get(host)
            .or_else(|| certs.named.get(&tls_wildcard(host)?))
            .or_else(|| {
                let mut unnamed = certs.unnamed.iter();
                unnamed.find(|(_, cert)| cert_covers(&cert.dns_names, host))
            })
    }
}

/// Offer the certificates of an Ingress for names that nobody has one for.
fn offer_certs(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc,
    ing: &UsableIngress<'_>,
    index: usize,
) {
    let source = CertSource::Ingress(index);
    let mut seen = HashSet::new();
    for tls in ing.tls() {
        let secret = tls.secret_name.as_deref().unwrap_or("");
        let Ok(cert) = tls_secret(ctx.snapshot, ing.ns, secret) else {
            continue;
        };
        let is_unnamed = tls.hosts.is_empty();
        let hosts: Vec<String> = match is_unnamed {
            false => tls
                .hosts
                .iter()
                .filter_map(|h| normalize_sni_host(h))
                .collect(),
            true if seen.insert(secret) => {
                acc.certs.offer_default(source, cert);
                cert.dns_names.clone()
            }
            true => continue,
        };
        for host in hosts {
            let checked = match ctx.ctrl.allow_ingress_on_gateway_hosts {
                true => Ok(()),
                false => acc.owners.check_ingress_cert(
                    &acc.ingress_hosts,
                    ing.ns,
                    (index, ing.age),
                    &host,
                ),
            };
            match checked {
                Ok(()) => acc.certs.add(source, cert, host),
                Err(_) if is_unnamed => {}
                Err(refusal) => ctx.issue(
                    &ing.object,
                    format!(
                        "certificate for {host} not used, as {} serves it",
                        refusal.0
                    ),
                ),
            }
        }
    }
}

/// What the annotations of an Ingress set for all its routes.
struct IngressSettings<'a> {
    object: Rc<str>,
    age: MetaKey<'a>,
    ns: &'a str,
    annotations: &'a BTreeMap<String, String>,
    timeout: Option<Duration>,
    max_body_bytes: Option<usize>,
    rate_limit: Option<RateLimitConfig>,
    cors: Option<CorsConfig>,
}

impl<'a> IngressSettings<'a> {
    fn new(ctx: &TranslatorCtx<'_>, ing: &UsableIngress<'a>) -> Self {
        let annotations = &ing.ingress.metadata.annotations;
        let max_body_bytes = annotations.get("axle.io/max-body-bytes").and_then(|raw| {
            let reason = match crate::config::size::parse_byte_size(raw) {
                Ok(bytes) if bytes > 0 => return Some(bytes),
                Ok(_) => "must be greater than 0".to_string(),
                Err(reason) => reason.to_string(),
            };
            let reason = format!("axle.io/max-body-bytes is not used: {reason}");
            ctx.issue(&ing.object, reason);
            None
        });
        Self {
            object: ing.object.as_str().into(),
            age: ing.age,
            ns: ing.ns,
            annotations,
            timeout: parse_kube_timeout_value(
                ctx,
                &ing.object,
                annotations.get("axle.io/timeout").map(String::as_str),
                "axle.io/timeout",
            ),
            max_body_bytes,
            rate_limit: parse_ingress_rate_limit(annotations),
            cors: parse_ingress_cors(annotations),
        }
    }
}

/// Whether anything of an Ingress is served.
#[derive(Clone, Copy, PartialEq)]
enum IngressUse {
    Served,
    /// All that it asks for was refused.
    Refused,
}

fn translate_ingress<'a>(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc<'a>,
    ing: &UsableIngress<'a>,
    index: usize,
    certs: &IngressCerts<'_>,
) -> IngressUse {
    let ns = ing.ns;
    let settings = IngressSettings::new(ctx, ing);
    let is_global_default = ctx
        .ctrl
        .default_backend_ingress
        .as_ref()
        .is_some_and(|key| *key == ResourceKey::from_meta(&ing.ingress.metadata));
    let (mut served, mut refused) = (false, ing.has_invalid_host);
    let default_backend = ing.default_backend();
    if let Some(backend) = default_backend.filter(|_| is_global_default) {
        served = true;
        acc.ingress_hosts.default_backend = Some((ns.to_string(), index));
        match resolve_ingress_backend(ctx, ns, backend, settings.annotations) {
            Ok(backend) => acc.default_backend = Some(backend),
            Err(_) => acc.default_status = Some(503),
        }
    }

    let mut hosts_with_default = BTreeMap::new();
    for (host, paths) in &ing.rules {
        let (mut protocols, mut owner) = acc.owners.ingress_protocols(ns, host.as_deref());
        if ctx.ctrl.allow_ingress_on_gateway_hosts {
            (protocols, owner) = (Protocols::BOTH, None);
        }
        if let Some(owner) = owner.filter(|_| protocols == Protocols::default()) {
            let reason = format!(
                "host {} belongs to Gateway {}/{}",
                host.as_deref().unwrap_or("(any)"),
                owner.namespace,
                owner.name
            );
            ctx.issue(&ing.object, reason);
            refused = true;
            continue;
        }
        served = true;
        acc.ingress_hosts.add(host, protocols, ns, index);
        // Whoever has the oldest rule for a host brings its certificate.
        let first = acc
            .ingress_hosts
            .first(ListenerProtocol::Https, host.as_deref());
        let is_first = first.is_some_and(|(_, first)| first == index);
        if owner.is_none() && first.is_some_and(|(first, _)| first == ns) {
            if let Some(name) = host.as_deref().and_then(normalize_sni_host) {
                if let Some((source, cert)) = certs.find(ns, &name) {
                    acc.certs.add(*source, cert, name);
                }
            }
        }
        if ing.is_over_limit && is_first {
            acc.ingress_hosts.refused.extend(host.clone());
        }
        let routes = PathRoutes::Rule(paths);
        add_routes(ctx, acc, &settings, host.clone(), protocols, routes);
        if let Some(host) = host {
            hosts_with_default.insert(host.clone(), protocols);
        }
    }

    if let Some(backend) = default_backend {
        if hosts_with_default.is_empty() && !is_global_default {
            refused = true;
            ctx.issue(
                &ing.object,
                "spec.defaultBackend without a rule for a host is only used for the Ingress that \
                 --default-backend-ingress names",
            );
        }
        // Like a last path `/` of this Ingress.
        for (host, protocols) in hosts_with_default {
            let routes = PathRoutes::DefaultBackend(backend);
            add_routes(ctx, acc, &settings, Some(host), protocols, routes);
        }
    }
    match refused && !served {
        true => IngressUse::Refused,
        false => IngressUse::Served,
    }
}

#[derive(Clone, Copy)]
enum PathRoutes<'a> {
    Rule(&'a [HttpIngressPath]),
    DefaultBackend(&'a IngressBackend),
}

fn add_routes<'a>(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc<'a>,
    settings: &IngressSettings<'a>,
    host: Option<String>,
    protocols: Protocols,
    routes: PathRoutes<'_>,
) {
    let listener_protocol = match protocols {
        Protocols::BOTH => None,
        Protocols { http: true, .. } => Some(ListenerProtocol::Http),
        _ => Some(ListenerProtocol::Https),
    };
    let IngressSettings {
        object,
        age,
        ns,
        annotations,
        ..
    } = settings;
    let paths: Vec<(&str, PathType, &IngressBackend)> = match routes {
        PathRoutes::Rule(paths) => paths
            .iter()
            .map(|p| {
                let path_type = match p.path_type.as_str() {
                    "Exact" => PathType::Exact,
                    _ => PathType::Prefix, // "Prefix" | "ImplementationSpecific"
                };
                (p.path.as_deref().unwrap_or("/"), path_type, &p.backend)
            })
            .collect(),
        PathRoutes::DefaultBackend(backend) => vec![("/", PathType::Prefix, backend)],
    };
    for (raw_path, path_type, backend) in paths {
        if !is_valid_kube_path_value(raw_path) {
            ctx.issue(object, format!("invalid path {raw_path:?}"));
            continue;
        }
        let resolved = resolve_ingress_backend(ctx, ns, backend, annotations);
        if matches!(resolved, Err(BackendResolveErr::OverLimit)) {
            ctx.issue(
                object,
                "its Services do not fit into --max-namespace-routes of its namespace",
            );
        }
        let (backends, static_status) = match resolved {
            Ok(b) => (vec![b], None),
            Err(_) => (Vec::new(), Some(503)),
        };
        let endpoint = EndpointConfig {
            hosts: host.iter().cloned().collect(),
            path: raw_path.to_string(),
            path_type,
            listener_protocol,
            method: "ANY".to_string(),
            timeout: settings.timeout,
            max_body_bytes: settings.max_body_bytes,
            cors: settings.cors.clone(),
            output_encoding: OutputEncoding::NoOp,
            input_headers: Some(vec!["*".to_string()]),
            input_query_strings: Some(vec!["*".to_string()]),
            rate_limit: settings.rate_limit.clone(),
            static_status,
            backends,
            ..Default::default()
        };
        acc.matches.push(StagedMatch {
            age: *age,
            object: Rc::clone(object),
            is_default: matches!(routes, PathRoutes::DefaultBackend(_)),
            endpoint,
        });
    }
}

/// Publish the address of Axle, or none for an Ingress that is not served at all.
fn emit_ingress_status(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc,
    ing: &Ingress,
    used: IngressUse,
) {
    let ns = ing.metadata.namespace.as_deref().unwrap_or("default");
    let (Some(name), Some(address)) = (&ing.metadata.name, &ctx.ctrl.publish_address) else {
        return;
    };
    let ingress = match used {
        IngressUse::Refused => serde_json::json!([]),
        IngressUse::Served if address.parse::<IpAddr>().is_ok() => {
            serde_json::json!([{ "ip": address }])
        }
        IngressUse::Served => serde_json::json!([{ "hostname": address }]),
    };
    let enc_ns = percent_encode_component(ns);
    let enc_name = percent_encode_component(name);
    acc.status_patches.push(StatusPatch {
        status_path: format!(
            "/apis/networking.k8s.io/v1/namespaces/{enc_ns}/ingresses/{enc_name}/status"
        ),
        body: serde_json::json!({ "status": { "loadBalancer": { "ingress": ingress } } }),
    });
}

fn parse_ingress_rate_limit(ann: &BTreeMap<String, String>) -> Option<RateLimitConfig> {
    let rps: f64 = ann
        .get("axle.io/rate-limit-rps")?
        .trim()
        .parse()
        .ok()
        .filter(|v: &f64| v.is_finite() && *v > 0.0)?;
    let burst = ann
        .get("axle.io/rate-limit-burst")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&b| b >= 1);
    let strategy = match ann
        .get("axle.io/rate-limit-strategy")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("global") => RateLimitStrategy::Global,
        _ => RateLimitStrategy::Ip,
    };
    Some(RateLimitConfig {
        per_second: rps,
        burst,
        strategy,
        ..Default::default()
    })
}

fn parse_ingress_cors(ann: &BTreeMap<String, String>) -> Option<CorsConfig> {
    let origins_raw = ann.get("axle.io/cors-allow-origins")?.trim();
    if origins_raw.is_empty() {
        return None;
    }
    let allow_origins: Vec<String> = origins_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b <= 0x20 || b == 0x7f))
        .collect();
    if allow_origins.is_empty() {
        return None;
    }
    Some(CorsConfig {
        allow_origins,
        ..Default::default()
    })
}
