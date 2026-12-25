use super::backend_tls::{backend_server_name, check_backend_cas};
use super::endpoints::{
    known_scheme, resolve_ingress_backend, tls_secret, BackendResolveErr, Scheme,
};
use super::hosts::Server;
use super::routes::StagedMatch;
use super::*;
use crate::config::BackendTlsConfig;
use crate::k8s::types::{IngressSpec, IngressTls};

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
        let cost = ingress_cost(ctx, ingress, spec, ns);
        let charged = cost.and_then(|cost| ctx.charge(ns, cost));
        let is_over_limit = charged.is_err();
        if let Err(limit) = charged {
            ctx.issue(&object, limit);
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

/// What an Ingress costs in [`TranslatorCtx::charge`].
fn ingress_cost(
    ctx: &TranslatorCtx<'_>,
    ingress: &Ingress,
    spec: &IngressSpec,
    ns: &str,
) -> Result<Cost, &'static str> {
    let annotations = &ingress.metadata.annotations;
    let prefix = |key: &str| annotations.get(key).map_or(0, |prefix| text_bytes(prefix));
    let for_each_path = prefix("axle.io/strip-prefix") + prefix("axle.io/add-prefix");
    let path_bytes = |host: usize, path: &str| host + text_bytes(path) + for_each_path;

    let mut cost = Cost::default();
    for rule in &spec.rules {
        let host = rule.host.as_deref().map_or(0, text_bytes);
        let paths = rule.http.as_ref().map_or(&[][..], |http| &http.paths);
        for path in paths {
            let path = path.path.as_deref().unwrap_or("/");
            cost = cost + Cost::route(path_bytes(host, path));
        }
        // A rule without paths still needs an entry for its host.
        if paths.is_empty() {
            cost = cost + Cost::route(host);
        }
        if spec.default_backend.is_some() {
            cost = cost + Cost::route(path_bytes(host, "/"));
        }
    }
    let cert_names = |tls: &IngressTls| {
        let secret = tls.secret_name.as_deref().unwrap_or("");
        let cert = tls_secret(ctx.snapshot, ns, secret);
        cert.map_or(0, |cert| cert.dns_names.len())
            .max(tls.hosts.len())
    };
    let names: usize = spec.tls.iter().map(cert_names).sum();
    let shared = ingress_shared_settings(annotations);
    let shared = settings_cost(shared.map_or(0, |shared| shared_bytes(&shared)))?;
    let names = Cost {
        routes: names.div_ceil(ROUTE_NAMES),
        ..Cost::default()
    };
    Ok(cost + shared + names)
}

fn ingress_shared_settings(annotations: &BTreeMap<String, String>) -> Option<SharedSettings> {
    let cors = parse_ingress_cors(annotations)?;
    Some(SharedSettings {
        cors: Some(cors),
        ..Default::default()
    })
}

/// Add the routes and certificates of the Ingresses.
pub(super) fn translate_ingresses<'a>(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc<'a>,
    selected: SelectedIngresses<'a>,
) {
    for ingress in selected.refused {
        // Keep the address, as DNS records may depend on it while the limit is raised.
        emit_ingress_status(ctx, acc, ingress, IngressUse::Served);
    }
    acc.ingress_hosts.are_first = ctx.ctrl.allow_ingress_on_gateway_hosts;
    for ing in &selected.usable {
        let used = translate_ingress(ctx, acc, ing);
        emit_ingress_status(ctx, acc, ing.ingress, used);
    }
    let mut named = Vec::new();
    let mut unnamed = HashSet::new();
    for ing in &selected.usable {
        for tls in ing.tls() {
            let Some(name) = tls.secret_name.as_deref().filter(|s| !s.is_empty()) else {
                continue;
            };
            // Only from its own namespace, unlike a Gateway.
            match tls_secret(ctx.snapshot, ing.ns, name) {
                Ok(_) if tls.hosts.is_empty() && !unnamed.insert((ing.ns, name)) => {}
                Ok(cert) => {
                    acc.certs.add_ingress(ing.ns, ing.age, &tls.hosts, cert);
                    named.push((ing, &tls.hosts, cert));
                }
                Err(reason) => {
                    ctx.issue(&ing.object, format!("Secret {}/{name} {reason}", ing.ns));
                }
            }
        }
    }
    let servers = acc.owners.https_servers(&acc.ingress_hosts);
    for (ing, hosts, cert) in named {
        for host in hosts.iter().filter_map(|h| normalize_sni_host(h)) {
            let server = servers.get(&host);
            let selected = acc.certs.select(&host, server);
            let is_own = server.is_some_and(|server| server.namespace == ing.ns);
            if is_own || selected.is_some_and(|selected| Arc::ptr_eq(selected, cert)) {
                continue;
            }
            let reason = match server {
                _ if !cert.is_valid_for(&host) => "it does not contain this name".to_string(),
                Some(Server {
                    by: Some(gateway), ..
                }) => format!("Gateway {}/{} serves it", gateway.namespace, gateway.name),
                Some(server) => format!("an older Ingress in {} serves it", server.namespace),
                None => "nothing serves it over HTTPS".to_string(),
            };
            let reason = format!("certificate for {host} not used, as {reason}");
            ctx.issue(&ing.object, reason);
        }
    }
}

/// What the annotations of an Ingress set for all its routes.
struct IngressSettings<'a> {
    object: Rc<str>,
    age: MetaKey<'a>,
    ns: &'a str,
    /// `None` if they cannot be used, so that all paths answer with a `503`.
    backend: Option<IngressBackendSettings>,
    timeout: Option<Duration>,
    max_body_bytes: Option<usize>,
    rate_limit: Option<RateLimitConfig>,
    rate_limit_group: Arc<str>,
    shared: Option<Arc<SharedSettings>>,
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
        let backend = parse_backend_settings(ctx, &ing.object, ing.ns, annotations);
        let rate_limit = parse_ingress_rate_limit(annotations);
        let refused = [backend.as_ref().err(), rate_limit.as_ref().err()];
        for reason in refused.into_iter().flatten() {
            let reason = format!("{reason}, so its paths answer with a 503");
            ctx.issue(&ing.object, reason);
        }
        Self {
            object: ing.object.as_str().into(),
            age: ing.age,
            ns: ing.ns,
            timeout: parse_kube_timeout_value(
                ctx,
                &ing.object,
                annotations.get("axle.io/timeout").map(String::as_str),
                "axle.io/timeout",
                None,
            ),
            max_body_bytes,
            backend: backend.ok().filter(|_| rate_limit.is_ok()),
            rate_limit: rate_limit.ok().flatten(),
            rate_limit_group: ing.ns.into(),
            shared: ingress_shared_settings(annotations).map(Arc::new),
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
        acc.ingress_hosts.default_backend = Some(ns.to_string());
        let endpoint = settings.endpoint(ctx, "/", PathType::Prefix, backend);
        acc.default_endpoint = Some(Box::new(endpoint));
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
        let is_first = acc.ingress_hosts.add(host, protocols, ns);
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

impl IngressSettings<'_> {
    /// The endpoint for a path, without hosts and protocol.
    fn endpoint(
        &self,
        ctx: &TranslatorCtx<'_>,
        path: &str,
        path_type: PathType,
        backend: &IngressBackend,
    ) -> EndpointConfig {
        let resolved = self
            .backend
            .as_ref()
            .map(|settings| resolve_ingress_backend(ctx, self.ns, backend, settings));
        if let Some(Err(BackendResolveErr::OverLimit(limit))) = &resolved {
            ctx.issue(&self.object, format!("a Service of it {limit}"));
        }
        let backends: Vec<BackendConfig> = resolved.and_then(Result::ok).into_iter().collect();
        EndpointConfig {
            path: path.to_string(),
            path_type,
            method: "ANY".to_string(),
            matching: RouteMatching {
                one_label_wildcards: true,
                exact_methods: false,
            },
            timeout: self.timeout,
            max_body_bytes: self.max_body_bytes,
            shared: self.shared.clone(),
            output_encoding: OutputEncoding::NoOp,
            input_headers: Some(vec!["*".to_string()]),
            input_query_strings: Some(vec!["*".to_string()]),
            rate_limit: self.rate_limit.clone(),
            rate_limit_group: Some(Arc::clone(&self.rate_limit_group)),
            static_status: backends.is_empty().then_some(503),
            backends,
            ..Default::default()
        }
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
        if let Some(reason) = kube_path_error(raw_path) {
            ctx.issue(&settings.object, reason);
            continue;
        }
        acc.matches.push(StagedMatch {
            age: settings.age,
            object: Rc::clone(&settings.object),
            is_default: matches!(routes, PathRoutes::DefaultBackend(_)),
            endpoint: EndpointConfig {
                hosts: host.iter().cloned().collect(),
                listener_protocol,
                ..settings.endpoint(ctx, raw_path, path_type, backend)
            },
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
    acc.status_patches.push(StatusPatch::new(
        format!("/apis/networking.k8s.io/v1/namespaces/{enc_ns}/ingresses/{enc_name}/status"),
        &ing.metadata.uid,
        &serde_json::json!({ "status": { "loadBalancer": { "ingress": ingress } } }),
    ));
}

/// How an Ingress wants its backends to be reached.
pub(super) struct IngressBackendSettings {
    /// Instead of what `appProtocol` of the Service says.
    pub(super) scheme: Option<Scheme>,
    pub(super) preserve_host: bool,
    pub(super) retries: u32,
    pub(super) strip_prefix: Option<String>,
    pub(super) add_prefix: Option<String>,
    /// How to verify the backends, if the annotations tell it.
    tls: Option<IngressBackendTls>,
}

struct IngressBackendTls {
    /// `None` for public authorities.
    roots: Option<TrustedRoots>,
    /// `None` for the name of the Service in the cluster.
    server_name: Option<String>,
}

impl IngressBackendSettings {
    /// How to verify a Service in the namespace of the Ingress.
    pub(super) fn tls(&self, service: &str, ns: &str) -> Option<BackendTlsConfig> {
        let IngressBackendTls { roots, server_name } = self.tls.as_ref()?;
        let of_service = || format!("{service}.{ns}.svc");
        Some(BackendTlsConfig {
            roots: roots.clone(),
            server_name: Some(server_name.clone().unwrap_or_else(of_service)),
            ..Default::default()
        })
    }
}

/// `None` without annotations for it.
fn parse_backend_tls(
    ctx: &TranslatorCtx<'_>,
    ns: &str,
    annotations: &BTreeMap<String, String>,
    scheme: Option<Scheme>,
) -> Result<Option<IngressBackendTls>, String> {
    const CA_SECRET: &str = "axle.io/backend-ca-secret";
    const SERVER_NAME: &str = "axle.io/backend-server-name";
    let value = |key: &str| annotations.get(key).map(|value| value.trim());
    if value(CA_SECRET).or(value(SERVER_NAME)).is_none() {
        return Ok(None);
    }
    if scheme.is_some_and(|scheme| !scheme.is_tls) {
        let reason = "axle.io/backend-protocol is one without TLS";
        return Err(format!("{CA_SECRET} or {SERVER_NAME} is set, but {reason}"));
    }
    let server_name = value(SERVER_NAME)
        .map(|name| backend_server_name(name).map_err(|reason| format!("{SERVER_NAME} {reason}")));
    let roots = value(CA_SECRET).map(|name| {
        let secret = ctx.snapshot.secrets.get(&ResourceKey::new(ns, name));
        let ca = match secret {
            Some(secret) => secret.ca(),
            None => Err("does not exist or is not of type kubernetes.io/tls"),
        };
        let ca = ca.and_then(|roots| check_backend_cas(roots).map(|()| roots));
        ca.map_err(|reason| format!("{CA_SECRET}: Secret {ns}/{name} {reason}"))
    });
    Ok(Some(IngressBackendTls {
        roots: roots.transpose()?.cloned(),
        server_name: server_name.transpose()?,
    }))
}

/// An error keeps the Ingress from being served, for settings whose absence could expose something.
/// Others are left out, which is reported.
fn parse_backend_settings(
    ctx: &TranslatorCtx<'_>,
    object: &str,
    ns: &str,
    annotations: &BTreeMap<String, String>,
) -> Result<IngressBackendSettings, String> {
    let value = |key: &str| annotations.get(key).map(|value| value.trim());
    let unused = |key: &str, value: &str| {
        ctx.issue(
            object,
            format!("{key} is not used: invalid value {value:?}"),
        );
    };
    let scheme = match value("axle.io/backend-protocol") {
        None => None,
        Some(protocol) => {
            let known = known_scheme(protocol);
            Some(known.ok_or_else(|| {
                format!("axle.io/backend-protocol has the unknown value {protocol:?}")
            })?)
        }
    };
    let preserve_host = value("axle.io/preserve-host").map(|raw| {
        let parsed = raw.to_ascii_lowercase().parse::<bool>();
        parsed.unwrap_or_else(|_| {
            unused("axle.io/preserve-host", raw);
            true
        })
    });
    let retries = value("axle.io/retries").map(|raw| {
        raw.parse::<u32>().unwrap_or_else(|_| {
            unused("axle.io/retries", raw);
            0
        })
    });
    let prefix = |key: &str| {
        let prefix = annotations.get(key)?;
        if let Some(reason) = kube_path_error(prefix) {
            ctx.issue(object, format!("{key} is not used: {reason}"));
            return None;
        }
        Some(prefix.clone())
    };
    Ok(IngressBackendSettings {
        scheme,
        preserve_host: preserve_host.unwrap_or(true),
        retries: retries.unwrap_or(0).min(MAX_INGRESS_RETRIES),
        strip_prefix: prefix("axle.io/strip-prefix"),
        add_prefix: prefix("axle.io/add-prefix"),
        tls: parse_backend_tls(ctx, ns, annotations, scheme)?,
    })
}

/// Fails if a limit is meant that cannot be read, as there would be none then.
fn parse_ingress_rate_limit(
    annotations: &BTreeMap<String, String>,
) -> Result<Option<RateLimitConfig>, String> {
    let value = |key: &str| annotations.get(key).map(|value| value.trim());
    let invalid = |key: &str, value: &str| format!("{key} has the invalid value {value:?}");

    const RPS: &str = "axle.io/rate-limit-rps";
    const BURST: &str = "axle.io/rate-limit-burst";
    const STRATEGY: &str = "axle.io/rate-limit-strategy";
    let burst = match value(BURST) {
        None => None,
        Some(raw) => {
            let burst = raw.parse::<u32>().ok().filter(|burst| *burst > 0);
            Some(burst.ok_or_else(|| invalid(BURST, raw))?)
        }
    };
    let strategy = match value(STRATEGY).map(str::to_ascii_lowercase).as_deref() {
        None | Some("ip") => RateLimitStrategy::Ip,
        Some("global") => RateLimitStrategy::Global,
        Some(raw) => return Err(invalid(STRATEGY, raw)),
    };
    let Some(raw) = value(RPS) else {
        return match value(BURST).or(value(STRATEGY)) {
            Some(_) => Err(format!("{BURST} and {STRATEGY} need {RPS}")),
            None => Ok(None),
        };
    };
    let per_second = raw.parse::<f64>().ok();
    if per_second == Some(0.0) {
        return Ok(None);
    }
    let per_second = per_second.filter(|rps| rps.is_finite() && *rps > 0.0);
    Ok(Some(RateLimitConfig {
        per_second: per_second.ok_or_else(|| invalid(RPS, raw))?,
        burst,
        strategy,
        ..Default::default()
    }))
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
