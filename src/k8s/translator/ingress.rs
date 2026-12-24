use super::endpoints::{resolve_ingress_backend, tls_secret, BackendResolveErr};
use super::routes::{claim_route_keys, RouteKeySpec};
use super::*;

pub(super) fn translate_ingresses(ctx: &TranslatorCtx<'_>, acc: &mut TranslatorAcc) {
    let snapshot = ctx.snapshot;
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

    let is_default_ingress_class = ctx.snapshot.ingress_classes.values().any(|ic| {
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
    ingresses.sort_by(|a, b| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));

    let mut defaults = Vec::new();
    for ing in ingresses {
        let used = translate_ingress(ctx, acc, ing, &mut defaults);
        emit_ingress_status(ctx, acc, ing, used);
    }
    // After the rules of all Ingresses, so that a default backend never replaces an explicit path.
    for default in defaults {
        let paths = std::slice::from_ref(&ROOT_PATH);
        let routes = PathRoutes::DefaultBackend(default.backend);
        add_routes(ctx, acc, &default.settings, default.hosts, paths, routes);
    }
}

const ROOT_PATH: (&str, PathType) = ("/", PathType::Prefix);

/// `spec.defaultBackend` of an Ingress for the hosts of its rules.
struct HostDefault<'a> {
    settings: IngressSettings<'a>,
    hosts: Vec<String>,
    backend: &'a IngressBackend,
}

/// What the annotations of an Ingress set for all its routes.
#[derive(Clone)]
struct IngressSettings<'a> {
    object: String,
    ns: &'a str,
    annotations: &'a BTreeMap<String, String>,
    timeout: Option<Duration>,
    max_body_bytes: Option<usize>,
    rate_limit: Option<RateLimitConfig>,
    cors: Option<CorsConfig>,
}

impl<'a> IngressSettings<'a> {
    fn new(
        object: String,
        ns: &'a str,
        name: &str,
        annotations: &'a BTreeMap<String, String>,
    ) -> Self {
        let max_body_bytes = match annotations.get("axle.io/max-body-bytes") {
            Some(raw) => match crate::config::size::parse_byte_size(raw) {
                Ok(sz) if sz > 0 => Some(sz),
                Ok(_) => {
                    warn!(
                        ingress = %format!("{ns}/{name}"),
                        value = %raw,
                        "ignoring axle.io/max-body-bytes annotation (must be > 0); using controller default"
                    );
                    None
                }
                Err(reason) => {
                    warn!(
                        ingress = %format!("{ns}/{name}"),
                        value = %raw,
                        reason = %reason,
                        "ignoring invalid axle.io/max-body-bytes annotation; using controller default"
                    );
                    None
                }
            },
            None => None,
        };
        Self {
            object,
            ns,
            annotations,
            timeout: parse_kube_timeout_value(
                annotations.get("axle.io/timeout").map(String::as_str),
                "Ingress",
                ns,
                name,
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
    ctx: &TranslatorCtx<'a>,
    acc: &mut TranslatorAcc,
    ing: &'a Ingress,
    defaults: &mut Vec<HostDefault<'a>>,
) -> IngressUse {
    let ns = ing.metadata.namespace.as_deref().unwrap_or("default");
    let name = ing.metadata.name.as_deref().unwrap_or("");
    let object = format!("Ingress {ns}/{name}");
    if let Some(reason) = ing.metadata.over_limit {
        acc.issue(&object, reason);
        return IngressUse::Refused;
    }
    let Some(spec) = &ing.spec else {
        return IngressUse::Served;
    };

    // Counted for the whole Ingress first, so that it is used completely or not at all.
    let annotation_bytes: usize = ing.metadata.annotations.values().map(String::len).sum();
    let paths: usize = spec
        .rules
        .iter()
        .map(|r| r.http.as_ref().map_or(0, |h| h.paths.len()))
        .sum();
    let host_defaults = match &spec.default_backend {
        Some(_) => spec.rules.len(),
        None => 0,
    };
    let routes = (paths + host_defaults) * (1 + annotation_bytes / ROUTE_SETTINGS_BYTES);
    if !ctx.charge(ns, routes) {
        acc.issue(
            &object,
            "does not fit into --max-namespace-routes of its namespace",
        );
        return IngressUse::Refused;
    }

    let may_serve = |acc: &mut TranslatorAcc, host: Option<&str>| {
        if ctx.ctrl.allow_ingress_on_gateway_hosts {
            return true;
        }
        let refusal = match acc.owners.check_ingress_route(ns, host) {
            Ok(()) => return true,
            Err(owner) => format!(
                "host {} belongs to Gateway {}/{}",
                host.unwrap_or("(any)"),
                owner.namespace,
                owner.name
            ),
        };
        acc.issue(&object, refusal);
        false
    };

    // TLS Secrets on Ingress (same namespace only per K8s Ingress spec)
    for tls in &spec.tls {
        let Some(secret_name) = tls.secret_name.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        let cert = match tls_secret(ctx.snapshot, ns, secret_name) {
            Ok(cert) => cert,
            Err(reason) => {
                acc.issue(&object, format!("Secret {ns}/{secret_name} {reason}"));
                continue;
            }
        };
        if tls.hosts.is_empty() {
            let namespace = ns.to_string();
            acc.add_unnamed_cert(cert, CertSource::Ingress { namespace });
            continue;
        }
        let mut hosts = Vec::new();
        for host in tls.hosts.iter().filter_map(|h| normalize_sni_host(h)) {
            let refusal = match acc.owners.check_ingress_cert(ns, &host) {
                Err(owner) if !ctx.ctrl.allow_ingress_on_gateway_hosts => format!(
                    "certificate for {host} not used, as Gateway {}/{} owns the hostname",
                    owner.namespace, owner.name
                ),
                _ => {
                    hosts.push(host);
                    continue;
                }
            };
            acc.issue(&object, refusal);
        }
        acc.add_cert(cert, hosts);
    }

    let settings = IngressSettings::new(object.clone(), ns, name, &ing.metadata.annotations);
    let is_global_default = ctx
        .ctrl
        .default_backend_ingress
        .as_ref()
        .is_some_and(|key| key.namespace == ns && key.name == name);
    let (mut served, mut refused) = (false, false);
    if let Some(backend) = spec.default_backend.as_ref().filter(|_| is_global_default) {
        served = true;
        match resolve_ingress_backend(ctx, ns, backend, &ing.metadata.annotations) {
            Ok(backend) => acc.default_backend = Some(backend),
            Err(_) => acc.default_status = Some(503),
        }
    }

    let mut default_hosts = BTreeSet::new();
    for rule in &spec.rules {
        let host = match rule
            .host
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            None => None,
            Some(host) => match normalize_route_host(host) {
                Ok(host) => Some(host),
                Err(reason) => {
                    acc.issue(&object, format!("invalid host {host:?}: {reason}"));
                    refused = true;
                    continue;
                }
            },
        };
        if !may_serve(acc, host.as_deref()) {
            refused = true;
            continue;
        }
        served = true;
        acc.ingress_hosts
            .entry(host.clone())
            .or_default()
            .insert(ns.to_string());
        let paths = rule.http.as_ref().map_or(&[][..], |http| &http.paths);
        let routes = PathRoutes::Rule(paths);
        let paths: Vec<(&str, PathType)> = paths
            .iter()
            .map(|p| {
                let path_type = match p.path_type.as_str() {
                    "Exact" => PathType::Exact,
                    _ => PathType::Prefix, // "Prefix" | "ImplementationSpecific"
                };
                (p.path.as_deref().unwrap_or("/"), path_type)
            })
            .collect();
        let hosts: Vec<String> = host.iter().cloned().collect();
        add_routes(ctx, acc, &settings, hosts, &paths, routes);
        default_hosts.extend(host);
    }

    if let Some(backend) = &spec.default_backend {
        if !default_hosts.is_empty() {
            defaults.push(HostDefault {
                settings,
                hosts: default_hosts.into_iter().collect(),
                backend,
            });
        } else if !is_global_default {
            refused = true;
            acc.issue(
                &object,
                "spec.defaultBackend without a rule for a host is only used for the Ingress that \
                 --default-backend-ingress names",
            );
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

fn add_routes(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc,
    settings: &IngressSettings<'_>,
    hosts: Vec<String>,
    paths: &[(&str, PathType)],
    routes: PathRoutes<'_>,
) {
    let IngressSettings {
        object,
        ns,
        annotations,
        ..
    } = settings;
    for (i, &(raw_path, path_type)) in paths.iter().enumerate() {
        if !is_valid_kube_path_value(raw_path) {
            acc.issue(object, format!("invalid path {raw_path:?}"));
            continue;
        }
        let mut ep_hosts = hosts.clone();
        if !claim_route_keys(
            &mut acc.seen_routes,
            &mut ep_hosts,
            &RouteKeySpec {
                proto: None,
                method: "ANY",
                path_type,
                raw_path,
                match_headers: &[],
                match_query_params: &[],
            },
        ) {
            if matches!(routes, PathRoutes::Rule(_)) {
                acc.issue(
                    object,
                    format!("path {raw_path} is already served by an older Ingress or a Gateway"),
                );
            }
            continue;
        }

        let backend = match routes {
            PathRoutes::Rule(paths) => &paths[i].backend,
            PathRoutes::DefaultBackend(backend) => backend,
        };
        let resolved = resolve_ingress_backend(ctx, ns, backend, annotations);
        if matches!(resolved, Err(BackendResolveErr::OverLimit)) {
            acc.issue(
                object,
                "its Services do not fit into --max-namespace-routes of its namespace",
            );
        }
        let (backends, static_status) = match resolved {
            Ok(b) => (vec![b], None),
            Err(_) => (Vec::new(), Some(503)),
        };
        acc.endpoints.push(EndpointConfig {
            hosts: ep_hosts,
            path: raw_path.to_string(),
            path_type,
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
