use super::endpoints::{extract_tls_secret, resolve_ingress_backend};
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
        .filter(|ing| {
            let Some(spec) = &ing.spec else {
                return false;
            };
            if let Some(ns_filter) = &ctx.ctrl.namespace {
                if ing.metadata.namespace.as_deref() != Some(ns_filter.as_str()) {
                    return false;
                }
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

    for ing in ingresses {
        let ns = ing.metadata.namespace.as_deref().unwrap_or("default");
        let name = ing.metadata.name.as_deref().unwrap_or("");
        let Some(spec) = &ing.spec else {
            continue;
        };
        let ann = &ing.metadata.annotations;

        // TLS Secrets on Ingress (same namespace only per K8s Ingress spec)
        for tls in &spec.tls {
            let Some(secret_name) = tls.secret_name.as_deref().filter(|s| !s.is_empty()) else {
                continue;
            };
            if let Some((cert_pem, key_pem)) = extract_tls_secret(ctx.snapshot, ns, secret_name) {
                let mut entry_hosts = Vec::new();
                for raw_h in &tls.hosts {
                    if let Ok(norm) = normalize_route_host(raw_h) {
                        if !norm.starts_with('[')
                            && norm.parse::<IpAddr>().is_err()
                            && acc.seen_tls_hosts.insert(norm.clone())
                        {
                            entry_hosts.push(norm);
                        }
                    }
                }
                if !entry_hosts.is_empty() {
                    acc.pem_certs.push(PemCertEntry {
                        hosts: entry_hosts,
                        cert_pem,
                        key_pem,
                        default: false,
                    });
                } else if tls.hosts.is_empty() {
                    acc.deferred_hostless_certs.push((cert_pem, key_pem));
                }
            } else {
                warn!(
                    ingress = %format!("{ns}/{name}"),
                    secret = %format!("{ns}/{secret_name}"),
                    "Ingress TLS secret missing or invalid; skipping cert"
                );
            }
        }

        // Optional spec.defaultBackend (oldest Ingress wins)
        if acc.default_backend.is_none() {
            if let Some(def) = &spec.default_backend {
                if let Ok(b) = resolve_ingress_backend(ctx, ns, def, ann) {
                    acc.default_backend = Some(b);
                }
            }
        }

        let ep_timeout = parse_kube_timeout_value(
            ann.get("axle.io/timeout").map(String::as_str),
            "Ingress",
            ns,
            name,
            "axle.io/timeout",
        );
        let ep_max_body_bytes = match ann.get("axle.io/max-body-bytes") {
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
        let ep_rate_limit = parse_ingress_rate_limit(ann);
        let ep_cors = parse_ingress_cors(ann);

        for rule in &spec.rules {
            let Some(http_rule) = &rule.http else {
                continue;
            };
            let rule_hosts: Vec<String> = match rule.host.as_deref().map(str::trim) {
                Some(h) if !h.is_empty() => match normalize_route_host(h) {
                    Ok(norm) => vec![norm],
                    Err(msg) => {
                        warn!(
                            ingress = %format!("{ns}/{name}"),
                            host = h,
                            reason = msg,
                            "skipping Ingress rule with invalid host"
                        );
                        continue;
                    }
                },
                _ => Vec::new(),
            };

            for path_rule in &http_rule.paths {
                let raw_path = path_rule.path.as_deref().unwrap_or("/");
                if !is_valid_kube_path_value(raw_path) {
                    warn!(
                        ingress = %format!("{ns}/{name}"),
                        path = raw_path,
                        "skipping Ingress path with invalid syntax"
                    );
                    continue;
                }
                let path_type = match path_rule.path_type.as_str() {
                    "Exact" => PathType::Exact,
                    _ => PathType::Prefix, // "Prefix" | "ImplementationSpecific"
                };

                let mut ep_hosts = rule_hosts.clone();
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
                    warn!(
                        ingress = %format!("{ns}/{name}"),
                        path = raw_path,
                        "duplicate Ingress route conflicted with higher-precedence route; skipping"
                    );
                    continue;
                }

                let (backends, static_status) =
                    match resolve_ingress_backend(ctx, ns, &path_rule.backend, ann) {
                        Ok(b) => (vec![b], None),
                        Err(_) => (Vec::new(), Some(503)),
                    };

                acc.endpoints.push(EndpointConfig {
                    hosts: ep_hosts,
                    path: raw_path.to_string(),
                    path_type,
                    method: "ANY".to_string(),
                    timeout: ep_timeout,
                    max_body_bytes: ep_max_body_bytes,
                    cors: ep_cors.clone(),
                    output_encoding: OutputEncoding::NoOp,
                    input_headers: Some(vec!["*".to_string()]),
                    input_query_strings: Some(vec!["*".to_string()]),
                    rate_limit: ep_rate_limit.clone(),
                    static_status,
                    backends,
                    ..Default::default()
                });
            }
        }

        if !name.is_empty() {
            if let Some(pub_addr) = &ctx.ctrl.publish_address {
                let lb_entry = if pub_addr.parse::<IpAddr>().is_ok() {
                    serde_json::json!({ "ip": pub_addr })
                } else {
                    serde_json::json!({ "hostname": pub_addr })
                };
                let enc_ns = percent_encode_component(ns);
                let enc_name = percent_encode_component(name);
                acc.status_patches.push(StatusPatch {
                        status_path: format!(
                            "/apis/networking.k8s.io/v1/namespaces/{enc_ns}/ingresses/{enc_name}/status"
                        ),
                        body: serde_json::json!({
                            "status": {
                                "loadBalancer": {
                                    "ingress": [lb_entry]
                                }
                            }
                        }),
                    });
            }
        }
    }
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
