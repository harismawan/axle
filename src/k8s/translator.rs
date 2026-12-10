use crate::config::{
    normalize_route_host, BackendConfig, CorsConfig, EndpointConfig, GatewayConfig, HostEntry,
    ListenerProtocol, OutputEncoding, PathType, RateLimitConfig, RateLimitStrategy, RedirectConfig,
};
use crate::k8s::client::percent_encode_component;
use crate::k8s::types::{
    EndpointSlice, Gateway, GatewayClass, HttpRoute, HttpRouteFilter, Ingress, IngressBackend,
    IngressClass, IntOrString, ReferenceGrant, ResourceKey, Secret, Service,
};
use crate::k8s::{KubeControllerConfig, KubeMode};
use crate::tls::PemCertEntry;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use http::header::{HeaderName, HeaderValue};
use http::Method;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;
use tracing::warn;

/// Complete in-memory snapshot of watched Kubernetes resources.
#[derive(Debug, Clone, Default)]
pub struct KubeSnapshot {
    pub services: BTreeMap<ResourceKey, Service>,
    pub endpoint_slices: BTreeMap<ResourceKey, EndpointSlice>,
    pub secrets: BTreeMap<ResourceKey, Secret>,
    pub ingress_classes: BTreeMap<ResourceKey, IngressClass>,
    pub ingresses: BTreeMap<ResourceKey, Ingress>,
    pub gateway_classes: BTreeMap<ResourceKey, GatewayClass>,
    pub gateways: BTreeMap<ResourceKey, Gateway>,
    pub http_routes: BTreeMap<ResourceKey, HttpRoute>,
    pub reference_grants: BTreeMap<ResourceKey, ReferenceGrant>,
}

/// Status merge-patch queued for the leader replica to push back to the Kubernetes API server.
#[derive(Debug, Clone, PartialEq)]
pub struct StatusPatch {
    pub status_path: String,
    pub body: serde_json::Value,
}

/// Result of compiling a [`KubeSnapshot`] into Axle's live data-plane configuration + TLS certs.
pub struct TranslatedState {
    pub config: GatewayConfig,
    pub pem_certs: Vec<PemCertEntry>,
    pub status_patches: Vec<StatusPatch>,
}

/// Sentinel timestamp stamped by the translator and replaced by the controller's monotonic
/// condition transition tracker before patching the Kubernetes API server.
pub(crate) const TRANSITION_TIME_PLACEHOLDER: &str = "__AXLE_TRANSITION_TIME__";

const MAX_INGRESS_RETRIES: u32 = 10;

type SeenRouteKey = (
    Option<ListenerProtocol>,
    Option<String>,
    String,
    bool,
    String,
);

/// Compile a full [`KubeSnapshot`] deterministically into an Axle [`GatewayConfig`],
/// in-memory SNI [`PemCertEntry`] list, and Kubernetes `.status` updates.
pub fn translate_snapshot(snapshot: &KubeSnapshot, ctrl: &KubeControllerConfig) -> TranslatedState {
    let mut endpoints: Vec<EndpointConfig> = Vec::new();
    let mut default_backend: Option<BackendConfig> = None;
    let mut seen_routes: HashSet<SeenRouteKey> = HashSet::new();
    let mut pem_certs: Vec<PemCertEntry> = Vec::new();
    let mut seen_tls_hosts: HashSet<String> = HashSet::new();
    let mut has_default_cert = false;
    let mut status_patches: Vec<StatusPatch> = Vec::new();

    // Index EndpointSlices by `(namespace, service_name)` for O(1) lookup
    let mut slices_by_svc: HashMap<(String, String), Vec<&EndpointSlice>> = HashMap::new();
    for slice in snapshot.endpoint_slices.values() {
        let ns = slice.metadata.namespace.clone().unwrap_or_default();
        if let Some(svc_name) = slice.metadata.labels.get("kubernetes.io/service-name") {
            slices_by_svc
                .entry((ns, svc_name.clone()))
                .or_default()
                .push(slice);
        }
    }

    // 1. Kubernetes Ingress (`networking.k8s.io/v1`)
    if matches!(ctrl.mode, KubeMode::Auto | KubeMode::Ingress) {
        let named_class_exists = snapshot
            .ingress_classes
            .values()
            .any(|ic| ic.metadata.name.as_deref() == Some(ctrl.ingress_class.as_str()));

        let matching_class_names: HashSet<String> = snapshot
            .ingress_classes
            .values()
            .filter_map(|ic| {
                let name = ic.metadata.name.as_deref()?;
                let controller = ic.spec.as_ref().and_then(|s| s.controller.as_deref());
                // Only match an IngressClass whose controller matches ours (never hijack another controller's class)
                if controller == Some(ctrl.ingress_controller_name.as_str()) {
                    Some(name.to_string())
                } else {
                    None
                }
            })
            .collect();

        let is_default_ingress_class = snapshot.ingress_classes.values().any(|ic| {
            let owned = ic.spec.as_ref().and_then(|s| s.controller.as_deref())
                == Some(ctrl.ingress_controller_name.as_str());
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
                if let Some(ns_filter) = &ctrl.namespace {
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
                            || (!named_class_exists && cls == ctrl.ingress_class)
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
                if let Some((cert_pem, key_pem)) = extract_tls_secret(snapshot, ns, secret_name) {
                    let mut entry_hosts = Vec::new();
                    for raw_h in &tls.hosts {
                        if let Ok(norm) = normalize_route_host(raw_h) {
                            if !norm.starts_with('[')
                                && norm.parse::<IpAddr>().is_err()
                                && seen_tls_hosts.insert(norm.clone())
                            {
                                entry_hosts.push(norm);
                            }
                        }
                    }
                    if !entry_hosts.is_empty() {
                        pem_certs.push(PemCertEntry {
                            hosts: entry_hosts,
                            cert_pem,
                            key_pem,
                            default: false,
                        });
                    } else if tls.hosts.is_empty() && !has_default_cert {
                        has_default_cert = true;
                        pem_certs.push(PemCertEntry {
                            hosts: Vec::new(),
                            cert_pem,
                            key_pem,
                            default: true,
                        });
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
            if default_backend.is_none() {
                if let Some(def) = &spec.default_backend {
                    if let Ok(b) = resolve_ingress_backend(snapshot, &slices_by_svc, ns, def, ann) {
                        default_backend = Some(b);
                    }
                }
            }

            let ep_timeout = ann
                .get("axle.io/timeout")
                .and_then(|v| crate::config::duration::parse_duration(v.trim()).ok())
                .filter(|d| !d.is_zero());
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

                    if !claim_route_keys(
                        &mut seen_routes,
                        None,
                        &rule_hosts,
                        "ANY",
                        path_type,
                        raw_path,
                    ) {
                        warn!(
                            ingress = %format!("{ns}/{name}"),
                            path = raw_path,
                            "duplicate Ingress route conflicted with higher-precedence route; skipping"
                        );
                        continue;
                    }

                    let (backends, static_status) = match resolve_ingress_backend(
                        snapshot,
                        &slices_by_svc,
                        ns,
                        &path_rule.backend,
                        ann,
                    ) {
                        Ok(b) => (vec![b], None),
                        Err(BackendResolveErr::NoReadyEndpoints) => (Vec::new(), Some(503)),
                        Err(_) => (Vec::new(), Some(503)),
                    };

                    endpoints.push(EndpointConfig {
                        hosts: rule_hosts.clone(),
                        path: raw_path.to_string(),
                        path_type,
                        listener_protocol: None,
                        method: "ANY".to_string(),
                        timeout: ep_timeout,
                        max_body_bytes: None,
                        access_log: None,
                        compression: None,
                        cors: ep_cors.clone(),
                        output_encoding: OutputEncoding::NoOp,
                        input_headers: Some(vec!["*".to_string()]),
                        input_query_strings: Some(vec!["*".to_string()]),
                        request_headers: HashMap::new(),
                        remove_request_headers: Vec::new(),
                        response_headers: HashMap::new(),
                        set_response_headers: HashMap::new(),
                        remove_response_headers: Vec::new(),
                        cache_ttl: None,
                        cache_max_bytes: None,
                        cache_stale_while_revalidate: None,
                        rate_limit: ep_rate_limit.clone(),
                        auth: None,
                        authorization: None,
                        redirect: None,
                        static_status,
                        backends,
                    });
                }
            }

            if !name.is_empty() {
                if let Some(pub_addr) = &ctrl.publish_address {
                    let lb_entry = if pub_addr.parse::<IpAddr>().is_ok() {
                        serde_json::json!({ "ip": pub_addr })
                    } else {
                        serde_json::json!({ "hostname": pub_addr })
                    };
                    let enc_ns = percent_encode_component(ns);
                    let enc_name = percent_encode_component(name);
                    status_patches.push(StatusPatch {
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

    // 2. Kubernetes Gateway API (`gateway.networking.k8s.io/v1`)
    if matches!(ctrl.mode, KubeMode::Auto | KubeMode::Gateway) {
        let mut owned_classes: HashSet<String> = HashSet::new();
        for gc in snapshot.gateway_classes.values() {
            if gc.spec.controller_name == ctrl.controller_name {
                if let Some(name) = &gc.metadata.name {
                    owned_classes.insert(name.clone());
                    let gen = gc.metadata.generation.unwrap_or(1);
                    let enc_name = percent_encode_component(name);
                    status_patches.push(StatusPatch {
                        status_path: format!(
                            "/apis/gateway.networking.k8s.io/v1/gatewayclasses/{enc_name}/status"
                        ),
                        body: serde_json::json!({
                            "status": {
                                "conditions": [{
                                    "type": "Accepted",
                                    "status": "True",
                                    "observedGeneration": gen,
                                    "reason": "Accepted",
                                    "message": "GatewayClass is accepted by Axle",
                                    "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                                }]
                            }
                        }),
                    });
                }
            }
        }

        // Collect owned Gateways in deterministic oldest-first order for TLS cert precedence
        let mut owned_gateways_list: Vec<(ResourceKey, &Gateway)> = snapshot
            .gateways
            .values()
            .filter(|gw| {
                if !owned_classes.contains(&gw.spec.gateway_class_name) {
                    return false;
                }
                if let Some(ns_filter) = &ctrl.namespace {
                    gw.metadata.namespace.as_deref() == Some(ns_filter.as_str())
                } else {
                    true
                }
            })
            .map(|gw| (ResourceKey::from_meta(&gw.metadata), gw))
            .collect();
        owned_gateways_list
            .sort_by(|(_, a), (_, b)| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));

        let owned_gateways_map: HashMap<ResourceKey, &Gateway> = owned_gateways_list
            .iter()
            .map(|(k, gw)| (k.clone(), *gw))
            .collect();

        // Track listener status (`accepted`, `accepted_reason`, `resolved_refs`, `attached_routes`)
        let mut gw_listener_accepted: HashMap<(ResourceKey, String), (bool, &'static str)> =
            HashMap::new();
        let mut gw_listener_refs_ok: HashMap<(ResourceKey, String), bool> = HashMap::new();
        let mut gw_listener_attached: HashMap<(ResourceKey, String), usize> = HashMap::new();

        // Validate listeners & load TLS certificates (enforcing ReferenceGrant!)
        for (gw_key, gw) in &owned_gateways_list {
            for listener in &gw.spec.listeners {
                let mut accepted = true;
                let mut accept_reason = "Accepted";
                let mut refs_ok = true;

                let is_http = listener.protocol.eq_ignore_ascii_case("HTTP");
                let is_https = listener.protocol.eq_ignore_ascii_case("HTTPS");
                if !is_http && !is_https {
                    accepted = false;
                    accept_reason = "UnsupportedProtocol";
                }

                if is_https {
                    if let Some(tls) = &listener.tls {
                        if let Some(mode) = tls.mode.as_deref() {
                            if !mode.eq_ignore_ascii_case("Terminate") {
                                accepted = false;
                                accept_reason = "UnsupportedValue";
                            }
                        }
                        if tls.certificate_refs.is_empty() {
                            refs_ok = false;
                        }
                        if accepted {
                            for cert_ref in &tls.certificate_refs {
                                let ref_group = cert_ref.group.as_deref().unwrap_or("");
                                let ref_kind = cert_ref
                                    .kind
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("Secret");
                                if !is_core_group(ref_group) || ref_kind != "Secret" {
                                    refs_ok = false;
                                    continue;
                                }
                                let target_ns = cert_ref
                                    .namespace
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(gw_key.namespace.as_str());
                                if !is_ref_permitted(
                                    snapshot,
                                    "gateway.networking.k8s.io",
                                    "Gateway",
                                    &gw_key.namespace,
                                    "",
                                    "Secret",
                                    target_ns,
                                    &cert_ref.name,
                                ) {
                                    warn!(
                                        gateway = %format!("{}/{}", gw_key.namespace, gw_key.name),
                                        listener = %listener.name,
                                        secret = %format!("{target_ns}/{}", cert_ref.name),
                                        "cross-namespace Gateway -> Secret ref denied (missing ReferenceGrant)"
                                    );
                                    refs_ok = false;
                                    continue;
                                }

                                let Some((cert_pem, key_pem)) =
                                    extract_tls_secret(snapshot, target_ns, &cert_ref.name)
                                else {
                                    warn!(
                                        gateway = %format!("{}/{}", gw_key.namespace, gw_key.name),
                                        listener = %listener.name,
                                        secret = %format!("{target_ns}/{}", cert_ref.name),
                                        "Gateway TLS secret missing or invalid"
                                    );
                                    refs_ok = false;
                                    continue;
                                };

                                if let Some(raw_h) =
                                    listener.hostname.as_deref().filter(|s| !s.is_empty())
                                {
                                    match normalize_route_host(raw_h) {
                                        Ok(norm)
                                            if !norm.starts_with('[')
                                                && norm.parse::<IpAddr>().is_err() =>
                                        {
                                            if seen_tls_hosts.insert(norm.clone()) {
                                                pem_certs.push(PemCertEntry {
                                                    hosts: vec![norm],
                                                    cert_pem,
                                                    key_pem,
                                                    default: false,
                                                });
                                            }
                                        }
                                        _ => {
                                            refs_ok = false;
                                        }
                                    }
                                } else if !has_default_cert {
                                    has_default_cert = true;
                                    pem_certs.push(PemCertEntry {
                                        hosts: Vec::new(),
                                        cert_pem,
                                        key_pem,
                                        default: true,
                                    });
                                }
                            }
                        }
                    } else {
                        refs_ok = false;
                    }
                }

                gw_listener_accepted.insert(
                    (gw_key.clone(), listener.name.clone()),
                    (accepted, accept_reason),
                );
                gw_listener_refs_ok.insert((gw_key.clone(), listener.name.clone()), refs_ok);
            }
        }

        // Translate HTTPRoutes in deterministic order (oldest creationTimestamp -> ns/name)
        let mut routes: Vec<&HttpRoute> = snapshot
            .http_routes
            .values()
            .filter(|r| {
                if let Some(ns_filter) = &ctrl.namespace {
                    r.metadata.namespace.as_deref() == Some(ns_filter.as_str())
                } else {
                    true
                }
            })
            .collect();
        routes.sort_by(|a, b| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));

        for route in routes {
            let route_ns = route.metadata.namespace.as_deref().unwrap_or("default");
            let route_name = route.metadata.name.as_deref().unwrap_or("");
            let route_gen = route.metadata.generation.unwrap_or(1);

            let mut parent_statuses: Vec<serde_json::Value> = Vec::new();
            let mut matched_any_owned_parent = false;

            // Track attached hostnames separately per listener protocol (HTTP vs HTTPS)
            let mut http_hosts: Vec<String> = Vec::new();
            let mut http_unscoped = false;
            let mut https_hosts: Vec<String> = Vec::new();
            let mut https_unscoped = false;

            for parent_ref in &route.spec.parent_refs {
                let p_group = parent_ref
                    .group
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("gateway.networking.k8s.io");
                let p_kind = parent_ref
                    .kind
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Gateway");
                if p_group != "gateway.networking.k8s.io" || p_kind != "Gateway" {
                    continue;
                }
                let p_ns = parent_ref
                    .namespace
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(route_ns);
                let gw_key = ResourceKey::new(p_ns, &parent_ref.name);
                let Some(gw) = owned_gateways_map.get(&gw_key) else {
                    continue;
                };
                matched_any_owned_parent = true;

                let mut accepted = false;
                let mut reason = "NoMatchingParent";
                let mut listener_matched = false;

                for listener in &gw.spec.listeners {
                    if let Some(sec) = parent_ref.section_name.as_deref().filter(|s| !s.is_empty())
                    {
                        if listener.name != sec {
                            continue;
                        }
                    }
                    if let Some(port) = parent_ref.port {
                        if listener.port != port {
                            continue;
                        }
                    }
                    let (l_accepted, _) = gw_listener_accepted
                        .get(&(gw_key.clone(), listener.name.clone()))
                        .copied()
                        .unwrap_or((false, "UnsupportedProtocol"));
                    if !l_accepted {
                        continue;
                    }
                    listener_matched = true;

                    if !listener_allows_route_ns(listener, p_ns, route_ns) {
                        reason = "NotAllowedByListeners";
                        continue;
                    }

                    let is_https = listener.protocol.eq_ignore_ascii_case("HTTPS");
                    match intersect_hostnames(listener.hostname.as_deref(), &route.spec.hostnames) {
                        HostIntersection::Unscoped => {
                            accepted = true;
                            if is_https {
                                https_unscoped = true;
                            } else {
                                http_unscoped = true;
                            }
                            *gw_listener_attached
                                .entry((gw_key.clone(), listener.name.clone()))
                                .or_insert(0) += 1;
                        }
                        HostIntersection::Matched(hs) => {
                            accepted = true;
                            let target = if is_https {
                                &mut https_hosts
                            } else {
                                &mut http_hosts
                            };
                            for h in hs {
                                if !target.contains(&h) {
                                    target.push(h);
                                }
                            }
                            *gw_listener_attached
                                .entry((gw_key.clone(), listener.name.clone()))
                                .or_insert(0) += 1;
                        }
                        HostIntersection::None => {
                            if reason == "NoMatchingParent" {
                                reason = "NoMatchingListenerHostname";
                            }
                        }
                    }
                }

                if !listener_matched {
                    reason = "NoMatchingParent";
                }
                if accepted {
                    reason = "Accepted";
                }

                let mut parent_ref_json = serde_json::json!({
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "namespace": p_ns,
                    "name": parent_ref.name,
                });
                if let Some(sec) = parent_ref.section_name.as_deref().filter(|s| !s.is_empty()) {
                    parent_ref_json["sectionName"] = serde_json::json!(sec);
                }
                if let Some(port) = parent_ref.port {
                    parent_ref_json["port"] = serde_json::json!(port);
                }
                parent_statuses.push(serde_json::json!({
                    "parentRef": parent_ref_json,
                    "controllerName": ctrl.controller_name,
                    "conditions": [
                        {
                            "type": "Accepted",
                            "status": if accepted { "True" } else { "False" },
                            "observedGeneration": route_gen,
                            "reason": reason,
                            "message": if accepted { "Route accepted by Axle" } else { "Route did not attach to listener" },
                            "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                        }
                    ]
                }));
            }

            if !matched_any_owned_parent {
                continue;
            }

            // Build protocol-scoped host sets to emit routes for
            let mut protocol_scopes: Vec<(ListenerProtocol, Vec<String>)> = Vec::new();
            if http_unscoped || !http_hosts.is_empty() {
                let hs = if http_unscoped {
                    Vec::new()
                } else {
                    http_hosts.sort();
                    http_hosts
                };
                protocol_scopes.push((ListenerProtocol::Http, hs));
            }
            if https_unscoped || !https_hosts.is_empty() {
                let hs = if https_unscoped {
                    Vec::new()
                } else {
                    https_hosts.sort();
                    https_hosts
                };
                protocol_scopes.push((ListenerProtocol::Https, hs));
            }

            let mut all_refs_resolved = true;
            let mut ref_error_reason = "ResolvedRefs";
            let mut rule_validation_error: Option<&'static str> = None;

            if !protocol_scopes.is_empty() {
                for rule in &route.spec.rules {
                    let parsed_filters = match parse_http_route_filters(&rule.filters) {
                        Ok(f) => f,
                        Err(reason) => {
                            warn!(
                                httproute = %format!("{route_ns}/{route_name}"),
                                reason,
                                "rejecting HTTPRoute rule with invalid/unsupported filter (fail-closed)"
                            );
                            rule_validation_error.get_or_insert(reason);
                            continue;
                        }
                    };

                    let ep_timeout = rule
                        .timeouts
                        .as_ref()
                        .and_then(|t| t.request.as_deref())
                        .and_then(|s| crate::config::duration::parse_duration(s.trim()).ok())
                        .filter(|d| !d.is_zero());
                    let backend_timeout = rule
                        .timeouts
                        .as_ref()
                        .and_then(|t| t.backend_request.as_deref())
                        .and_then(|s| crate::config::duration::parse_duration(s.trim()).ok())
                        .filter(|d| !d.is_zero());

                    let (resolved_backend, static_status) = if parsed_filters.redirect.is_some() {
                        (None, None)
                    } else {
                        match resolve_http_route_backend(
                            snapshot,
                            &slices_by_svc,
                            route_ns,
                            &rule.backend_refs,
                            backend_timeout,
                            &parsed_filters,
                        ) {
                            Ok((b, warn_reason)) => {
                                if let Some(r) = warn_reason {
                                    all_refs_resolved = false;
                                    ref_error_reason = r;
                                }
                                (Some(b), None)
                            }
                            Err(BackendResolveErr::NoReadyEndpoints) => (None, Some(503)),
                            Err(BackendResolveErr::StatusReason(reason)) => {
                                all_refs_resolved = false;
                                ref_error_reason = reason;
                                (None, Some(500))
                            }
                        }
                    };

                    // Per Gateway API spec: empty `matches` defaults to `PathPrefix "/"`
                    let default_matches = [crate::k8s::types::HttpRouteMatch::default()];
                    let matches = if rule.matches.is_empty() {
                        &default_matches[..]
                    } else {
                        &rule.matches[..]
                    };

                    for m in matches {
                        // Fail closed on unsupported header or queryParam matchers so auth/routing
                        // conditions are NEVER silently dropped.
                        if !m.headers.is_empty() || !m.query_params.is_empty() {
                            warn!(
                                httproute = %format!("{route_ns}/{route_name}"),
                                "rejecting HTTPRoute match using unsupported headers/queryParams matcher (fail-closed)"
                            );
                            rule_validation_error.get_or_insert("UnsupportedValue");
                            continue;
                        }

                        let raw_path = m
                            .path
                            .as_ref()
                            .and_then(|p| p.value.as_deref())
                            .unwrap_or("/");
                        if !is_valid_kube_path_value(raw_path) {
                            warn!(
                                httproute = %format!("{route_ns}/{route_name}"),
                                path = raw_path,
                                "rejecting HTTPRoute match with invalid path"
                            );
                            rule_validation_error.get_or_insert("UnsupportedValue");
                            continue;
                        }

                        let match_type_str = m
                            .path
                            .as_ref()
                            .and_then(|p| p.match_type.as_deref())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("PathPrefix");
                        let path_type = match match_type_str {
                            "Exact" => PathType::Exact,
                            "PathPrefix" => PathType::Prefix,
                            other => {
                                warn!(
                                    httproute = %format!("{route_ns}/{route_name}"),
                                    match_type = other,
                                    "rejecting unsupported HTTPRoute path match type (fail-closed)"
                                );
                                rule_validation_error.get_or_insert("UnsupportedValue");
                                continue;
                            }
                        };

                        // Reject incompatible ReplacePrefixMatch redirect/rewrite on Exact match
                        if parsed_filters
                            .redirect
                            .as_ref()
                            .is_some_and(|r| r.replace_prefix.is_some())
                            && path_type != PathType::Prefix
                        {
                            warn!(
                                httproute = %format!("{route_ns}/{route_name}"),
                                "rejecting RequestRedirect ReplacePrefixMatch on Exact path match"
                            );
                            rule_validation_error.get_or_insert("IncompatibleFilters");
                            continue;
                        }
                        if parsed_filters.rewrite_replace_prefix.is_some()
                            && path_type != PathType::Prefix
                        {
                            warn!(
                                httproute = %format!("{route_ns}/{route_name}"),
                                "rejecting URLRewrite ReplacePrefixMatch on Exact path match"
                            );
                            rule_validation_error.get_or_insert("IncompatibleFilters");
                            continue;
                        }

                        let method = match m.method.as_deref().filter(|s| !s.is_empty()) {
                            Some(meth) => {
                                let up = meth.to_uppercase();
                                if Method::from_bytes(up.as_bytes()).is_ok() {
                                    up
                                } else {
                                    rule_validation_error.get_or_insert("UnsupportedValue");
                                    continue;
                                }
                            }
                            None => "ANY".to_string(),
                        };

                        let mut backend_opt = resolved_backend.clone();
                        if let Some(ref mut b) = backend_opt {
                            if let Some(rep_prefix) = &parsed_filters.rewrite_replace_prefix {
                                b.strip_prefix = Some(raw_path.to_string());
                                b.add_prefix = Some(rep_prefix.clone());
                            } else if let Some(rep_full) = &parsed_filters.rewrite_replace_full {
                                b.url_pattern = Some(rep_full.clone());
                            }
                        }

                        for (proto, effective_hosts) in &protocol_scopes {
                            if !claim_route_keys(
                                &mut seen_routes,
                                Some(*proto),
                                effective_hosts,
                                &method,
                                path_type,
                                raw_path,
                            ) {
                                warn!(
                                    httproute = %format!("{route_ns}/{route_name}"),
                                    protocol = ?proto,
                                    method = %method,
                                    path = raw_path,
                                    "duplicate HTTPRoute conflicted with higher-precedence route; skipping"
                                );
                                continue;
                            }

                            endpoints.push(EndpointConfig {
                                hosts: effective_hosts.clone(),
                                path: raw_path.to_string(),
                                path_type,
                                listener_protocol: Some(*proto),
                                method: method.clone(),
                                timeout: ep_timeout,
                                max_body_bytes: None,
                                access_log: None,
                                compression: None,
                                cors: None,
                                output_encoding: OutputEncoding::NoOp,
                                input_headers: Some(vec!["*".to_string()]),
                                input_query_strings: Some(vec!["*".to_string()]),
                                request_headers: parsed_filters.req_set_headers.clone(),
                                remove_request_headers: parsed_filters.req_remove_headers.clone(),
                                response_headers: parsed_filters.resp_add_headers.clone(),
                                set_response_headers: parsed_filters.resp_set_headers.clone(),
                                remove_response_headers: parsed_filters.resp_remove_headers.clone(),
                                cache_ttl: None,
                                cache_max_bytes: None,
                                cache_stale_while_revalidate: None,
                                rate_limit: None,
                                auth: None,
                                authorization: None,
                                redirect: parsed_filters.redirect.clone(),
                                static_status,
                                backends: backend_opt.clone().into_iter().collect(),
                            });
                        }
                    }
                }
            }

            // Attach ResolvedRefs (and update Accepted if any rule failed validation)
            for ps in &mut parent_statuses {
                if let Some(conds) = ps.get_mut("conditions").and_then(|c| c.as_array_mut()) {
                    if let Some(err_reason) = rule_validation_error {
                        if let Some(acc) = conds.iter_mut().find(|c| c["type"] == "Accepted") {
                            acc["status"] = serde_json::json!("False");
                            acc["reason"] = serde_json::json!(err_reason);
                            acc["message"] = serde_json::json!(
                                "One or more HTTPRoute rules contain unsupported or invalid matchers/filters"
                            );
                        }
                    }
                    conds.push(serde_json::json!({
                        "type": "ResolvedRefs",
                        "status": if all_refs_resolved { "True" } else { "False" },
                        "observedGeneration": route_gen,
                        "reason": ref_error_reason,
                        "message": if all_refs_resolved { "All backend references resolved" } else { "One or more backend references failed to resolve" },
                        "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                    }));
                }
            }

            if !route_name.is_empty() && !parent_statuses.is_empty() {
                // Preserve existing parent statuses owned by OTHER Gateway controllers
                let mut merged_parents: Vec<serde_json::Value> = route
                    .status
                    .as_ref()
                    .map(|st| {
                        st.parents
                            .iter()
                            .filter(|p| {
                                p.get("controllerName").and_then(|v| v.as_str())
                                    != Some(ctrl.controller_name.as_str())
                            })
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                merged_parents.extend(parent_statuses);

                let enc_ns = percent_encode_component(route_ns);
                let enc_name = percent_encode_component(route_name);
                status_patches.push(StatusPatch {
                    status_path: format!(
                        "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/httproutes/{enc_name}/status"
                    ),
                    body: serde_json::json!({
                        "status": {
                            "parents": merged_parents
                        }
                    }),
                });
            }
        }

        // Emit Gateway `.status` patches with addresses + per-listener conditions & attachedRoutes
        for (gw_key, gw) in &owned_gateways_list {
            let gen = gw.metadata.generation.unwrap_or(1);
            let addresses = match &ctrl.publish_address {
                Some(addr) => {
                    let addr_type = if addr.parse::<IpAddr>().is_ok() {
                        "IPAddress"
                    } else {
                        "Hostname"
                    };
                    vec![serde_json::json!({ "type": addr_type, "value": addr })]
                }
                None => Vec::new(),
            };
            let listeners: Vec<serde_json::Value> = gw
                .spec
                .listeners
                .iter()
                .map(|l| {
                    let (accepted, accept_reason) = gw_listener_accepted
                        .get(&(gw_key.clone(), l.name.clone()))
                        .copied()
                        .unwrap_or((false, "UnsupportedProtocol"));
                    let refs_ok = gw_listener_refs_ok
                        .get(&(gw_key.clone(), l.name.clone()))
                        .copied()
                        .unwrap_or(true);
                    let attached = gw_listener_attached
                        .get(&(gw_key.clone(), l.name.clone()))
                        .copied()
                        .unwrap_or(0);
                    let programmed = accepted && refs_ok;
                    serde_json::json!({
                        "name": l.name,
                        "supportedKinds": if accepted {
                            serde_json::json!([{
                                "group": "gateway.networking.k8s.io",
                                "kind": "HTTPRoute"
                            }])
                        } else {
                            serde_json::json!([])
                        },
                        "attachedRoutes": attached,
                        "conditions": [
                            {
                                "type": "Accepted",
                                "status": if accepted { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": accept_reason,
                                "message": if accepted { "Listener accepted" } else { "Listener protocol or TLS mode unsupported" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            },
                            {
                                "type": "ResolvedRefs",
                                "status": if refs_ok { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": if refs_ok { "ResolvedRefs" } else { "InvalidCertificateRef" },
                                "message": if refs_ok { "All listener refs resolved" } else { "Certificate reference invalid or not permitted" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            },
                            {
                                "type": "Programmed",
                                "status": if programmed { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": if programmed { "Programmed" } else { "Invalid" },
                                "message": if programmed { "Listener programmed in Axle" } else { "Listener not programmed" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            }
                        ]
                    })
                })
                .collect();

            let enc_ns = percent_encode_component(&gw_key.namespace);
            let enc_name = percent_encode_component(&gw_key.name);
            status_patches.push(StatusPatch {
                status_path: format!(
                    "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/gateways/{enc_name}/status"
                ),
                body: serde_json::json!({
                    "status": {
                        "addresses": addresses,
                        "conditions": [
                            {
                                "type": "Accepted",
                                "status": "True",
                                "observedGeneration": gen,
                                "reason": "Accepted",
                                "message": "Gateway accepted by Axle",
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            },
                            {
                                "type": "Programmed",
                                "status": "True",
                                "observedGeneration": gen,
                                "reason": "Programmed",
                                "message": "Gateway programmed in Axle",
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            }
                        ],
                        "listeners": listeners
                    }
                }),
            });
        }
    }

    let config = GatewayConfig {
        version: 1,
        name: format!("axle-kube-{}", ctrl.ingress_class),
        server: ctrl.server.clone(),
        logging: Default::default(),
        metrics: Default::default(),
        tracing: Default::default(),
        cluster: None,
        cors: None,
        rate_limit: None,
        auth: None,
        input_headers: vec!["*".to_string()],
        input_query_strings: vec!["*".to_string()],
        request_headers: HashMap::new(),
        remove_request_headers: Vec::new(),
        response_headers: HashMap::new(),
        set_response_headers: HashMap::new(),
        remove_response_headers: Vec::new(),
        default_backend,
        endpoints,
    };

    TranslatedState {
        config,
        pem_certs,
        status_patches,
    }
}

fn is_core_group(g: &str) -> bool {
    g.is_empty() || g.eq_ignore_ascii_case("core")
}

/// Strictly validate any Kubernetes path value (route path, rewrite path, redirect path, prefix).
/// Prevents SSRF via authority injection (`@host`), query/fragment smuggling, template brace
/// interpretation, and CRLF / control-byte injection.
fn is_valid_kube_path_value(p: &str) -> bool {
    p.starts_with('/')
        && !p.contains('?')
        && !p.contains('#')
        && !p.contains('{')
        && !p.contains('}')
        && !p.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn is_forbidden_modifier_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host" | "content-length" | "transfer-encoding" | "connection" | "te" | "upgrade"
    )
}

fn validate_header_kv(name: &str, value: &str) -> Option<(String, String)> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() || is_forbidden_modifier_header(&lower) {
        return None;
    }
    HeaderName::from_bytes(lower.as_bytes()).ok()?;
    HeaderValue::from_str(value).ok()?;
    Some((lower, value.to_string()))
}

fn validate_header_name_only(name: &str) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() || is_forbidden_modifier_header(&lower) {
        return None;
    }
    HeaderName::from_bytes(lower.as_bytes()).ok()?;
    Some(lower)
}

fn sort_meta_key(meta: &crate::k8s::types::ObjectMeta) -> (&str, &str, &str) {
    (
        meta.creation_timestamp.as_deref().unwrap_or(""),
        meta.namespace.as_deref().unwrap_or(""),
        meta.name.as_deref().unwrap_or(""),
    )
}

fn claim_route_keys(
    seen: &mut HashSet<SeenRouteKey>,
    proto: Option<ListenerProtocol>,
    hosts: &[String],
    method: &str,
    path_type: PathType,
    raw_path: &str,
) -> bool {
    let is_prefix = path_type == PathType::Prefix;
    let norm_path = if is_prefix && raw_path.len() > 1 {
        let trimmed = raw_path.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        raw_path.to_string()
    };

    // An unscoped (`proto = None`) route claims both HTTP and HTTPS slots so Ingress vs Gateway conflicts are caught
    let protos: &[Option<ListenerProtocol>] = match proto {
        Some(p) => &[Some(p)],
        None => &[Some(ListenerProtocol::Http), Some(ListenerProtocol::Https)],
    };

    if hosts.is_empty() {
        for &p in protos {
            if seen.contains(&(p, None, method.to_string(), is_prefix, norm_path.clone())) {
                return false;
            }
        }
        for &p in protos {
            seen.insert((p, None, method.to_string(), is_prefix, norm_path.clone()));
        }
        true
    } else {
        for &p in protos {
            for h in hosts {
                if seen.contains(&(
                    p,
                    Some(h.clone()),
                    method.to_string(),
                    is_prefix,
                    norm_path.clone(),
                )) {
                    return false;
                }
            }
        }
        for &p in protos {
            for h in hosts {
                seen.insert((
                    p,
                    Some(h.clone()),
                    method.to_string(),
                    is_prefix,
                    norm_path.clone(),
                ));
            }
        }
        true
    }
}

/// Enforce Kubernetes Gateway API `ReferenceGrant` (strict fail-closed across namespaces).
#[allow(clippy::too_many_arguments)]
pub fn is_ref_permitted(
    snapshot: &KubeSnapshot,
    from_group: &str,
    from_kind: &str,
    from_ns: &str,
    to_group: &str,
    to_kind: &str,
    to_ns: &str,
    to_name: &str,
) -> bool {
    if from_ns == to_ns {
        return true;
    }
    let to_is_core = is_core_group(to_group);
    for grant in snapshot.reference_grants.values() {
        if grant.metadata.namespace.as_deref() != Some(to_ns) {
            continue;
        }
        let from_ok = grant
            .spec
            .from
            .iter()
            .any(|f| f.group == from_group && f.kind == from_kind && f.namespace == from_ns);
        if !from_ok {
            continue;
        }
        let to_ok = grant.spec.to.iter().any(|t| {
            let group_ok = if to_is_core {
                is_core_group(&t.group)
            } else {
                t.group == to_group
            };
            group_ok
                && t.kind == to_kind
                && match t.name.as_deref() {
                    None | Some("") => true,
                    Some(n) => n == to_name,
                }
        });
        if to_ok {
            return true;
        }
    }
    false
}

fn listener_allows_route_ns(
    listener: &crate::k8s::types::GatewayListener,
    gw_ns: &str,
    route_ns: &str,
) -> bool {
    let from = listener
        .allowed_routes
        .as_ref()
        .and_then(|ar| ar.namespaces.as_ref())
        .and_then(|ns| ns.from.as_deref())
        .filter(|s| !s.is_empty())
        .unwrap_or("Same");
    match from {
        "All" => true,
        "Same" => gw_ns == route_ns,
        _ => false, // Fail-closed on unsupported Selector mode
    }
}

enum HostIntersection {
    Unscoped,
    Matched(Vec<String>),
    None,
}

fn intersect_hostnames(listener_host: Option<&str>, route_hosts: &[String]) -> HostIntersection {
    let norm_listener = match listener_host.map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => match normalize_route_host(h) {
            Ok(n) => Some(n),
            Err(_) => return HostIntersection::None,
        },
        None => None,
    };

    let norm_routes: Vec<String> = route_hosts
        .iter()
        .filter_map(|h| normalize_route_host(h).ok())
        .collect();

    // Fail closed: if route explicitly declared hostnames and ALL of them were invalid,
    // never fall through to Unscoped catch-all.
    if !route_hosts.is_empty() && norm_routes.is_empty() {
        return HostIntersection::None;
    }

    match (norm_listener, norm_routes.is_empty()) {
        (None, true) => HostIntersection::Unscoped,
        (None, false) => HostIntersection::Matched(norm_routes),
        (Some(lh), true) => HostIntersection::Matched(vec![lh]),
        (Some(lh), false) => {
            let mut out = Vec::new();
            for rh in &norm_routes {
                if let Some(m) = intersect_single_host(&lh, rh) {
                    if !out.contains(&m) {
                        out.push(m);
                    }
                }
            }
            if out.is_empty() {
                HostIntersection::None
            } else {
                HostIntersection::Matched(out)
            }
        }
    }
}

fn intersect_single_host(a: &str, b: &str) -> Option<String> {
    if a == b {
        return Some(a.to_string());
    }
    if let Some(a_suf) = a.strip_prefix("*.") {
        if let Some(b_suf) = b.strip_prefix("*.") {
            if b_suf.ends_with(&format!(".{a_suf}")) {
                return Some(b.to_string());
            }
            if a_suf.ends_with(&format!(".{b_suf}")) {
                return Some(a.to_string());
            }
            return None;
        }
        if b.ends_with(&format!(".{a_suf}")) && b.len() > a_suf.len() + 1 {
            return Some(b.to_string());
        }
        return None;
    }
    if let Some(b_suf) = b.strip_prefix("*.") {
        if a.ends_with(&format!(".{b_suf}")) && a.len() > b_suf.len() + 1 {
            return Some(a.to_string());
        }
    }
    None
}

fn extract_tls_secret(snapshot: &KubeSnapshot, ns: &str, name: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let secret = snapshot.secrets.get(&ResourceKey::new(ns, name))?;
    let cert_b64 = secret.data.get("tls.crt")?;
    let key_b64 = secret.data.get("tls.key")?;
    let cert_pem = B64.decode(cert_b64.trim()).ok()?;
    let key_pem = B64.decode(key_b64.trim()).ok()?;
    let test_entry = PemCertEntry {
        hosts: Vec::new(),
        cert_pem: cert_pem.clone(),
        key_pem: key_pem.clone(),
        default: true,
    };
    if crate::tls::SniCertResolver::from_pem_entries(&[test_entry]).is_err() {
        return None;
    }
    Some((cert_pem, key_pem))
}

struct ResolvedServiceEndpoints {
    urls: Vec<String>,
    http2_only: bool,
}

enum BackendResolveErr {
    NoReadyEndpoints,
    StatusReason(&'static str),
}

fn is_tcp_protocol(proto: Option<&str>) -> bool {
    match proto {
        None | Some("") => true,
        Some(p) => p.eq_ignore_ascii_case("TCP"),
    }
}

fn resolve_service_endpoints(
    snapshot: &KubeSnapshot,
    slices_by_svc: &HashMap<(String, String), Vec<&EndpointSlice>>,
    ns: &str,
    svc_name: &str,
    port_num: Option<i32>,
    port_name: Option<&str>,
    protocol_override: Option<&str>,
) -> Result<ResolvedServiceEndpoints, BackendResolveErr> {
    let svc = snapshot
        .services
        .get(&ResourceKey::new(ns, svc_name))
        .ok_or(BackendResolveErr::StatusReason("BackendNotFound"))?;
    let svc_spec = svc
        .spec
        .as_ref()
        .ok_or(BackendResolveErr::StatusReason("BackendNotFound"))?;

    // Match an explicit TCP ServicePort (never route HTTP to UDP/SCTP or non-existent ports)
    let tcp_ports: Vec<_> = svc_spec
        .ports
        .iter()
        .filter(|p| is_tcp_protocol(p.protocol.as_deref()))
        .collect();

    let svc_port = if let Some(pn) = port_name {
        tcp_ports
            .iter()
            .copied()
            .find(|p| p.name.as_deref() == Some(pn))
            .ok_or(BackendResolveErr::StatusReason("BackendNotFound"))?
    } else if let Some(num) = port_num {
        tcp_ports
            .iter()
            .copied()
            .find(|p| p.port == num)
            .ok_or(BackendResolveErr::StatusReason("BackendNotFound"))?
    } else {
        *tcp_ports
            .first()
            .ok_or(BackendResolveErr::StatusReason("BackendNotFound"))?
    };

    let app_proto = protocol_override
        .or(svc_port.app_protocol.as_deref())
        .unwrap_or("http")
        .to_ascii_lowercase();

    let (scheme, http2_only) = match app_proto.as_str() {
        "https" => ("https", false),
        "h2c" | "kubernetes.io/h2c" | "grpc" => ("http", true),
        _ => ("http", false),
    };

    let svc_port_name = svc_port.name.as_deref().unwrap_or("");
    let numeric_target_port: Option<i32> = match &svc_port.target_port {
        Some(IntOrString::Int(n)) => Some(*n),
        Some(IntOrString::String(_)) => None,
        None => Some(svc_port.port),
    };

    let mut urls: Vec<String> = Vec::new();
    let slices_opt = slices_by_svc.get(&(ns.to_string(), svc_name.to_string()));
    if let Some(slices) = slices_opt {
        for slice in slices {
            let tcp_slice_ports: Vec<_> = slice
                .ports
                .iter()
                .filter(|p| is_tcp_protocol(p.protocol.as_deref()))
                .collect();

            // Match EndpointSlicePort by ServicePort.name (Kubernetes spec: unnamed single port uses "")
            let ep_port = tcp_slice_ports
                .iter()
                .find(|p| p.name.as_deref().unwrap_or("") == svc_port_name)
                .and_then(|p| p.port)
                .or_else(|| {
                    if tcp_slice_ports.len() == 1 && svc_port_name.is_empty() {
                        tcp_slice_ports[0].port
                    } else {
                        numeric_target_port
                    }
                });

            let Some(port) = ep_port.filter(|&p| (1..=65535).contains(&p)) else {
                continue;
            };

            for ep in &slice.endpoints {
                let cond = ep.conditions.as_ref();
                let ready = cond.and_then(|c| c.ready);
                let terminating = cond.and_then(|c| c.terminating).unwrap_or(false);
                // Skip explicitly not-ready endpoints or terminating endpoints with unknown readiness
                if ready == Some(false) || (ready.is_none() && terminating) {
                    continue;
                }
                for addr in &ep.addresses {
                    if let Ok(ip) = addr.parse::<IpAddr>() {
                        let url = match ip {
                            IpAddr::V4(v4) => format!("{scheme}://{v4}:{port}"),
                            IpAddr::V6(v6) => format!("{scheme}://[{v6}]:{port}"),
                        };
                        urls.push(url);
                    }
                }
            }
        }
    }

    urls.sort();
    urls.dedup();

    if !urls.is_empty() {
        return Ok(ResolvedServiceEndpoints { urls, http2_only });
    }

    // If EndpointSlices exist for this Service and have 0 ready pods, return 503 (never route to dead VIP)
    if slices_opt.is_some_and(|s| !s.is_empty()) {
        return Err(BackendResolveErr::NoReadyEndpoints);
    }

    // Only fall back to Service ClusterIP when no EndpointSlice objects exist yet
    if let Some(cip) = svc_spec.cluster_ip.as_deref() {
        if cip != "None" && (1..=65535).contains(&svc_port.port) {
            if let Ok(ip) = cip.parse::<IpAddr>() {
                let url = match ip {
                    IpAddr::V4(v4) => format!("{scheme}://{v4}:{}", svc_port.port),
                    IpAddr::V6(v6) => format!("{scheme}://[{v6}]:{}", svc_port.port),
                };
                urls.push(url);
                return Ok(ResolvedServiceEndpoints { urls, http2_only });
            }
        }
    }

    Err(BackendResolveErr::NoReadyEndpoints)
}

fn resolve_ingress_backend(
    snapshot: &KubeSnapshot,
    slices_by_svc: &HashMap<(String, String), Vec<&EndpointSlice>>,
    ns: &str,
    backend: &IngressBackend,
    ann: &BTreeMap<String, String>,
) -> Result<BackendConfig, BackendResolveErr> {
    let svc_ref = backend
        .service
        .as_ref()
        .ok_or(BackendResolveErr::StatusReason("BackendNotFound"))?;
    let port_num = svc_ref.port.as_ref().and_then(|p| p.number);
    let port_name = svc_ref.port.as_ref().and_then(|p| p.name.as_deref());
    let proto_override = ann.get("axle.io/backend-protocol").map(String::as_str);

    let resolved = resolve_service_endpoints(
        snapshot,
        slices_by_svc,
        ns,
        &svc_ref.name,
        port_num,
        port_name,
        proto_override,
    )?;

    let preserve_host = ann
        .get("axle.io/preserve-host")
        .map(|v| !v.eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    let retries = ann
        .get("axle.io/retries")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0)
        .min(MAX_INGRESS_RETRIES);
    let strip_prefix = ann
        .get("axle.io/strip-prefix")
        .filter(|v| is_valid_kube_path_value(v))
        .cloned();
    let add_prefix = ann
        .get("axle.io/add-prefix")
        .filter(|v| is_valid_kube_path_value(v))
        .cloned();

    Ok(BackendConfig {
        hosts: resolved.urls.into_iter().map(HostEntry::Url).collect(),
        lb_strategy: Default::default(),
        discovery: None,
        url_pattern: None,
        strip_prefix,
        add_prefix,
        method: None,
        timeout: None,
        group: None,
        target: None,
        is_collection: false,
        allow: Vec::new(),
        deny: Vec::new(),
        mapping: HashMap::new(),
        extra_headers: HashMap::new(),
        remove_request_headers: Vec::new(),
        on_error: Default::default(),
        fallback: None,
        retries,
        retry_backoff: Duration::from_millis(50),
        retry_non_idempotent: false,
        retry_on_status: Vec::new(),
        retry_budget: None,
        circuit_breaker: None,
        http2_only: resolved.http2_only,
        tls: None,
        host_header: None,
        preserve_host,
        health_check: None,
        outlier_detection: None,
    })
}

#[derive(Default)]
struct ParsedRouteFilters {
    req_set_headers: HashMap<String, String>,
    req_remove_headers: Vec<String>,
    resp_set_headers: HashMap<String, String>,
    resp_add_headers: HashMap<String, String>,
    resp_remove_headers: Vec<String>,
    redirect: Option<RedirectConfig>,
    rewrite_hostname: Option<String>,
    rewrite_replace_full: Option<String>,
    rewrite_replace_prefix: Option<String>,
}

fn parse_http_route_filters(
    filters: &[HttpRouteFilter],
) -> Result<ParsedRouteFilters, &'static str> {
    let mut out = ParsedRouteFilters::default();
    let mut saw_redirect = false;
    let mut saw_rewrite = false;

    for f in filters {
        match f.filter_type.as_str() {
            "RequestHeaderModifier" => {
                if let Some(m) = &f.request_header_modifier {
                    for h in &m.set {
                        let (k, v) =
                            validate_header_kv(&h.name, &h.value).ok_or("UnsupportedValue")?;
                        out.req_set_headers.insert(k, v);
                    }
                    for h in &m.add {
                        let (k, v) =
                            validate_header_kv(&h.name, &h.value).ok_or("UnsupportedValue")?;
                        out.req_set_headers
                            .entry(k)
                            .and_modify(|existing| {
                                existing.push(',');
                                existing.push_str(&v);
                            })
                            .or_insert(v);
                    }
                    for r in &m.remove {
                        let k = validate_header_name_only(r).ok_or("UnsupportedValue")?;
                        if !out.req_remove_headers.contains(&k) {
                            out.req_remove_headers.push(k);
                        }
                    }
                }
            }
            "ResponseHeaderModifier" => {
                if let Some(m) = &f.response_header_modifier {
                    for h in &m.set {
                        let (k, v) =
                            validate_header_kv(&h.name, &h.value).ok_or("UnsupportedValue")?;
                        out.resp_set_headers.insert(k, v);
                    }
                    for h in &m.add {
                        let (k, v) =
                            validate_header_kv(&h.name, &h.value).ok_or("UnsupportedValue")?;
                        out.resp_add_headers
                            .entry(k)
                            .and_modify(|existing| {
                                existing.push(',');
                                existing.push_str(&v);
                            })
                            .or_insert(v);
                    }
                    for r in &m.remove {
                        let k = validate_header_name_only(r).ok_or("UnsupportedValue")?;
                        if !out.resp_remove_headers.contains(&k) {
                            out.resp_remove_headers.push(k);
                        }
                    }
                }
            }
            "RequestRedirect" => {
                if saw_redirect || saw_rewrite {
                    return Err("IncompatibleFilters");
                }
                saw_redirect = true;
                let Some(rr) = &f.request_redirect else {
                    return Err("UnsupportedValue");
                };
                let scheme = match rr.scheme.as_deref() {
                    None => None,
                    Some(s) if s.eq_ignore_ascii_case("http") => Some("http".to_string()),
                    Some(s) if s.eq_ignore_ascii_case("https") => Some("https".to_string()),
                    Some(_) => return Err("UnsupportedValue"),
                };
                let hostname = match rr.hostname.as_deref() {
                    None => None,
                    Some(h) => {
                        let norm = normalize_route_host(h).map_err(|_| "UnsupportedValue")?;
                        if norm.starts_with("*.") {
                            return Err("UnsupportedValue");
                        }
                        Some(norm)
                    }
                };
                if rr.port == Some(0) {
                    return Err("UnsupportedValue");
                }
                let (path, replace_prefix) = match &rr.path {
                    None => (None, None),
                    Some(p) if p.modifier_type == "ReplaceFullPath" => {
                        let val = p
                            .replace_full_path
                            .as_deref()
                            .filter(|s| is_valid_kube_path_value(s))
                            .ok_or("UnsupportedValue")?;
                        (Some(val.to_string()), None)
                    }
                    Some(p) if p.modifier_type == "ReplacePrefixMatch" => {
                        let val = p
                            .replace_prefix_match
                            .as_deref()
                            .filter(|s| is_valid_kube_path_value(s))
                            .ok_or("UnsupportedValue")?;
                        (None, Some(val.to_string()))
                    }
                    Some(_) => return Err("UnsupportedValue"),
                };
                let status_code = match rr.status_code {
                    None => 302,
                    Some(c) if matches!(c, 301 | 302 | 307 | 308) => c,
                    Some(_) => return Err("UnsupportedValue"),
                };
                out.redirect = Some(RedirectConfig {
                    status_code,
                    scheme,
                    hostname,
                    port: rr.port,
                    path,
                    replace_prefix,
                });
            }
            "URLRewrite" => {
                if saw_redirect || saw_rewrite {
                    return Err("IncompatibleFilters");
                }
                saw_rewrite = true;
                let Some(rw) = &f.url_rewrite else {
                    return Err("UnsupportedValue");
                };
                if let Some(h) = &rw.hostname {
                    let norm = normalize_route_host(h).map_err(|_| "UnsupportedValue")?;
                    if norm.starts_with("*.") || HeaderValue::from_str(&norm).is_err() {
                        return Err("UnsupportedValue");
                    }
                    out.rewrite_hostname = Some(norm);
                }
                if let Some(p) = &rw.path {
                    if p.modifier_type == "ReplaceFullPath" {
                        let val = p
                            .replace_full_path
                            .as_deref()
                            .filter(|s| is_valid_kube_path_value(s))
                            .ok_or("UnsupportedValue")?;
                        out.rewrite_replace_full = Some(val.to_string());
                    } else if p.modifier_type == "ReplacePrefixMatch" {
                        let val = p
                            .replace_prefix_match
                            .as_deref()
                            .filter(|s| is_valid_kube_path_value(s))
                            .ok_or("UnsupportedValue")?;
                        out.rewrite_replace_prefix = Some(val.to_string());
                    } else {
                        return Err("UnsupportedValue");
                    }
                }
            }
            // Fail closed on unknown / unsupported filters (e.g. ExtensionRef auth/WAF, RequestMirror)
            _ => return Err("UnsupportedValue"),
        }
    }
    Ok(out)
}

fn resolve_http_route_backend(
    snapshot: &KubeSnapshot,
    slices_by_svc: &HashMap<(String, String), Vec<&EndpointSlice>>,
    route_ns: &str,
    backend_refs: &[crate::k8s::types::HttpBackendRef],
    backend_timeout: Option<Duration>,
    filters: &ParsedRouteFilters,
) -> Result<(BackendConfig, Option<&'static str>), BackendResolveErr> {
    if backend_refs.is_empty() {
        return Err(BackendResolveErr::StatusReason("BackendNotFound"));
    }

    let mut per_svc: Vec<(Vec<String>, u32, bool)> = Vec::new();
    let mut ref_err: Option<&'static str> = None;
    let mut saw_no_ready = false;

    for bref in backend_refs {
        let group = bref.group.as_deref().unwrap_or("");
        let kind = bref
            .kind
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Service");
        if !is_core_group(group) || kind != "Service" {
            ref_err.get_or_insert("InvalidKind");
            continue;
        }
        let target_ns = bref
            .namespace
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(route_ns);
        if !is_ref_permitted(
            snapshot,
            "gateway.networking.k8s.io",
            "HTTPRoute",
            route_ns,
            "",
            "Service",
            target_ns,
            &bref.name,
        ) {
            ref_err.get_or_insert("RefNotPermitted");
            continue;
        }
        let weight = bref.weight.unwrap_or(1);
        match resolve_service_endpoints(
            snapshot,
            slices_by_svc,
            target_ns,
            &bref.name,
            bref.port.map(i32::from),
            None,
            None,
        ) {
            Ok(resolved) => {
                if weight > 0 {
                    per_svc.push((resolved.urls, weight, resolved.http2_only));
                }
            }
            Err(BackendResolveErr::NoReadyEndpoints) => {
                if weight > 0 {
                    saw_no_ready = true;
                }
            }
            Err(BackendResolveErr::StatusReason(r)) => {
                ref_err.get_or_insert(r);
            }
        }
    }

    if per_svc.is_empty() {
        if let Some(r) = ref_err {
            return Err(BackendResolveErr::StatusReason(r));
        }
        if saw_no_ready {
            return Err(BackendResolveErr::NoReadyEndpoints);
        }
        return Err(BackendResolveErr::StatusReason("BackendNotFound"));
    }

    // Only enable h2c prior-knowledge when ALL resolved backends in this rule speak h2c
    let all_http2 = per_svc.iter().all(|(_, _, h2)| *h2);

    // Preserve exact service weight ratio across variable Pod counts per service using LCM scaling
    let mut pod_lcm: u64 = 1;
    for (urls, _, _) in &per_svc {
        let n = (urls.len() as u64).max(1);
        pod_lcm = lcm_capped(pod_lcm, n, 1024);
    }

    let mut hosts: Vec<HostEntry> = Vec::new();
    for (urls, svc_weight, _) in per_svc {
        let count = (urls.len() as u64).max(1);
        let per_pod_w =
            (((svc_weight as u64).saturating_mul(pod_lcm)) / count).clamp(1, 10_000) as u32;
        for url in urls {
            if per_pod_w == 1 {
                hosts.push(HostEntry::Url(url));
            } else {
                hosts.push(HostEntry::Weighted {
                    url,
                    weight: per_pod_w,
                });
            }
        }
    }

    let (host_header, preserve_host) = match &filters.rewrite_hostname {
        Some(hh) => (Some(hh.clone()), false),
        None => (None, true),
    };

    Ok((
        BackendConfig {
            hosts,
            lb_strategy: Default::default(),
            discovery: None,
            url_pattern: None,
            strip_prefix: None,
            add_prefix: None,
            method: None,
            timeout: backend_timeout,
            group: None,
            target: None,
            is_collection: false,
            allow: Vec::new(),
            deny: Vec::new(),
            mapping: HashMap::new(),
            extra_headers: HashMap::new(),
            remove_request_headers: Vec::new(),
            on_error: Default::default(),
            fallback: None,
            retries: 0,
            retry_backoff: Duration::from_millis(50),
            retry_non_idempotent: false,
            retry_on_status: Vec::new(),
            retry_budget: None,
            circuit_breaker: None,
            http2_only: all_http2,
            tls: None,
            host_header,
            preserve_host,
            health_check: None,
            outlier_detection: None,
        },
        ref_err,
    ))
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    a.max(1)
}

fn lcm_capped(a: u64, b: u64, cap: u64) -> u64 {
    let g = gcd(a, b);
    (a / g).saturating_mul(b).clamp(1, cap)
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
        disabled: false,
        per_second: rps,
        burst,
        strategy,
        header: None,
        claim: None,
        overflow_multiplier: 10,
        cluster_mode: None,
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
        disabled: false,
        allow_origins,
        allow_methods: vec![
            "GET".into(),
            "POST".into(),
            "PUT".into(),
            "PATCH".into(),
            "DELETE".into(),
            "OPTIONS".into(),
        ],
        allow_headers: vec![
            "Authorization".into(),
            "Content-Type".into(),
            "X-API-Key".into(),
        ],
        expose_headers: Vec::new(),
        allow_credentials: false,
        max_age: Duration::from_secs(43200),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s::types::*;

    #[test]
    fn reference_grant_enforces_cross_namespace_isolation() {
        let mut snap = KubeSnapshot::default();
        assert!(is_ref_permitted(
            &snap,
            "gateway.networking.k8s.io",
            "HTTPRoute",
            "app",
            "",
            "Service",
            "app",
            "api"
        ));
        assert!(!is_ref_permitted(
            &snap,
            "gateway.networking.k8s.io",
            "HTTPRoute",
            "web",
            "",
            "Service",
            "backend",
            "api"
        ));
        snap.reference_grants.insert(
            ResourceKey::new("backend", "allow-web"),
            ReferenceGrant {
                metadata: ObjectMeta {
                    name: Some("allow-web".into()),
                    namespace: Some("backend".into()),
                    ..Default::default()
                },
                spec: ReferenceGrantSpec {
                    from: vec![ReferenceGrantFrom {
                        group: "gateway.networking.k8s.io".into(),
                        kind: "HTTPRoute".into(),
                        namespace: "web".into(),
                    }],
                    to: vec![ReferenceGrantTo {
                        group: "core".into(),
                        kind: "Service".into(),
                        name: Some("api".into()),
                    }],
                },
            },
        );
        assert!(is_ref_permitted(
            &snap,
            "gateway.networking.k8s.io",
            "HTTPRoute",
            "web",
            "",
            "Service",
            "backend",
            "api"
        ));
        assert!(!is_ref_permitted(
            &snap,
            "gateway.networking.k8s.io",
            "HTTPRoute",
            "web",
            "",
            "Service",
            "backend",
            "other-svc"
        ));
    }

    #[test]
    fn hostname_intersection_handles_exact_wildcards_and_rejects_all_invalid() {
        assert_eq!(
            intersect_single_host("*.example.com", "api.example.com").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            intersect_single_host("api.example.com", "*.example.com").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            intersect_single_host("*.example.com", "*.eu.example.com").as_deref(),
            Some("*.eu.example.com")
        );
        assert_eq!(intersect_single_host("*.example.com", "example.com"), None);
        // All-invalid hostnames on route must NOT become Unscoped wildcard!
        assert!(matches!(
            intersect_hostnames(None, &["http://evil.com/path".into()]),
            HostIntersection::None
        ));
    }

    #[test]
    fn security_hardening_rejects_ssrf_rewrite_bad_redirect_and_poison_headers() {
        // SSRF via @169.254.169.254 in URLRewrite must be rejected
        assert!(parse_http_route_filters(&[HttpRouteFilter {
            filter_type: "URLRewrite".into(),
            url_rewrite: Some(HttpUrlRewriteFilter {
                hostname: None,
                path: Some(HttpPathModifier {
                    modifier_type: "ReplaceFullPath".into(),
                    replace_full_path: Some("@169.254.169.254/latest/meta-data/".into()),
                    replace_prefix_match: None,
                }),
            }),
            ..Default::default()
        }])
        .is_err());

        // javascript: scheme in RequestRedirect must be rejected
        assert!(parse_http_route_filters(&[HttpRouteFilter {
            filter_type: "RequestRedirect".into(),
            request_redirect: Some(HttpRequestRedirectFilter {
                scheme: Some("javascript".into()),
                ..Default::default()
            }),
            ..Default::default()
        }])
        .is_err());

        // CRLF / forbidden Host in RequestHeaderModifier must be rejected
        assert!(parse_http_route_filters(&[HttpRouteFilter {
            filter_type: "RequestHeaderModifier".into(),
            request_header_modifier: Some(HttpHeaderFilter {
                set: vec![HttpHeader {
                    name: "X-Test".into(),
                    value: "bad\r\nInjected: 1".into(),
                }],
                ..Default::default()
            }),
            ..Default::default()
        }])
        .is_err());
        assert!(parse_http_route_filters(&[HttpRouteFilter {
            filter_type: "RequestHeaderModifier".into(),
            request_header_modifier: Some(HttpHeaderFilter {
                set: vec![HttpHeader {
                    name: "Host".into(),
                    value: "evil.com".into(),
                }],
                ..Default::default()
            }),
            ..Default::default()
        }])
        .is_err());

        // Unknown filter (ExtensionRef) fails closed
        assert!(parse_http_route_filters(&[HttpRouteFilter {
            filter_type: "ExtensionRef".into(),
            ..Default::default()
        }])
        .is_err());

        // Combining URLRewrite + RequestRedirect rejected
        assert!(parse_http_route_filters(&[
            HttpRouteFilter {
                filter_type: "URLRewrite".into(),
                url_rewrite: Some(HttpUrlRewriteFilter::default()),
                ..Default::default()
            },
            HttpRouteFilter {
                filter_type: "RequestRedirect".into(),
                request_redirect: Some(HttpRequestRedirectFilter::default()),
                ..Default::default()
            }
        ])
        .is_err());
    }
}
