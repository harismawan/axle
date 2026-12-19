use crate::config::compiled::normalize_k8s_prefix;
use crate::config::validate::{canonical_route_protocols, is_valid_path_prefix, RouteConflictKey};
use crate::config::{
    normalize_route_host, BackendConfig, CorsConfig, EndpointConfig, GatewayConfig, HeaderMatch,
    HostEntry, ListenerProtocol, MirrorConfig, OutputEncoding, PathType, QueryParamMatch,
    RateLimitConfig, RateLimitStrategy, RedirectConfig,
};
use crate::k8s::client::percent_encode_component;
use crate::k8s::types::{
    EndpointSlice, Gateway, GatewayClass, GrpcRoute, GrpcRouteFilter, HttpHeaderFilter,
    HttpHeaderMatch, HttpPathModifier, HttpQueryParamMatch, HttpRequestMirrorFilter, HttpRoute,
    HttpRouteFilter, Ingress, IngressBackend, IngressClass, IntOrString, ParentReference,
    ReferenceGrant, ResourceKey, Secret, Service,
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
    pub grpc_routes: BTreeMap<ResourceKey, GrpcRoute>,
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

/// Metadata distinguishing `HTTPRoute` vs `GRPCRoute` for shared Gateway API lifecycle helpers.
struct RouteKindMeta {
    kind: &'static str,
    plural: &'static str,
    accepted_msg: &'static str,
    rejected_msg: &'static str,
    invalid_rules_msg: &'static str,
}

const HTTP_ROUTE_META: RouteKindMeta = RouteKindMeta {
    kind: "HTTPRoute",
    plural: "httproutes",
    accepted_msg: "Route accepted by Axle",
    rejected_msg: "Route did not attach to listener",
    invalid_rules_msg:
        "One or more HTTPRoute rules contain unsupported or invalid matchers/filters",
};

const GRPC_ROUTE_META: RouteKindMeta = RouteKindMeta {
    kind: "GRPCRoute",
    plural: "grpcroutes",
    accepted_msg: "GRPCRoute accepted by Axle",
    rejected_msg: "GRPCRoute did not attach to listener",
    invalid_rules_msg:
        "One or more GRPCRoute rules contain unsupported or invalid matchers/filters",
};

struct GatewayRouteAttachment {
    matched_any_owned_parent: bool,
    parent_statuses: Vec<serde_json::Value>,
    attached_listeners: Vec<(ResourceKey, String)>,
    protocol_scopes: Vec<(ListenerProtocol, Vec<String>)>,
}

/// Compile a full [`KubeSnapshot`] deterministically into an Axle [`GatewayConfig`],
/// in-memory SNI [`PemCertEntry`] list, and Kubernetes `.status` updates.
pub fn translate_snapshot(snapshot: &KubeSnapshot, ctrl: &KubeControllerConfig) -> TranslatedState {
    let mut endpoints: Vec<EndpointConfig> = Vec::new();
    let mut default_backend: Option<BackendConfig> = None;
    let mut seen_routes: HashSet<RouteConflictKey> = HashSet::new();
    let mut pem_certs: Vec<PemCertEntry> = Vec::new();
    let mut deferred_hostless_certs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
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

    // 1. Kubernetes Gateway API (`gateway.networking.k8s.io/v1`)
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
                            // Stage certs for this listener and commit only if ALL certificateRefs
                            // succeed (`refs_ok == true`), preventing an unprogrammed listener from
                            // leaking partial certs or shadowing valid Ingress/Gateway certs.
                            let mut staged_certs: Vec<(Option<String>, Vec<u8>, Vec<u8>)> =
                                Vec::new();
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
                                            staged_certs.push((Some(norm), cert_pem, key_pem));
                                        }
                                        _ => {
                                            refs_ok = false;
                                        }
                                    }
                                } else {
                                    staged_certs.push((None, cert_pem, key_pem));
                                }
                            }
                            if refs_ok {
                                for (host_opt, cert_pem, key_pem) in staged_certs {
                                    if let Some(norm) = host_opt {
                                        if seen_tls_hosts.insert(norm.clone()) {
                                            pem_certs.push(PemCertEntry {
                                                hosts: vec![norm],
                                                cert_pem,
                                                key_pem,
                                                default: false,
                                            });
                                        }
                                    } else {
                                        // Defer hostnameless HTTPS listener certs to a second pass
                                        // after all explicit-hostname certs are registered so SAN
                                        // extraction never shadows an explicit listener/Ingress cert.
                                        deferred_hostless_certs.push((cert_pem, key_pem));
                                    }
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

            let attachment = attach_route_to_gateways(
                &HTTP_ROUTE_META,
                route_ns,
                route_gen,
                &route.spec.parent_refs,
                &route.spec.hostnames,
                &owned_gateways_map,
                &gw_listener_accepted,
                &gw_listener_refs_ok,
                &ctrl.controller_name,
            );
            if !attachment.matched_any_owned_parent {
                emit_detached_route_status_cleanup(
                    &HTTP_ROUTE_META,
                    route_ns,
                    route_name,
                    route.status.as_ref().map(|s| s.parents.as_slice()),
                    &ctrl.controller_name,
                    &mut status_patches,
                );
                continue;
            }

            let mut all_refs_resolved = true;
            let mut ref_error_reason = "ResolvedRefs";
            let mut rule_validation_error: Option<&'static str> = None;
            let mut staged_endpoints: Vec<EndpointConfig> = Vec::new();

            if !attachment.protocol_scopes.is_empty() {
                for rule in &route.spec.rules {
                    // Fail closed on unsupported per-backendRef filters
                    if rule.backend_refs.iter().any(|b| !b.filters.is_empty()) {
                        warn!(
                            httproute = %format!("{route_ns}/{route_name}"),
                            "rejecting HTTPRoute rule with unsupported backendRef filters (fail-closed)"
                        );
                        rule_validation_error.get_or_insert("UnsupportedValue");
                        continue;
                    }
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

                    let ep_timeout = parse_kube_timeout_value(
                        rule.timeouts.as_ref().and_then(|t| t.request.as_deref()),
                        "HTTPRoute",
                        route_ns,
                        route_name,
                        "timeouts.request",
                    );
                    let backend_timeout = parse_kube_timeout_value(
                        rule.timeouts
                            .as_ref()
                            .and_then(|t| t.backend_request.as_deref()),
                        "HTTPRoute",
                        route_ns,
                        route_name,
                        "timeouts.backendRequest",
                    );

                    let Some((resolved_backend, static_status, resolved_mirror)) =
                        resolve_rule_backends_and_mirror(
                            snapshot,
                            &slices_by_svc,
                            "HTTPRoute",
                            route_ns,
                            &rule.backend_refs,
                            backend_timeout,
                            &parsed_filters,
                            false,
                            ctrl.allow_loopback_endpoints,
                            &mut all_refs_resolved,
                            &mut ref_error_reason,
                            &mut rule_validation_error,
                        )
                    else {
                        continue;
                    };

                    // Per Gateway API spec: empty `matches` defaults to `PathPrefix "/"`
                    let default_matches = [crate::k8s::types::HttpRouteMatch::default()];
                    let matches = if rule.matches.is_empty() {
                        &default_matches[..]
                    } else {
                        &rule.matches[..]
                    };

                    for m in matches {
                        let match_headers = match parse_header_matches(&m.headers) {
                            Ok(h) => h,
                            Err(reason) => {
                                warn!(
                                    httproute = %format!("{route_ns}/{route_name}"),
                                    reason,
                                    "rejecting HTTPRoute match with invalid/unsupported headers matcher (fail-closed)"
                                );
                                rule_validation_error.get_or_insert(reason);
                                continue;
                            }
                        };
                        let match_query_params = match parse_query_param_matches(&m.query_params) {
                            Ok(q) => q,
                            Err(reason) => {
                                warn!(
                                    httproute = %format!("{route_ns}/{route_name}"),
                                    reason,
                                    "rejecting HTTPRoute match with invalid/unsupported queryParams matcher (fail-closed)"
                                );
                                rule_validation_error.get_or_insert(reason);
                                continue;
                            }
                        };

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
                        let mut mirror_opt = resolved_mirror.clone();
                        if let Some(ref mut b) = backend_opt {
                            apply_path_rewrite(b, raw_path, &parsed_filters);
                        }
                        if let Some(ref mut mc) = mirror_opt {
                            apply_path_rewrite(&mut mc.backend, raw_path, &parsed_filters);
                        }

                        for (proto, effective_hosts) in &attachment.protocol_scopes {
                            staged_endpoints.push(EndpointConfig {
                                hosts: effective_hosts.clone(),
                                path: raw_path.to_string(),
                                path_type,
                                listener_protocol: Some(*proto),
                                method: method.clone(),
                                match_headers: match_headers.clone(),
                                match_query_params: match_query_params.clone(),
                                timeout: ep_timeout,
                                output_encoding: OutputEncoding::NoOp,
                                input_headers: Some(vec!["*".to_string()]),
                                input_query_strings: Some(vec!["*".to_string()]),
                                request_headers: parsed_filters.req_set_headers.clone(),
                                extra_add_request_headers: parsed_filters.req_add_headers.clone(),
                                remove_request_headers: parsed_filters.req_remove_headers.clone(),
                                extra_response_headers: parsed_filters.resp_add_headers.clone(),
                                set_response_headers: parsed_filters.resp_set_headers.clone(),
                                remove_response_headers: parsed_filters.resp_remove_headers.clone(),
                                redirect: parsed_filters.redirect.clone(),
                                static_status,
                                mirror: mirror_opt.clone(),
                                backends: backend_opt.clone().into_iter().collect(),
                                ..Default::default()
                            });
                        }
                    }
                }
            }

            commit_route_and_emit_status(
                &HTTP_ROUTE_META,
                route_ns,
                route_name,
                route_gen,
                route.status.as_ref().map(|s| s.parents.as_slice()),
                attachment,
                rule_validation_error,
                all_refs_resolved,
                ref_error_reason,
                staged_endpoints,
                &mut seen_routes,
                &mut endpoints,
                &mut gw_listener_attached,
                &ctrl.controller_name,
                &mut status_patches,
            );
        }

        // Translate GRPCRoutes (`gateway.networking.k8s.io/v1`, oldest first per Gateway API tie-breaking)
        let mut sorted_grpc_routes: Vec<&GrpcRoute> = snapshot
            .grpc_routes
            .values()
            .filter(|r| match &ctrl.namespace {
                Some(ns) => r.metadata.namespace.as_deref() == Some(ns.as_str()),
                None => true,
            })
            .collect();
        sorted_grpc_routes
            .sort_by(|a, b| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));

        for route in sorted_grpc_routes {
            let route_ns = route.metadata.namespace.as_deref().unwrap_or("default");
            let route_name = route.metadata.name.as_deref().unwrap_or("");
            let route_gen = route.metadata.generation.unwrap_or(1);

            let attachment = attach_route_to_gateways(
                &GRPC_ROUTE_META,
                route_ns,
                route_gen,
                &route.spec.parent_refs,
                &route.spec.hostnames,
                &owned_gateways_map,
                &gw_listener_accepted,
                &gw_listener_refs_ok,
                &ctrl.controller_name,
            );
            if !attachment.matched_any_owned_parent {
                emit_detached_route_status_cleanup(
                    &GRPC_ROUTE_META,
                    route_ns,
                    route_name,
                    route.status.as_ref().map(|s| s.parents.as_slice()),
                    &ctrl.controller_name,
                    &mut status_patches,
                );
                continue;
            }

            let mut all_refs_resolved = true;
            let mut ref_error_reason = "ResolvedRefs";
            let mut rule_validation_error: Option<&'static str> = None;
            let mut staged_endpoints: Vec<EndpointConfig> = Vec::new();

            if !attachment.protocol_scopes.is_empty() {
                for rule in &route.spec.rules {
                    // Fail closed on unsupported per-backendRef filters
                    if rule.backend_refs.iter().any(|b| !b.filters.is_empty()) {
                        warn!(
                            grpcroute = %format!("{route_ns}/{route_name}"),
                            "rejecting GRPCRoute rule with unsupported backendRef filters (fail-closed)"
                        );
                        rule_validation_error.get_or_insert("UnsupportedValue");
                        continue;
                    }
                    let parsed_filters = match parse_grpc_route_filters(&rule.filters) {
                        Ok(f) => f,
                        Err(reason) => {
                            warn!(
                                grpcroute = %format!("{route_ns}/{route_name}"),
                                reason,
                                "rejecting GRPCRoute rule with invalid/unsupported filter (fail-closed)"
                            );
                            rule_validation_error.get_or_insert(reason);
                            continue;
                        }
                    };

                    let Some((resolved_backend, static_status, resolved_mirror)) =
                        resolve_rule_backends_and_mirror(
                            snapshot,
                            &slices_by_svc,
                            "GRPCRoute",
                            route_ns,
                            &rule.backend_refs,
                            None,
                            &parsed_filters,
                            true,
                            ctrl.allow_loopback_endpoints,
                            &mut all_refs_resolved,
                            &mut ref_error_reason,
                            &mut rule_validation_error,
                        )
                    else {
                        continue;
                    };

                    let default_matches = [crate::k8s::types::GrpcRouteMatch::default()];
                    let matches = if rule.matches.is_empty() {
                        &default_matches[..]
                    } else {
                        &rule.matches[..]
                    };

                    for m in matches {
                        let match_headers = match parse_header_matches(&m.headers) {
                            Ok(h) => h,
                            Err(reason) => {
                                warn!(
                                    grpcroute = %format!("{route_ns}/{route_name}"),
                                    reason,
                                    "rejecting GRPCRoute match with invalid/unsupported headers matcher (fail-closed)"
                                );
                                rule_validation_error.get_or_insert(reason);
                                continue;
                            }
                        };

                        let (path_type, grpc_path) = match &m.method {
                            None => (PathType::Prefix, "/".to_string()),
                            Some(mm) => {
                                let mt = mm
                                    .match_type
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("Exact");
                                if mt != "Exact" {
                                    warn!(
                                        grpcroute = %format!("{route_ns}/{route_name}"),
                                        match_type = mt,
                                        "rejecting unsupported GRPCRoute method match type (fail-closed)"
                                    );
                                    rule_validation_error.get_or_insert("UnsupportedValue");
                                    continue;
                                }
                                let svc = mm.service.as_deref().filter(|s| !s.is_empty());
                                let meth = mm.method.as_deref().filter(|s| !s.is_empty());
                                match (svc, meth) {
                                    (Some(s), Some(me)) => {
                                        if !is_valid_grpc_identifier(s)
                                            || !is_valid_grpc_identifier(me)
                                        {
                                            rule_validation_error.get_or_insert("UnsupportedValue");
                                            continue;
                                        }
                                        (PathType::Exact, format!("/{s}/{me}"))
                                    }
                                    (Some(s), None) => {
                                        if !is_valid_grpc_identifier(s) {
                                            rule_validation_error.get_or_insert("UnsupportedValue");
                                            continue;
                                        }
                                        (PathType::Prefix, format!("/{s}"))
                                    }
                                    (None, None) => (PathType::Prefix, "/".to_string()),
                                    (None, Some(_)) => {
                                        // Method-only wildcard across services cannot be represented safely without regex
                                        rule_validation_error.get_or_insert("UnsupportedValue");
                                        continue;
                                    }
                                }
                            }
                        };

                        for (proto, effective_hosts) in &attachment.protocol_scopes {
                            staged_endpoints.push(EndpointConfig {
                                hosts: effective_hosts.clone(),
                                path: grpc_path.clone(),
                                path_type,
                                listener_protocol: Some(*proto),
                                method: "POST".to_string(),
                                match_headers: match_headers.clone(),
                                output_encoding: OutputEncoding::NoOp,
                                input_headers: Some(vec!["*".to_string()]),
                                input_query_strings: Some(vec!["*".to_string()]),
                                request_headers: parsed_filters.req_set_headers.clone(),
                                extra_add_request_headers: parsed_filters.req_add_headers.clone(),
                                remove_request_headers: parsed_filters.req_remove_headers.clone(),
                                extra_response_headers: parsed_filters.resp_add_headers.clone(),
                                set_response_headers: parsed_filters.resp_set_headers.clone(),
                                remove_response_headers: parsed_filters.resp_remove_headers.clone(),
                                static_status,
                                mirror: resolved_mirror.clone(),
                                backends: resolved_backend.clone().into_iter().collect(),
                                ..Default::default()
                            });
                        }
                    }
                }
            }

            commit_route_and_emit_status(
                &GRPC_ROUTE_META,
                route_ns,
                route_name,
                route_gen,
                route.status.as_ref().map(|s| s.parents.as_slice()),
                attachment,
                rule_validation_error,
                all_refs_resolved,
                ref_error_reason,
                staged_endpoints,
                &mut seen_routes,
                &mut endpoints,
                &mut gw_listener_attached,
                &ctrl.controller_name,
                &mut status_patches,
            );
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
                    let (supported_kinds, invalid_route_kinds) = if accepted {
                        listener_supported_kinds(l)
                    } else {
                        (Vec::new(), false)
                    };
                    let refs_ok = gw_listener_refs_ok
                        .get(&(gw_key.clone(), l.name.clone()))
                        .copied()
                        .unwrap_or(true)
                        && !invalid_route_kinds;
                    let refs_reason = if invalid_route_kinds {
                        "InvalidRouteKinds"
                    } else if refs_ok {
                        "ResolvedRefs"
                    } else {
                        "InvalidCertificateRef"
                    };
                    let attached = gw_listener_attached
                        .get(&(gw_key.clone(), l.name.clone()))
                        .copied()
                        .unwrap_or(0);
                    let programmed = accepted && refs_ok;
                    let supported_kinds_json: Vec<serde_json::Value> = supported_kinds
                        .into_iter()
                        .map(|k| {
                            serde_json::json!({
                                "group": "gateway.networking.k8s.io",
                                "kind": k
                            })
                        })
                        .collect();
                    serde_json::json!({
                        "name": l.name,
                        "supportedKinds": supported_kinds_json,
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
                                "reason": refs_reason,
                                "message": if refs_ok { "All listener refs resolved" } else if invalid_route_kinds { "One or more allowedRoutes.kinds are unsupported" } else { "Certificate reference invalid or not permitted" },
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

            let any_listener_accepted = listeners.iter().any(|l| {
                l["conditions"].as_array().is_some_and(|cs| {
                    cs.iter()
                        .any(|c| c["type"] == "Accepted" && c["status"] == "True")
                })
            });
            let any_listener_programmed = listeners.iter().any(|l| {
                l["conditions"].as_array().is_some_and(|cs| {
                    cs.iter()
                        .any(|c| c["type"] == "Programmed" && c["status"] == "True")
                })
            });
            let gw_accepted = listeners.is_empty() || any_listener_accepted;
            let gw_programmed = listeners.is_empty() || any_listener_programmed;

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
                                "status": if gw_accepted { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": if gw_accepted { "Accepted" } else { "ListenersNotValid" },
                                "message": if gw_accepted { "Gateway accepted by Axle" } else { "No valid listeners accepted by Axle" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            },
                            {
                                "type": "Programmed",
                                "status": if gw_programmed { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": if gw_programmed { "Programmed" } else { "ListenersNotValid" },
                                "message": if gw_programmed { "Gateway programmed in Axle" } else { "No listeners could be programmed in Axle" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            }
                        ],
                        "listeners": listeners
                    }
                }),
            });
        }
    }

    // 2. Kubernetes Ingress (`networking.k8s.io/v1`) — evaluated after Gateway API so unprivileged Ingresses cannot hijack Gateway certs/routes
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
                    } else if tls.hosts.is_empty() {
                        deferred_hostless_certs.push((cert_pem, key_pem));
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
                    if let Ok(b) = resolve_ingress_backend(
                        snapshot,
                        &slices_by_svc,
                        ns,
                        def,
                        ann,
                        ctrl.allow_loopback_endpoints,
                    ) {
                        default_backend = Some(b);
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
                        &mut seen_routes,
                        None,
                        &mut ep_hosts,
                        "ANY",
                        path_type,
                        raw_path,
                        &[],
                        &[],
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
                        ctrl.allow_loopback_endpoints,
                    ) {
                        Ok(b) => (vec![b], None),
                        Err(BackendResolveErr::NoReadyEndpoints) => (Vec::new(), Some(503)),
                        Err(_) => (Vec::new(), Some(503)),
                    };

                    endpoints.push(EndpointConfig {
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

    // Second pass for hostnameless Gateway listeners / empty-`hosts` Ingress TLS entries:
    // extract DNS SANs from each leaf X.509 cert only for hostnames not already claimed by
    // an explicit-hostname cert, and elect the first as the fallback default certificate.
    for (cert_pem, key_pem) in deferred_hostless_certs {
        let mut san_hosts = Vec::new();
        for san in extract_dns_sans_from_cert_pem(&cert_pem) {
            if seen_tls_hosts.insert(san.clone()) {
                san_hosts.push(san);
            }
        }
        let is_def = !has_default_cert;
        if is_def || !san_hosts.is_empty() {
            if is_def {
                has_default_cert = true;
            }
            pem_certs.push(PemCertEntry {
                hosts: san_hosts,
                cert_pem,
                key_pem,
                default: is_def,
            });
        }
    }

    let config = GatewayConfig {
        version: 1,
        name: format!("axle-kube-{}", ctrl.ingress_class),
        server: ctrl.server.clone(),
        logging: Default::default(),
        metrics: Default::default(),
        tracing: ctrl.tracing.clone(),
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
        l4: Default::default(),
    };

    TranslatedState {
        config,
        pem_certs,
        status_patches,
    }
}

#[allow(clippy::too_many_arguments)]
fn attach_route_to_gateways(
    meta: &RouteKindMeta,
    route_ns: &str,
    route_gen: i64,
    parent_refs: &[ParentReference],
    route_hostnames: &[String],
    owned_gateways_map: &HashMap<ResourceKey, &Gateway>,
    gw_listener_accepted: &HashMap<(ResourceKey, String), (bool, &'static str)>,
    gw_listener_refs_ok: &HashMap<(ResourceKey, String), bool>,
    controller_name: &str,
) -> GatewayRouteAttachment {
    let mut parent_statuses: Vec<serde_json::Value> = Vec::new();
    let mut matched_any_owned_parent = false;
    let mut attached_listeners: Vec<(ResourceKey, String)> = Vec::new();
    let mut http_hosts: Vec<String> = Vec::new();
    let mut http_unscoped = false;
    let mut https_hosts: Vec<String> = Vec::new();
    let mut https_unscoped = false;

    for parent_ref in parent_refs {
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
            if let Some(sec) = parent_ref.section_name.as_deref().filter(|s| !s.is_empty()) {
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
            // Fail closed on unprogrammed HTTPS listeners (e.g. denied ReferenceGrant or missing/invalid TLS Secret)
            // so routes are never served under an unrelated fallback/wildcard certificate.
            let is_https = listener.protocol.eq_ignore_ascii_case("HTTPS");
            if is_https
                && !gw_listener_refs_ok
                    .get(&(gw_key.clone(), listener.name.clone()))
                    .copied()
                    .unwrap_or(false)
            {
                continue;
            }
            listener_matched = true;

            if !listener_allows_route_ns(listener, p_ns, route_ns)
                || !listener_allows_route_kind(listener, meta.kind)
            {
                reason = "NotAllowedByListeners";
                continue;
            }

            match intersect_hostnames(listener.hostname.as_deref(), route_hostnames) {
                HostIntersection::Unscoped => {
                    accepted = true;
                    if is_https {
                        https_unscoped = true;
                    } else {
                        http_unscoped = true;
                    }
                    attached_listeners.push((gw_key.clone(), listener.name.clone()));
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
                    attached_listeners.push((gw_key.clone(), listener.name.clone()));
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
            "controllerName": controller_name,
            "conditions": [
                {
                    "type": "Accepted",
                    "status": if accepted { "True" } else { "False" },
                    "observedGeneration": route_gen,
                    "reason": reason,
                    "message": if accepted { meta.accepted_msg } else { meta.rejected_msg },
                    "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                }
            ]
        }));
    }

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

    GatewayRouteAttachment {
        matched_any_owned_parent,
        parent_statuses,
        attached_listeners,
        protocol_scopes,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_rule_backends_and_mirror(
    snapshot: &KubeSnapshot,
    slices_by_svc: &HashMap<(String, String), Vec<&EndpointSlice>>,
    route_kind: &str,
    route_ns: &str,
    backend_refs: &[crate::k8s::types::HttpBackendRef],
    backend_timeout: Option<Duration>,
    parsed_filters: &ParsedRouteFilters,
    force_grpc: bool,
    allow_loopback_endpoints: bool,
    all_refs_resolved: &mut bool,
    ref_error_reason: &mut &'static str,
    rule_validation_error: &mut Option<&'static str>,
) -> Option<(Option<BackendConfig>, Option<u16>, Option<MirrorConfig>)> {
    let (resolved_backend, static_status) = if parsed_filters.redirect.is_some() {
        (None, None)
    } else {
        match resolve_route_backend(
            snapshot,
            slices_by_svc,
            route_kind,
            route_ns,
            backend_refs,
            backend_timeout,
            parsed_filters,
            force_grpc,
            allow_loopback_endpoints,
        ) {
            Ok((b, warn_reason)) => {
                if let Some(r) = warn_reason {
                    record_ref_error(all_refs_resolved, ref_error_reason, r);
                }
                (Some(b), None)
            }
            Err(BackendResolveErr::AllZeroWeight) => (None, Some(500)),
            Err(BackendResolveErr::NoReadyEndpoints) => (None, Some(503)),
            Err(BackendResolveErr::MixedProtocols) => {
                rule_validation_error.get_or_insert("UnsupportedValue");
                return None;
            }
            Err(BackendResolveErr::StatusReason(reason)) => {
                record_ref_error(all_refs_resolved, ref_error_reason, reason);
                (None, Some(500))
            }
        }
    };

    // Always evaluate mirror backendRef for ResolvedRefs status even if primary is 503.
    let resolved_mirror = match &parsed_filters.mirror {
        Some((m_filter, pct)) => match resolve_mirror_filter(
            snapshot,
            slices_by_svc,
            route_kind,
            route_ns,
            m_filter,
            *pct,
            backend_timeout,
            parsed_filters,
            force_grpc,
            allow_loopback_endpoints,
        ) {
            Ok(mc) if static_status.is_none() => Some(mc),
            Ok(_)
            | Err(BackendResolveErr::NoReadyEndpoints)
            | Err(BackendResolveErr::AllZeroWeight) => None,
            Err(BackendResolveErr::MixedProtocols) => {
                rule_validation_error.get_or_insert("UnsupportedValue");
                None
            }
            Err(BackendResolveErr::StatusReason(reason)) => {
                record_ref_error(all_refs_resolved, ref_error_reason, reason);
                None
            }
        },
        None => None,
    };

    Some((resolved_backend, static_status, resolved_mirror))
}

fn apply_path_rewrite(
    backend: &mut BackendConfig,
    raw_path: &str,
    parsed_filters: &ParsedRouteFilters,
) {
    if let Some(rep_prefix) = &parsed_filters.rewrite_replace_prefix {
        // Use dedicated Gateway API `ReplacePrefixMatch` semantics so `/` and trailing-slash
        // replacements behave per spec without collapsing trailing slashes via `normalize_prefix`.
        backend.replace_prefix = Some((raw_path.to_string(), rep_prefix.clone()));
    } else if let Some(rep_full) = &parsed_filters.rewrite_replace_full {
        backend.url_pattern = Some(rep_full.clone());
    }
}

fn emit_detached_route_status_cleanup(
    meta: &RouteKindMeta,
    route_ns: &str,
    route_name: &str,
    existing_parents: Option<&[serde_json::Value]>,
    controller_name: &str,
    status_patches: &mut Vec<StatusPatch>,
) {
    if route_name.is_empty() {
        return;
    }
    let Some(parents) = existing_parents else {
        return;
    };
    let has_stale_owned = parents
        .iter()
        .any(|p| p.get("controllerName").and_then(|v| v.as_str()) == Some(controller_name));
    if !has_stale_owned {
        return;
    }
    let remaining: Vec<serde_json::Value> = parents
        .iter()
        .filter(|p| p.get("controllerName").and_then(|v| v.as_str()) != Some(controller_name))
        .cloned()
        .collect();
    let enc_ns = percent_encode_component(route_ns);
    let enc_name = percent_encode_component(route_name);
    status_patches.push(StatusPatch {
        status_path: format!(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/{}/{enc_name}/status",
            meta.plural
        ),
        body: serde_json::json!({
            "status": {
                "parents": remaining
            }
        }),
    });
}

#[allow(clippy::too_many_arguments)]
fn commit_route_and_emit_status(
    meta: &RouteKindMeta,
    route_ns: &str,
    route_name: &str,
    route_gen: i64,
    existing_parents: Option<&[serde_json::Value]>,
    mut attachment: GatewayRouteAttachment,
    rule_validation_error: Option<&'static str>,
    all_refs_resolved: bool,
    ref_error_reason: &'static str,
    staged_endpoints: Vec<EndpointConfig>,
    seen_routes: &mut HashSet<RouteConflictKey>,
    endpoints: &mut Vec<EndpointConfig>,
    gw_listener_attached: &mut HashMap<(ResourceKey, String), usize>,
    controller_name: &str,
    status_patches: &mut Vec<StatusPatch>,
) {
    // Atomic commit: only install endpoints and count attachedRoutes when ALL rules passed validation.
    if rule_validation_error.is_none() {
        let unique_listeners: std::collections::BTreeSet<_> =
            attachment.attached_listeners.into_iter().collect();
        for key in unique_listeners {
            *gw_listener_attached.entry(key).or_insert(0) += 1;
        }
        for mut ep in staged_endpoints {
            if !claim_route_keys(
                seen_routes,
                ep.listener_protocol,
                &mut ep.hosts,
                &ep.method,
                ep.path_type,
                &ep.path,
                &ep.match_headers,
                &ep.match_query_params,
            ) {
                warn!(
                    route_kind = meta.kind,
                    route = %format!("{route_ns}/{route_name}"),
                    protocol = ?ep.listener_protocol,
                    method = %ep.method,
                    path = %ep.path,
                    "duplicate route conflicted with higher-precedence route; skipping"
                );
                continue;
            }
            endpoints.push(ep);
        }
    }

    // Attach ResolvedRefs (and update Accepted only if it was previously True,
    // preserving earlier parent rejection reasons like NotAllowedByListeners).
    for ps in &mut attachment.parent_statuses {
        if let Some(conds) = ps.get_mut("conditions").and_then(|c| c.as_array_mut()) {
            if let Some(err_reason) = rule_validation_error {
                if let Some(acc) = conds.iter_mut().find(|c| c["type"] == "Accepted") {
                    if acc["status"] == "True" {
                        acc["status"] = serde_json::json!("False");
                        acc["reason"] = serde_json::json!(err_reason);
                        acc["message"] = serde_json::json!(meta.invalid_rules_msg);
                    }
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

    if !route_name.is_empty() && !attachment.parent_statuses.is_empty() {
        // Preserve existing parent statuses owned by OTHER Gateway controllers.
        let mut merged_parents: Vec<serde_json::Value> = existing_parents
            .map(|parents| {
                parents
                    .iter()
                    .filter(|p| {
                        p.get("controllerName").and_then(|v| v.as_str()) != Some(controller_name)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        merged_parents.extend(attachment.parent_statuses);

        let enc_ns = percent_encode_component(route_ns);
        let enc_name = percent_encode_component(route_name);
        status_patches.push(StatusPatch {
            status_path: format!(
                "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/{}/{enc_name}/status",
                meta.plural
            ),
            body: serde_json::json!({
                "status": {
                    "parents": merged_parents
                }
            }),
        });
    }
}

fn is_core_group(g: &str) -> bool {
    g.is_empty() || g.eq_ignore_ascii_case("core")
}

/// Strictly validate any Kubernetes path value (route path, rewrite path, redirect path, prefix).
/// Prevents SSRF via authority injection (`@host`), query/fragment smuggling, template brace
/// interpretation, and CRLF / control-byte injection.
fn is_valid_kube_path_value(p: &str) -> bool {
    is_valid_path_prefix(p) && !p.contains('{') && !p.contains('}')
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

#[allow(clippy::too_many_arguments)]
fn claim_route_keys(
    seen: &mut HashSet<RouteConflictKey>,
    proto: Option<ListenerProtocol>,
    hosts: &mut Vec<String>,
    method: &str,
    path_type: PathType,
    raw_path: &str,
    match_headers: &[HeaderMatch],
    match_query_params: &[QueryParamMatch],
) -> bool {
    let is_prefix = path_type == PathType::Prefix;
    let norm_path = if is_prefix {
        normalize_k8s_prefix(raw_path)
    } else {
        raw_path.to_string()
    };

    let mut norm_hdrs: Vec<(String, String)> = match_headers
        .iter()
        .map(|h| (h.name.to_ascii_lowercase(), h.value.clone()))
        .collect();
    norm_hdrs.sort();

    let mut norm_qps: Vec<(String, String)> = match_query_params
        .iter()
        .map(|q| (q.name.clone(), q.value.clone()))
        .collect();
    norm_qps.sort();

    // An unscoped (`proto = None`) route claims both HTTP and HTTPS slots so Ingress vs Gateway conflicts are caught
    let protos = canonical_route_protocols(proto);
    let make_key = |host: Option<String>, protocol: ListenerProtocol| RouteConflictKey {
        host,
        protocol,
        method: method.to_string(),
        is_prefix,
        path: norm_path.clone(),
        match_headers: norm_hdrs.clone(),
        match_query_params: norm_qps.clone(),
    };

    if hosts.is_empty() {
        if protos.iter().any(|&p| seen.contains(&make_key(None, p))) {
            return false;
        }
        for &p in protos {
            seen.insert(make_key(None, p));
        }
        true
    } else {
        // Filter `hosts` to only unclaimed hosts so a conflict on one host never drops
        // traffic for non-conflicting sibling hosts on the same multi-host route.
        let mut retained_hosts = Vec::with_capacity(hosts.len());
        for h in hosts.iter() {
            let conflicted = protos
                .iter()
                .any(|&p| seen.contains(&make_key(Some(h.clone()), p)));
            if !conflicted {
                for &p in protos {
                    seen.insert(make_key(Some(h.clone()), p));
                }
                retained_hosts.push(h.clone());
            }
        }
        if retained_hosts.is_empty() {
            false
        } else {
            *hosts = retained_hosts;
            true
        }
    }
}

fn is_valid_grpc_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
}

fn parse_header_matches(raw: &[HttpHeaderMatch]) -> Result<Vec<HeaderMatch>, &'static str> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen_names: HashSet<String> = HashSet::new();
    for hm in raw {
        let mt = hm
            .match_type
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Exact");
        if mt != "Exact" {
            return Err("UnsupportedValue");
        }
        if hm.name.is_empty()
            || HeaderName::from_bytes(hm.name.as_bytes()).is_err()
            || HeaderValue::from_str(&hm.value).is_err()
        {
            return Err("UnsupportedValue");
        }
        let lower = hm.name.to_ascii_lowercase();
        if !seen_names.insert(lower) {
            return Err("UnsupportedValue");
        }
        out.push(HeaderMatch {
            name: hm.name.clone(),
            value: hm.value.clone(),
        });
    }
    Ok(out)
}

fn parse_query_param_matches(
    raw: &[HttpQueryParamMatch],
) -> Result<Vec<QueryParamMatch>, &'static str> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen_names: HashSet<&str> = HashSet::new();
    for qm in raw {
        let mt = qm
            .match_type
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Exact");
        if mt != "Exact" {
            return Err("UnsupportedValue");
        }
        if qm.name.is_empty()
            || qm.name.bytes().any(|b| b <= 0x1f || b == 0x7f)
            || qm.value.bytes().any(|b| b <= 0x1f || b == 0x7f)
        {
            return Err("UnsupportedValue");
        }
        if !seen_names.insert(qm.name.as_str()) {
            return Err("UnsupportedValue");
        }
        out.push(QueryParamMatch {
            name: qm.name.clone(),
            value: qm.value.clone(),
        });
    }
    Ok(out)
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

/// Evaluate `listener.allowedRoutes.kinds` against supported Gateway API route kinds
/// (`HTTPRoute`, `GRPCRoute`). Returns `(supported_kinds, has_invalid_kind)`.
fn listener_supported_kinds(
    listener: &crate::k8s::types::GatewayListener,
) -> (Vec<&'static str>, bool) {
    let kinds = listener
        .allowed_routes
        .as_ref()
        .map(|ar| ar.kinds.as_slice())
        .unwrap_or(&[]);
    if kinds.is_empty() {
        return (vec!["HTTPRoute", "GRPCRoute"], false);
    }
    let mut supported = Vec::new();
    let mut invalid = false;
    for rk in kinds {
        let group = rk
            .group
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("gateway.networking.k8s.io");
        if group == "gateway.networking.k8s.io" {
            match rk.kind.as_str() {
                "HTTPRoute" => {
                    if !supported.contains(&"HTTPRoute") {
                        supported.push("HTTPRoute");
                    }
                }
                "GRPCRoute" => {
                    if !supported.contains(&"GRPCRoute") {
                        supported.push("GRPCRoute");
                    }
                }
                _ => invalid = true,
            }
        } else {
            invalid = true;
        }
    }
    (supported, invalid)
}

fn listener_allows_route_kind(
    listener: &crate::k8s::types::GatewayListener,
    route_kind: &str,
) -> bool {
    let (supported, _) = listener_supported_kinds(listener);
    supported.contains(&route_kind)
}

fn record_ref_error(all_ok: &mut bool, reason: &mut &'static str, new_reason: &'static str) {
    // Preserve RefNotPermitted as the highest-priority security reason; otherwise keep the first error
    if *all_ok || new_reason == "RefNotPermitted" {
        *reason = new_reason;
    }
    *all_ok = false;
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

/// Extract normalized DNS SAN hostnames from the leaf X.509 certificate in `cert_pem` so
/// hostnameless Gateway HTTPS listeners and Ingress TLS blocks with empty `hosts` support
/// multi-certificate SNI termination instead of dropping certificates after the first.
fn extract_dns_sans_from_cert_pem(cert_pem: &[u8]) -> Vec<String> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::CertificateDer;
    use x509_cert::der::Decode as _;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::SubjectAltName;

    let mut out = Vec::new();
    let Ok(leaf_der) = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .transpose()
        .map_err(|_| ())
        .and_then(|opt| opt.ok_or(()))
    else {
        return out;
    };
    let Ok(cert) = x509_cert::Certificate::from_der(leaf_der.as_ref()) else {
        return out;
    };
    if let Ok(Some((_, san_ext))) = cert.tbs_certificate().get_extension::<SubjectAltName>() {
        for gn in &san_ext.0 {
            if let GeneralName::DnsName(d) = gn {
                if let Ok(norm) = normalize_route_host(d.as_str()) {
                    if !norm.starts_with('[')
                        && norm.parse::<IpAddr>().is_err()
                        && !out.contains(&norm)
                    {
                        out.push(norm);
                    }
                }
            }
        }
    }
    out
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
    MixedProtocols,
    /// All backendRefs resolved and were permitted, but every backendRef has `weight == 0`.
    AllZeroWeight,
    StatusReason(&'static str),
}

fn is_tcp_protocol(proto: Option<&str>) -> bool {
    match proto {
        None | Some("") => true,
        Some(p) => p.eq_ignore_ascii_case("TCP"),
    }
}

/// Reject special-purpose EndpointSlice / ClusterIP targets to prevent SSRF to cloud metadata
/// (`169.254.0.0/16`, `fe80::/10`, AWS IPv6 IMDS `fd00:ec2::254`, Alibaba IMDS `100.100.100.200`),
/// "this network" (`0.0.0.0/8`), IPv6-embedded IPv4 transition prefixes (`64:ff9b::/96`,
/// `::ffff:0:0/96`, `::/96`), unspecified/broadcast/multicast addresses, and controller localhost
/// (`127.0.0.0/8`, `::1`, unless `allow_loopback` is explicitly enabled).
fn is_forbidden_endpoint_v4(v4: std::net::Ipv4Addr, allow_loopback: bool) -> bool {
    let o = v4.octets();
    v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_link_local()
        || v4.is_broadcast()
        || o[0] == 0 // 0.0.0.0/8 ("this network", RFC 6890)
        || o == [100, 100, 100, 200] // Alibaba Cloud ECS IMDS
        || (v4.is_loopback() && !allow_loopback)
}

fn is_forbidden_endpoint_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    let canon = ip.to_canonical();
    if canon.is_unspecified() || canon.is_multicast() {
        return true;
    }
    if canon.is_loopback() {
        return !allow_loopback;
    }
    match canon {
        IpAddr::V4(v4) => is_forbidden_endpoint_v4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // fe80::/10 link-local unicast
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // AWS EC2 IPv6 Instance Metadata Service (fd00:ec2::254)
            if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
                return true;
            }
            // Unwrap IPv6-embedded IPv4 prefixes:
            // - NAT64 well-known prefix 64:ff9b::/96
            // - SIIT IPv4-translated ::ffff:0:0:0/96 (segments [0,0,0,0,0xffff,0,hi,lo])
            // - Deprecated IPv4-compatible ::/96 (segments [0,0,0,0,0,0,hi,lo], excluding :: and ::1)
            let embedded_v4 = if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
                || segs[0..6] == [0, 0, 0, 0, 0xffff, 0]
                || segs[0..6] == [0, 0, 0, 0, 0, 0]
            {
                let octs = v6.octets();
                Some(std::net::Ipv4Addr::new(
                    octs[12], octs[13], octs[14], octs[15],
                ))
            } else {
                None
            };
            if let Some(v4) = embedded_v4 {
                if is_forbidden_endpoint_v4(v4, allow_loopback) {
                    return true;
                }
            }
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_service_endpoints(
    snapshot: &KubeSnapshot,
    slices_by_svc: &HashMap<(String, String), Vec<&EndpointSlice>>,
    ns: &str,
    svc_name: &str,
    port_num: Option<i32>,
    port_name: Option<&str>,
    protocol_override: Option<&str>,
    allow_loopback_endpoints: bool,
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
        "grpcs" => ("https", true),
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

            // Match EndpointSlicePort by ServicePort.name (Kubernetes spec: unnamed single port uses "").
            // Only fall back to `numeric_target_port` when `slice.ports` is empty (avoiding routing
            // to pods in an EndpointSlice that explicitly omitted the named port).
            let ep_port = tcp_slice_ports
                .iter()
                .find(|p| p.name.as_deref().unwrap_or("") == svc_port_name)
                .and_then(|p| p.port)
                .or_else(|| {
                    if tcp_slice_ports.len() == 1 && svc_port_name.is_empty() {
                        tcp_slice_ports[0].port
                    } else if slice.ports.is_empty() {
                        numeric_target_port
                    } else {
                        None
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
                        if is_forbidden_endpoint_ip(ip, allow_loopback_endpoints) {
                            warn!(
                                service = %format!("{ns}/{svc_name}"),
                                ip = %ip,
                                "rejecting forbidden special-purpose EndpointSlice IP (SSRF protection)"
                            );
                            continue;
                        }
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
                if is_forbidden_endpoint_ip(ip, allow_loopback_endpoints) {
                    warn!(
                        service = %format!("{ns}/{svc_name}"),
                        ip = %ip,
                        "rejecting forbidden special-purpose Service ClusterIP (SSRF protection)"
                    );
                    return Err(BackendResolveErr::NoReadyEndpoints);
                }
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
    allow_loopback_endpoints: bool,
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
        allow_loopback_endpoints,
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
        strip_prefix,
        add_prefix,
        retries,
        http2_only: resolved.http2_only,
        preserve_host,
        ..Default::default()
    })
}

#[derive(Default)]
struct ParsedRouteFilters {
    req_set_headers: HashMap<String, String>,
    req_add_headers: Vec<(String, String)>,
    req_remove_headers: Vec<String>,
    resp_set_headers: HashMap<String, String>,
    resp_add_headers: Vec<(String, String)>,
    resp_remove_headers: Vec<String>,
    redirect: Option<RedirectConfig>,
    rewrite_hostname: Option<String>,
    rewrite_replace_full: Option<String>,
    rewrite_replace_prefix: Option<String>,
    mirror: Option<(HttpRequestMirrorFilter, f64)>,
}

fn parse_mirror_percentage(m: &HttpRequestMirrorFilter) -> Result<f64, &'static str> {
    if m.percent.is_some() && m.fraction.is_some() {
        return Err("UnsupportedValue");
    }
    if let Some(p) = m.percent {
        if !(0..=100).contains(&p) {
            return Err("UnsupportedValue");
        }
        return Ok(p as f64);
    }
    if let Some(frac) = &m.fraction {
        let denom = frac.denominator.unwrap_or(100);
        if denom <= 0 || frac.numerator < 0 || frac.numerator > denom {
            return Err("UnsupportedValue");
        }
        return Ok((frac.numerator as f64 / denom as f64) * 100.0);
    }
    Ok(100.0)
}

fn apply_header_modifier(
    modifier: Option<&HttpHeaderFilter>,
    set_dst: &mut HashMap<String, String>,
    add_dst: &mut Vec<(String, String)>,
    remove_dst: &mut Vec<String>,
) -> Result<(), &'static str> {
    let Some(m) = modifier else {
        return Ok(());
    };
    for h in &m.set {
        let (k, v) = validate_header_kv(&h.name, &h.value).ok_or("UnsupportedValue")?;
        set_dst.insert(k, v);
    }
    for h in &m.add {
        let (k, v) = validate_header_kv(&h.name, &h.value).ok_or("UnsupportedValue")?;
        // Preserve multi-valued `add` entries verbatim (essential for `Set-Cookie`, which cannot
        // be comma-joined per RFC 6265 / RFC 9110).
        add_dst.push((k, v));
    }
    for r in &m.remove {
        let k = validate_header_name_only(r).ok_or("UnsupportedValue")?;
        if !remove_dst.contains(&k) {
            remove_dst.push(k);
        }
    }
    Ok(())
}

fn parse_request_mirror_filter(
    mirror_slot: &mut Option<(HttpRequestMirrorFilter, f64)>,
    raw: Option<&HttpRequestMirrorFilter>,
    forbid_with_redirect: bool,
) -> Result<(), &'static str> {
    if forbid_with_redirect || mirror_slot.is_some() {
        return Err("IncompatibleFilters");
    }
    let Some(rm) = raw else {
        return Err("UnsupportedValue");
    };
    if rm.backend_ref.name.trim().is_empty() {
        return Err("UnsupportedValue");
    }
    let pct = parse_mirror_percentage(rm)?;
    *mirror_slot = Some((rm.clone(), pct));
    Ok(())
}

fn parse_path_modifier(
    modifier: &HttpPathModifier,
) -> Result<(Option<String>, Option<String>), &'static str> {
    if modifier.modifier_type == "ReplaceFullPath" {
        let val = modifier
            .replace_full_path
            .as_deref()
            .filter(|s| is_valid_kube_path_value(s))
            .ok_or("UnsupportedValue")?;
        Ok((Some(val.to_string()), None))
    } else if modifier.modifier_type == "ReplacePrefixMatch" {
        let val = modifier
            .replace_prefix_match
            .as_deref()
            .filter(|s| is_valid_kube_path_value(s))
            .ok_or("UnsupportedValue")?;
        Ok((None, Some(val.to_string())))
    } else {
        Err("UnsupportedValue")
    }
}

fn parse_grpc_route_filters(
    filters: &[GrpcRouteFilter],
) -> Result<ParsedRouteFilters, &'static str> {
    let mut out = ParsedRouteFilters::default();
    let mut saw_req_hdr_mod = false;
    let mut saw_resp_hdr_mod = false;
    for f in filters {
        match f.filter_type.as_str() {
            "RequestHeaderModifier" => {
                if saw_req_hdr_mod {
                    return Err("IncompatibleFilters");
                }
                saw_req_hdr_mod = true;
                apply_header_modifier(
                    f.request_header_modifier.as_ref(),
                    &mut out.req_set_headers,
                    &mut out.req_add_headers,
                    &mut out.req_remove_headers,
                )?
            }
            "ResponseHeaderModifier" => {
                if saw_resp_hdr_mod {
                    return Err("IncompatibleFilters");
                }
                saw_resp_hdr_mod = true;
                apply_header_modifier(
                    f.response_header_modifier.as_ref(),
                    &mut out.resp_set_headers,
                    &mut out.resp_add_headers,
                    &mut out.resp_remove_headers,
                )?
            }
            "RequestMirror" => {
                parse_request_mirror_filter(&mut out.mirror, f.request_mirror.as_ref(), false)?
            }
            _ => return Err("UnsupportedValue"),
        }
    }
    Ok(out)
}

fn parse_http_route_filters(
    filters: &[HttpRouteFilter],
) -> Result<ParsedRouteFilters, &'static str> {
    let mut out = ParsedRouteFilters::default();
    let mut saw_req_hdr_mod = false;
    let mut saw_resp_hdr_mod = false;
    let mut saw_redirect = false;
    let mut saw_rewrite = false;

    for f in filters {
        match f.filter_type.as_str() {
            "RequestHeaderModifier" => {
                if saw_req_hdr_mod {
                    return Err("IncompatibleFilters");
                }
                saw_req_hdr_mod = true;
                apply_header_modifier(
                    f.request_header_modifier.as_ref(),
                    &mut out.req_set_headers,
                    &mut out.req_add_headers,
                    &mut out.req_remove_headers,
                )?
            }
            "ResponseHeaderModifier" => {
                if saw_resp_hdr_mod {
                    return Err("IncompatibleFilters");
                }
                saw_resp_hdr_mod = true;
                apply_header_modifier(
                    f.response_header_modifier.as_ref(),
                    &mut out.resp_set_headers,
                    &mut out.resp_add_headers,
                    &mut out.resp_remove_headers,
                )?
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
                    Some(p) => parse_path_modifier(p)?,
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
                    let (full, prefix) = parse_path_modifier(p)?;
                    out.rewrite_replace_full = full;
                    out.rewrite_replace_prefix = prefix;
                }
            }
            "RequestMirror" => parse_request_mirror_filter(
                &mut out.mirror,
                f.request_mirror.as_ref(),
                saw_redirect,
            )?,
            // Fail closed on unknown / unsupported filters (e.g. ExtensionRef auth/WAF)
            _ => return Err("UnsupportedValue"),
        }
    }
    if saw_redirect && out.mirror.is_some() {
        return Err("IncompatibleFilters");
    }
    Ok(out)
}

struct ServiceBackendRef<'a> {
    group: Option<&'a str>,
    kind: Option<&'a str>,
    namespace: Option<&'a str>,
    name: &'a str,
    port: Option<u16>,
}

fn resolve_gateway_service_ref(
    snapshot: &KubeSnapshot,
    slices_by_svc: &HashMap<(String, String), Vec<&EndpointSlice>>,
    route_kind: &str,
    route_ns: &str,
    bref: ServiceBackendRef<'_>,
    allow_loopback_endpoints: bool,
) -> Result<ResolvedServiceEndpoints, BackendResolveErr> {
    let group = bref.group.unwrap_or("");
    let kind = bref.kind.filter(|s| !s.is_empty()).unwrap_or("Service");
    if !is_core_group(group) || kind != "Service" {
        return Err(BackendResolveErr::StatusReason("InvalidKind"));
    }
    let target_ns = bref.namespace.filter(|s| !s.is_empty()).unwrap_or(route_ns);
    if !is_ref_permitted(
        snapshot,
        "gateway.networking.k8s.io",
        route_kind,
        route_ns,
        "",
        "Service",
        target_ns,
        bref.name,
    ) {
        return Err(BackendResolveErr::StatusReason("RefNotPermitted"));
    }
    resolve_service_endpoints(
        snapshot,
        slices_by_svc,
        target_ns,
        bref.name,
        bref.port.map(i32::from),
        None,
        None,
        allow_loopback_endpoints,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_mirror_filter(
    snapshot: &KubeSnapshot,
    slices_by_svc: &HashMap<(String, String), Vec<&EndpointSlice>>,
    route_kind: &str,
    route_ns: &str,
    mirror_filter: &HttpRequestMirrorFilter,
    percentage: f64,
    backend_timeout: Option<Duration>,
    filters: &ParsedRouteFilters,
    force_grpc: bool,
    allow_loopback_endpoints: bool,
) -> Result<MirrorConfig, BackendResolveErr> {
    let bref = &mirror_filter.backend_ref;
    let resolved = resolve_gateway_service_ref(
        snapshot,
        slices_by_svc,
        route_kind,
        route_ns,
        ServiceBackendRef {
            group: bref.group.as_deref(),
            kind: bref.kind.as_deref(),
            namespace: bref.namespace.as_deref(),
            name: &bref.name,
            port: bref.port,
        },
        allow_loopback_endpoints,
    )?;
    let (host_header, preserve_host) = match &filters.rewrite_hostname {
        Some(hh) => (Some(hh.clone()), false),
        None => (None, true),
    };
    Ok(MirrorConfig {
        backend: BackendConfig {
            hosts: resolved.urls.into_iter().map(HostEntry::Url).collect(),
            timeout: backend_timeout,
            http2_only: force_grpc || resolved.http2_only,
            host_header,
            preserve_host,
            ..Default::default()
        },
        percentage,
        max_body_size: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_route_backend(
    snapshot: &KubeSnapshot,
    slices_by_svc: &HashMap<(String, String), Vec<&EndpointSlice>>,
    route_kind: &str,
    route_ns: &str,
    backend_refs: &[crate::k8s::types::HttpBackendRef],
    backend_timeout: Option<Duration>,
    filters: &ParsedRouteFilters,
    force_grpc: bool,
    allow_loopback_endpoints: bool,
) -> Result<(BackendConfig, Option<&'static str>), BackendResolveErr> {
    if backend_refs.is_empty() {
        return Err(BackendResolveErr::StatusReason("BackendNotFound"));
    }

    let mut per_svc: Vec<(Vec<String>, u32, bool)> = Vec::new();
    let mut ref_err: Option<&'static str> = None;
    let mut saw_no_ready = false;
    let mut saw_zero_weight_valid = false;
    let record_local_ref_err = |slot: &mut Option<&'static str>, reason: &'static str| {
        if reason == "RefNotPermitted" || slot.is_none() {
            *slot = Some(reason);
        }
    };

    for bref in backend_refs {
        let weight = bref.weight.unwrap_or(1);
        match resolve_gateway_service_ref(
            snapshot,
            slices_by_svc,
            route_kind,
            route_ns,
            ServiceBackendRef {
                group: bref.group.as_deref(),
                kind: bref.kind.as_deref(),
                namespace: bref.namespace.as_deref(),
                name: &bref.name,
                port: bref.port,
            },
            allow_loopback_endpoints,
        ) {
            Ok(resolved) => {
                if weight > 0 {
                    per_svc.push((resolved.urls, weight, force_grpc || resolved.http2_only));
                } else {
                    saw_zero_weight_valid = true;
                }
            }
            Err(BackendResolveErr::NoReadyEndpoints) => {
                if weight > 0 {
                    saw_no_ready = true;
                } else {
                    saw_zero_weight_valid = true;
                }
            }
            Err(BackendResolveErr::MixedProtocols) => {
                return Err(BackendResolveErr::MixedProtocols);
            }
            Err(BackendResolveErr::AllZeroWeight) => {
                saw_zero_weight_valid = true;
            }
            Err(BackendResolveErr::StatusReason(r)) => {
                record_local_ref_err(&mut ref_err, r);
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
        if saw_zero_weight_valid {
            return Err(BackendResolveErr::AllZeroWeight);
        }
        return Err(BackendResolveErr::StatusReason("BackendNotFound"));
    }

    // Fail closed if a single rule mixes h2c/http2-only and HTTP/1.1 backends (never silently downgrade h2c)
    let all_http2 = per_svc.iter().all(|(_, _, h2)| *h2);
    let any_http2 = per_svc.iter().any(|(_, _, h2)| *h2);
    if any_http2 && !all_http2 {
        return Err(BackendResolveErr::MixedProtocols);
    }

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
            timeout: backend_timeout,
            http2_only: all_http2,
            host_header,
            preserve_host,
            ..Default::default()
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

fn parse_kube_timeout_value(
    raw: Option<&str>,
    kind: &str,
    ns: &str,
    name: &str,
    field: &str,
) -> Option<Duration> {
    let raw = raw?;
    match crate::config::duration::parse_duration(raw.trim()) {
        Ok(d) if !d.is_zero() && d <= crate::config::duration::MAX_SAFE_DURATION => Some(d),
        Ok(d) if d.is_zero() => {
            warn!(
                resource = %format!("{kind}/{ns}/{name}"),
                field,
                value = %raw,
                "ignoring zero timeout (must be > 0); using controller default"
            );
            None
        }
        Ok(_) => {
            warn!(
                resource = %format!("{kind}/{ns}/{name}"),
                field,
                value = %raw,
                "ignoring timeout exceeding maximum safe duration (365d); using controller default"
            );
            None
        }
        Err(reason) => {
            warn!(
                resource = %format!("{kind}/{ns}/{name}"),
                field,
                value = %raw,
                reason = %reason,
                "ignoring invalid timeout; using controller default"
            );
            None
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

        // RequestMirror validation: valid percent/fraction pass, out-of-range/incompatible fail
        let ok_mirror = parse_http_route_filters(&[HttpRouteFilter {
            filter_type: "RequestMirror".into(),
            request_mirror: Some(HttpRequestMirrorFilter {
                backend_ref: BackendObjectReference {
                    name: "shadow-svc".into(),
                    port: Some(80),
                    ..Default::default()
                },
                percent: Some(25),
                fraction: None,
            }),
            ..Default::default()
        }])
        .unwrap();
        assert_eq!(ok_mirror.mirror.unwrap().1, 25.0);

        assert!(parse_http_route_filters(&[HttpRouteFilter {
            filter_type: "RequestMirror".into(),
            request_mirror: Some(HttpRequestMirrorFilter {
                backend_ref: BackendObjectReference {
                    name: "shadow-svc".into(),
                    ..Default::default()
                },
                percent: Some(150),
                fraction: None,
            }),
            ..Default::default()
        }])
        .is_err());

        assert!(parse_http_route_filters(&[HttpRouteFilter {
            filter_type: "RequestMirror".into(),
            request_mirror: Some(HttpRequestMirrorFilter {
                backend_ref: BackendObjectReference {
                    name: "shadow-svc".into(),
                    ..Default::default()
                },
                percent: None,
                fraction: Some(Fraction {
                    numerator: 1,
                    denominator: Some(0),
                }),
            }),
            ..Default::default()
        }])
        .is_err());

        // RegularExpression header/query matchers still fail closed
        assert!(parse_header_matches(&[HttpHeaderMatch {
            match_type: Some("RegularExpression".into()),
            name: "X-Env".into(),
            value: "can.*".into(),
        }])
        .is_err());
        assert!(parse_query_param_matches(&[HttpQueryParamMatch {
            match_type: Some("RegularExpression".into()),
            name: "v".into(),
            value: "v[0-9]+".into(),
        }])
        .is_err());
    }

    #[test]
    fn grpc_route_translation_enforces_exact_prefix_http2_and_ref_grant() {
        let mut snap = KubeSnapshot::default();
        snap.gateway_classes.insert(
            ResourceKey::new("", "axle"),
            GatewayClass {
                metadata: ObjectMeta {
                    name: Some("axle".into()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewayClassSpec {
                    controller_name: "axle.io/gateway-controller".into(),
                },
            },
        );
        snap.gateways.insert(
            ResourceKey::new("infra", "gw"),
            Gateway {
                metadata: ObjectMeta {
                    name: Some("gw".into()),
                    namespace: Some("infra".into()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewaySpec {
                    gateway_class_name: "axle".into(),
                    listeners: vec![GatewayListener {
                        name: "http".into(),
                        hostname: Some("grpc.example.com".into()),
                        port: 8080,
                        protocol: "HTTP".into(),
                        tls: None,
                        allowed_routes: Some(AllowedRoutes {
                            namespaces: Some(RouteNamespaces {
                                from: Some("All".into()),
                            }),
                            ..Default::default()
                        }),
                    }],
                },
            },
        );
        snap.services.insert(
            ResourceKey::new("app", "grpc-svc"),
            Service {
                metadata: ObjectMeta {
                    name: Some("grpc-svc".into()),
                    namespace: Some("app".into()),
                    ..Default::default()
                },
                spec: Some(ServiceSpec {
                    cluster_ip: Some("10.96.0.50".into()),
                    ports: vec![ServicePort {
                        name: Some("grpc".into()),
                        port: 50051,
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
            },
        );
        snap.grpc_routes.insert(
            ResourceKey::new("app", "users-grpc"),
            GrpcRoute {
                metadata: ObjectMeta {
                    name: Some("users-grpc".into()),
                    namespace: Some("app".into()),
                    generation: Some(2),
                    ..Default::default()
                },
                spec: GrpcRouteSpec {
                    parent_refs: vec![ParentReference {
                        name: "gw".into(),
                        namespace: Some("infra".into()),
                        ..Default::default()
                    }],
                    hostnames: vec!["grpc.example.com".into()],
                    rules: vec![GrpcRouteRule {
                        matches: vec![
                            GrpcRouteMatch {
                                method: Some(GrpcMethodMatch {
                                    match_type: Some("Exact".into()),
                                    service: Some("pkg.Users".into()),
                                    method: Some("GetUser".into()),
                                }),
                                headers: vec![HttpHeaderMatch {
                                    match_type: Some("Exact".into()),
                                    name: "x-tenant".into(),
                                    value: "acme".into(),
                                }],
                            },
                            GrpcRouteMatch {
                                method: Some(GrpcMethodMatch {
                                    match_type: Some("Exact".into()),
                                    service: Some("pkg.Orders".into()),
                                    method: None,
                                }),
                                headers: Vec::new(),
                            },
                        ],
                        filters: Vec::new(),
                        backend_refs: vec![HttpBackendRef {
                            name: "grpc-svc".into(),
                            port: Some(50051),
                            ..Default::default()
                        }],
                    }],
                },
                status: None,
            },
        );
        // Invalid method-only match without service must be rejected atomically (fail-closed)
        snap.grpc_routes.insert(
            ResourceKey::new("app", "invalid-grpc"),
            GrpcRoute {
                metadata: ObjectMeta {
                    name: Some("invalid-grpc".into()),
                    namespace: Some("app".into()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GrpcRouteSpec {
                    parent_refs: vec![ParentReference {
                        name: "gw".into(),
                        namespace: Some("infra".into()),
                        ..Default::default()
                    }],
                    hostnames: vec!["grpc.example.com".into()],
                    rules: vec![GrpcRouteRule {
                        matches: vec![GrpcRouteMatch {
                            method: Some(GrpcMethodMatch {
                                match_type: Some("Exact".into()),
                                service: None,
                                method: Some("Health".into()),
                            }),
                            headers: Vec::new(),
                        }],
                        filters: Vec::new(),
                        backend_refs: vec![HttpBackendRef {
                            name: "grpc-svc".into(),
                            port: Some(50051),
                            ..Default::default()
                        }],
                    }],
                },
                status: None,
            },
        );

        let ctrl = KubeControllerConfig {
            mode: KubeMode::Gateway,
            ..Default::default()
        };
        let out = translate_snapshot(&snap, &ctrl);

        assert_eq!(out.config.endpoints.len(), 2);
        let ep0 = &out.config.endpoints[0];
        assert_eq!(ep0.method, "POST");
        assert_eq!(ep0.path_type, PathType::Exact);
        assert_eq!(ep0.path, "/pkg.Users/GetUser");
        assert_eq!(ep0.match_headers.len(), 1);
        assert!(ep0.backends[0].http2_only);

        let ep1 = &out.config.endpoints[1];
        assert_eq!(ep1.method, "POST");
        assert_eq!(ep1.path_type, PathType::Prefix);
        assert_eq!(ep1.path, "/pkg.Orders");
        assert!(ep1.backends[0].http2_only);

        // Invalid route sets Accepted: False (UnsupportedValue) and does not emit endpoints
        assert!(out.status_patches.iter().any(|p| {
            p.status_path
                == "/apis/gateway.networking.k8s.io/v1/namespaces/app/grpcroutes/invalid-grpc/status"
                && p.body["status"]["parents"][0]["conditions"]
                    .as_array()
                    .is_some_and(|cs| {
                        cs.iter()
                            .any(|c| c["type"] == "Accepted" && c["status"] == "False")
                    })
        }));
    }

    #[test]
    fn ingress_max_body_bytes_annotation_and_server_defaults() {
        let mut snap = KubeSnapshot::default();
        snap.services.insert(
            ResourceKey::new("app", "svc"),
            Service {
                metadata: ObjectMeta {
                    name: Some("svc".into()),
                    namespace: Some("app".into()),
                    ..Default::default()
                },
                spec: Some(ServiceSpec {
                    cluster_ip: Some("10.96.0.10".into()),
                    ports: vec![ServicePort {
                        name: Some("http".into()),
                        port: 80,
                        target_port: Some(IntOrString::Int(8080)),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
            },
        );
        let mut slice_labels = BTreeMap::new();
        slice_labels.insert("kubernetes.io/service-name".into(), "svc".into());
        snap.endpoint_slices.insert(
            ResourceKey::new("app", "svc-slice"),
            EndpointSlice {
                metadata: ObjectMeta {
                    name: Some("svc-slice".into()),
                    namespace: Some("app".into()),
                    labels: slice_labels,
                    ..Default::default()
                },
                address_type: "IPv4".into(),
                endpoints: vec![EndpointSliceEndpoint {
                    addresses: vec!["10.244.0.10".into()],
                    conditions: Some(EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: Some(false),
                    }),
                }],
                ports: vec![EndpointSlicePort {
                    name: Some("http".into()),
                    port: Some(8080),
                    protocol: Some("TCP".into()),
                    app_protocol: None,
                }],
            },
        );

        let make_ing = |name: &str, host: &str, max_body: Option<&str>, timeout: Option<&str>| {
            let mut annotations = BTreeMap::new();
            if let Some(v) = max_body {
                annotations.insert("axle.io/max-body-bytes".to_string(), v.to_string());
            }
            if let Some(t) = timeout {
                annotations.insert("axle.io/timeout".to_string(), t.to_string());
            }
            Ingress {
                metadata: ObjectMeta {
                    name: Some(name.into()),
                    namespace: Some("app".into()),
                    annotations,
                    ..Default::default()
                },
                spec: Some(IngressSpec {
                    ingress_class_name: Some("axle".into()),
                    rules: vec![IngressRule {
                        host: Some(host.into()),
                        http: Some(HttpIngressRuleValue {
                            paths: vec![HttpIngressPath {
                                path: Some("/".into()),
                                path_type: "Prefix".into(),
                                backend: IngressBackend {
                                    service: Some(IngressServiceBackend {
                                        name: "svc".into(),
                                        port: Some(ServiceBackendPort {
                                            number: Some(80),
                                            name: None,
                                        }),
                                    }),
                                },
                            }],
                        }),
                    }],
                    ..Default::default()
                }),
            }
        };

        snap.ingresses.insert(
            ResourceKey::new("app", "a-large"),
            make_ing("a-large", "photos.example.com", Some("512m"), Some("5m")),
        );
        snap.ingresses.insert(
            ResourceKey::new("app", "b-zero"),
            make_ing("b-zero", "zero.example.com", Some("0"), Some("0s")),
        );
        snap.ingresses.insert(
            ResourceKey::new("app", "c-bad"),
            make_ing(
                "c-bad",
                "bad.example.com",
                Some("not-a-size"),
                Some("1000y"),
            ),
        );

        let mut ctrl = KubeControllerConfig {
            mode: KubeMode::Ingress,
            ..Default::default()
        };
        ctrl.server.timeout = Duration::from_secs(60);
        ctrl.server.connect_timeout = Some(Duration::from_secs(5));
        ctrl.server.max_body_bytes = 10 * 1024 * 1024;
        ctrl.server.idle_timeout = Duration::from_secs(3600);
        ctrl.server.write_timeout = Duration::from_secs(120);

        let out = translate_snapshot(&snap, &ctrl);
        assert_eq!(out.config.server.timeout, Duration::from_secs(60));
        assert_eq!(
            out.config.server.connect_timeout,
            Some(Duration::from_secs(5))
        );
        assert_eq!(out.config.server.max_body_bytes, 10 * 1024 * 1024);
        assert_eq!(out.config.server.idle_timeout, Duration::from_secs(3600));
        assert_eq!(out.config.server.write_timeout, Duration::from_secs(120));

        assert_eq!(out.config.endpoints.len(), 3);
        let by_host = |h: &str| {
            out.config
                .endpoints
                .iter()
                .find(|ep| ep.hosts.iter().any(|eh| eh == h))
                .expect("endpoint must exist")
        };
        assert_eq!(
            by_host("photos.example.com").max_body_bytes,
            Some(512 * 1024 * 1024)
        );
        assert_eq!(
            by_host("photos.example.com").timeout,
            Some(Duration::from_secs(300))
        );
        assert_eq!(by_host("zero.example.com").max_body_bytes, None);
        assert_eq!(by_host("zero.example.com").timeout, None);
        assert_eq!(by_host("bad.example.com").max_body_bytes, None);
        assert_eq!(by_host("bad.example.com").timeout, None);

        // Must compile cleanly into a valid GatewayState (invalid annotations must never fail reload)
        let state = crate::proxy::l7::GatewayState::from_config(&out.config)
            .expect("translated config must compile");
        assert_eq!(state.config.endpoints.len(), 3);

        #[cfg(target_pointer_width = "64")]
        {
            let mut snap64 = KubeSnapshot {
                services: snap.services,
                endpoint_slices: snap.endpoint_slices,
                ..Default::default()
            };
            snap64.ingresses.insert(
                ResourceKey::new("app", "huge"),
                make_ing("huge", "huge.example.com", Some("10g"), None),
            );
            let out64 = translate_snapshot(&snap64, &ctrl);
            assert_eq!(
                out64.config.endpoints[0].max_body_bytes,
                Some(10 * 1024 * 1024 * 1024)
            );
        }
    }

    #[test]
    fn gateway_api_replace_prefix_multivalue_set_cookie_duplicate_filters_and_detached_cleanup() {
        let mut snap = KubeSnapshot::default();
        snap.gateway_classes.insert(
            ResourceKey::new("", "axle"),
            GatewayClass {
                metadata: ObjectMeta {
                    name: Some("axle".into()),
                    ..Default::default()
                },
                spec: GatewayClassSpec {
                    controller_name: "axle.io/gateway-controller".into(),
                },
            },
        );
        snap.gateways.insert(
            ResourceKey::new("app", "gw"),
            Gateway {
                metadata: ObjectMeta {
                    name: Some("gw".into()),
                    namespace: Some("app".into()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewaySpec {
                    gateway_class_name: "axle".into(),
                    listeners: vec![GatewayListener {
                        name: "http".into(),
                        hostname: None,
                        port: 80,
                        protocol: "HTTP".into(),
                        tls: None,
                        allowed_routes: None,
                    }],
                },
            },
        );
        snap.services.insert(
            ResourceKey::new("app", "backend"),
            Service {
                metadata: ObjectMeta {
                    name: Some("backend".into()),
                    namespace: Some("app".into()),
                    ..Default::default()
                },
                spec: Some(ServiceSpec {
                    cluster_ip: Some("10.96.0.10".into()),
                    service_type: None,
                    ports: vec![ServicePort {
                        name: Some("http".into()),
                        port: 8080,
                        target_port: None,
                        protocol: Some("TCP".into()),
                        app_protocol: None,
                    }],
                }),
            },
        );

        // Route 1: ReplacePrefixMatch `/` -> `/v2` and `/v1` -> `/v2/`, plus two Set-Cookie `add` entries
        let route_ok: HttpRoute = serde_json::from_value(serde_json::json!({
            "metadata": { "name": "ok-route", "namespace": "app", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "gw" }],
                "hostnames": ["app.example.com"],
                "rules": [
                    {
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
                        "filters": [
                            { "type": "URLRewrite", "urlRewrite": { "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/v2" } } },
                            { "type": "ResponseHeaderModifier", "responseHeaderModifier": { "add": [
                                { "name": "Set-Cookie", "value": "a=1; Path=/" },
                                { "name": "Set-Cookie", "value": "b=2; Path=/" }
                            ] } }
                        ],
                        "backendRefs": [{ "name": "backend", "port": 8080 }]
                    },
                    {
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/v1" } }],
                        "filters": [
                            { "type": "URLRewrite", "urlRewrite": { "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/v2/" } } }
                        ],
                        "backendRefs": [{ "name": "backend", "port": 8080 }]
                    }
                ]
            }
        }))
        .unwrap();
        snap.http_routes
            .insert(ResourceKey::new("app", "ok-route"), route_ok);

        // Route 2: Duplicate ResponseHeaderModifier filters -> must reject as IncompatibleFilters
        let route_dup: HttpRoute = serde_json::from_value(serde_json::json!({
            "metadata": { "name": "dup-filter", "namespace": "app", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "gw" }],
                "hostnames": ["dup.example.com"],
                "rules": [{
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
                    "filters": [
                        { "type": "ResponseHeaderModifier", "responseHeaderModifier": { "set": [{ "name": "X-A", "value": "1" }] } },
                        { "type": "ResponseHeaderModifier", "responseHeaderModifier": { "set": [{ "name": "X-B", "value": "2" }] } }
                    ],
                    "backendRefs": [{ "name": "backend", "port": 8080 }]
                }]
            }
        }))
        .unwrap();
        snap.http_routes
            .insert(ResourceKey::new("app", "dup-filter"), route_dup);

        // Route 3: Detached HTTPRoute (no longer references our Gateway, but has stale axle parent status)
        let route_detached: HttpRoute = serde_json::from_value(serde_json::json!({
            "metadata": { "name": "detached-route", "namespace": "app", "generation": 2 },
            "spec": {
                "parentRefs": [{ "name": "other-gw" }],
                "rules": []
            },
            "status": {
                "parents": [
                    { "controllerName": "axle.io/gateway-controller", "parentRef": { "name": "gw" }, "conditions": [] },
                    { "controllerName": "other.io/controller", "parentRef": { "name": "other-gw" }, "conditions": [] }
                ]
            }
        }))
        .unwrap();
        snap.http_routes
            .insert(ResourceKey::new("app", "detached-route"), route_detached);

        let ctrl = KubeControllerConfig {
            mode: KubeMode::Gateway,
            ..Default::default()
        };
        let out = translate_snapshot(&snap, &ctrl);

        // 1. ReplacePrefixMatch & distinct Set-Cookie headers
        let root_ep = out
            .config
            .endpoints
            .iter()
            .find(|e| e.hosts == ["app.example.com"] && e.path == "/")
            .expect("root endpoint");
        assert_eq!(
            root_ep.backends[0].replace_prefix,
            Some(("/".to_string(), "/v2".to_string()))
        );
        assert_eq!(
            root_ep.extra_response_headers,
            vec![
                ("set-cookie".to_string(), "a=1; Path=/".to_string()),
                ("set-cookie".to_string(), "b=2; Path=/".to_string()),
            ]
        );
        let v1_ep = out
            .config
            .endpoints
            .iter()
            .find(|e| e.hosts == ["app.example.com"] && e.path == "/v1")
            .expect("v1 endpoint");
        assert_eq!(
            v1_ep.backends[0].replace_prefix,
            Some(("/v1".to_string(), "/v2/".to_string()))
        );

        // Compile and verify rendered upstream URLs & multiple Set-Cookie headers
        let state = crate::proxy::l7::GatewayState::from_config(&out.config).unwrap();
        let compiled_root = state
            .config
            .endpoints
            .iter()
            .find(|e| e.path == "/")
            .unwrap();
        let mut resp_hdrs = http::HeaderMap::new();
        compiled_root.apply_response_headers(&mut resp_hdrs);
        let cookies: Vec<&str> = resp_hdrs
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);

        // 2. Duplicate filter route must be rejected with IncompatibleFilters and install no endpoints
        assert!(!out
            .config
            .endpoints
            .iter()
            .any(|e| e.hosts.iter().any(|h| h == "dup.example.com")));
        let dup_patch = out
            .status_patches
            .iter()
            .find(|p| p.status_path.contains("/dup-filter/status"))
            .expect("status patch for dup-filter");
        assert_eq!(
            dup_patch.body["status"]["parents"][0]["conditions"][0]["reason"],
            "IncompatibleFilters"
        );

        // 3. Detached route must emit a status patch stripping Axle's stale parent while preserving other controller
        let detached_patch = out
            .status_patches
            .iter()
            .find(|p| p.status_path.contains("/detached-route/status"))
            .expect("status patch clearing stale parent on detached-route");
        let parents = detached_patch.body["status"]["parents"].as_array().unwrap();
        assert_eq!(parents.len(), 1);
        assert_eq!(parents[0]["controllerName"], "other.io/controller");
    }
}
