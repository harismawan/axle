use super::endpoints::{
    resolve_service_endpoints, BackendResolveErr, ResolvedServiceEndpoints, ServiceEndpointQuery,
};
use super::filters::{
    parse_grpc_route_filters, parse_header_matches, parse_http_route_filters,
    parse_query_param_matches, ParsedRouteFilters,
};
use super::gateway::{
    attach_route_to_gateways, commit_route_and_emit_status, emit_detached_route_status_cleanup,
    GatewayTranslateState, RouteCommitOutcome, RouteIdentity,
};
use super::*;

/// Metadata distinguishing `HTTPRoute` vs `GRPCRoute` for shared Gateway API lifecycle helpers.
pub(super) struct RouteKindMeta {
    pub(super) kind: &'static str,
    pub(super) plural: &'static str,
    pub(super) accepted_msg: &'static str,
    pub(super) rejected_msg: &'static str,
    pub(super) invalid_rules_msg: &'static str,
}

pub(super) const HTTP_ROUTE_META: RouteKindMeta = RouteKindMeta {
    kind: "HTTPRoute",
    plural: "httproutes",
    accepted_msg: "Route accepted by Axle",
    rejected_msg: "Route did not attach to listener",
    invalid_rules_msg:
        "One or more HTTPRoute rules contain unsupported or invalid matchers/filters",
};

pub(super) const GRPC_ROUTE_META: RouteKindMeta = RouteKindMeta {
    kind: "GRPCRoute",
    plural: "grpcroutes",
    accepted_msg: "GRPCRoute accepted by Axle",
    rejected_msg: "GRPCRoute did not attach to listener",
    invalid_rules_msg:
        "One or more GRPCRoute rules contain unsupported or invalid matchers/filters",
};

struct RouteRuleAccumulator {
    all_refs_resolved: bool,
    ref_error_reason: &'static str,
    rule_validation_error: Option<&'static str>,
    staged_endpoints: Vec<EndpointConfig>,
}

impl RouteRuleAccumulator {
    fn new() -> Self {
        Self {
            all_refs_resolved: true,
            ref_error_reason: "ResolvedRefs",
            rule_validation_error: None,
            staged_endpoints: Vec::new(),
        }
    }
}

/// Shared Gateway API route translation lifecycle for both `HTTPRoute` and `GRPCRoute`:
/// attaches to owned Gateway listeners, emits detached status cleanup when unattached,
/// invokes `stage_rules` to populate `RouteRuleAccumulator`, and atomically commits routes + status.
fn translate_gateway_route_lifecycle<F>(
    ctx: &TranslatorCtx<'_>,
    gw_state: &mut GatewayTranslateState<'_>,
    acc: &mut TranslatorAcc,
    route: &RouteIdentity<'_>,
    parent_refs: &[ParentReference],
    hostnames: &[String],
    stage_rules: F,
) where
    F: FnOnce(&[(ListenerProtocol, Vec<String>)], &mut RouteRuleAccumulator),
{
    let attachment = attach_route_to_gateways(
        route.meta,
        route.ns,
        route.generation,
        parent_refs,
        hostnames,
        gw_state,
        &ctx.ctrl.controller_name,
    );
    if !attachment.matched_any_owned_parent {
        emit_detached_route_status_cleanup(
            route.meta,
            route.ns,
            route.name,
            route.existing_parents,
            &ctx.ctrl.controller_name,
            &mut acc.status_patches,
        );
        return;
    }

    let mut rule_acc = RouteRuleAccumulator::new();
    if !attachment.protocol_scopes.is_empty() {
        stage_rules(&attachment.protocol_scopes, &mut rule_acc);
    }

    commit_route_and_emit_status(
        ctx,
        gw_state,
        acc,
        route,
        RouteCommitOutcome {
            attachment,
            rule_validation_error: rule_acc.rule_validation_error,
            all_refs_resolved: rule_acc.all_refs_resolved,
            ref_error_reason: rule_acc.ref_error_reason,
            staged_endpoints: rule_acc.staged_endpoints,
        },
    );
}

pub(super) fn translate_http_routes(
    ctx: &TranslatorCtx<'_>,
    gw_state: &mut GatewayTranslateState<'_>,
    acc: &mut TranslatorAcc,
) {
    let mut routes: Vec<&HttpRoute> = ctx
        .snapshot
        .http_routes
        .values()
        .map(Arc::as_ref)
        .filter(|r| match &ctx.ctrl.namespace {
            Some(ns_filter) => r.metadata.namespace.as_deref() == Some(ns_filter.as_str()),
            None => true,
        })
        .collect();
    routes.sort_by(|a, b| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));

    for route in routes {
        let route_ns = route.metadata.namespace.as_deref().unwrap_or("default");
        let route_name = route.metadata.name.as_deref().unwrap_or("");
        let identity = RouteIdentity {
            meta: &HTTP_ROUTE_META,
            ns: route_ns,
            name: route_name,
            generation: route.metadata.generation.unwrap_or(1),
            existing_parents: route.status.as_ref().map(|s| s.parents.as_slice()),
        };

        translate_gateway_route_lifecycle(
            ctx,
            gw_state,
            acc,
            &identity,
            &route.spec.parent_refs,
            &route.spec.hostnames,
            |protocol_scopes, rule_acc| {
                for rule in &route.spec.rules {
                    if rule.backend_refs.iter().any(|b| !b.filters.is_empty()) {
                        warn!(
                            httproute = %format!("{route_ns}/{route_name}"),
                            "rejecting HTTPRoute rule with unsupported backendRef filters (fail-closed)"
                        );
                        rule_acc
                            .rule_validation_error
                            .get_or_insert("UnsupportedValue");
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
                            rule_acc.rule_validation_error.get_or_insert(reason);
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
                            ctx,
                            &RuleBackendSpec {
                                route_kind: "HTTPRoute",
                                route_ns,
                                backend_refs: &rule.backend_refs,
                                backend_timeout,
                                parsed_filters: &parsed_filters,
                                force_grpc: false,
                            },
                            rule_acc,
                        )
                    else {
                        continue;
                    };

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
                                rule_acc.rule_validation_error.get_or_insert(reason);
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
                                rule_acc.rule_validation_error.get_or_insert(reason);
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
                            rule_acc
                                .rule_validation_error
                                .get_or_insert("UnsupportedValue");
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
                                rule_acc
                                    .rule_validation_error
                                    .get_or_insert("UnsupportedValue");
                                continue;
                            }
                        };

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
                            rule_acc
                                .rule_validation_error
                                .get_or_insert("IncompatibleFilters");
                            continue;
                        }
                        if parsed_filters.rewrite_replace_prefix.is_some()
                            && path_type != PathType::Prefix
                        {
                            warn!(
                                httproute = %format!("{route_ns}/{route_name}"),
                                "rejecting URLRewrite ReplacePrefixMatch on Exact path match"
                            );
                            rule_acc
                                .rule_validation_error
                                .get_or_insert("IncompatibleFilters");
                            continue;
                        }

                        let method = match m.method.as_deref().filter(|s| !s.is_empty()) {
                            Some(meth) => {
                                let up = meth.to_uppercase();
                                if Method::from_bytes(up.as_bytes()).is_ok() {
                                    up
                                } else {
                                    rule_acc
                                        .rule_validation_error
                                        .get_or_insert("UnsupportedValue");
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

                        for (proto, effective_hosts) in protocol_scopes {
                            rule_acc.staged_endpoints.push(EndpointConfig {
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
            },
        );
    }
}

pub(super) fn translate_grpc_routes(
    ctx: &TranslatorCtx<'_>,
    gw_state: &mut GatewayTranslateState<'_>,
    acc: &mut TranslatorAcc,
) {
    let mut sorted_grpc_routes: Vec<&GrpcRoute> = ctx
        .snapshot
        .grpc_routes
        .values()
        .map(Arc::as_ref)
        .filter(|r| match &ctx.ctrl.namespace {
            Some(ns) => r.metadata.namespace.as_deref() == Some(ns.as_str()),
            None => true,
        })
        .collect();
    sorted_grpc_routes.sort_by(|a, b| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));

    for route in sorted_grpc_routes {
        let route_ns = route.metadata.namespace.as_deref().unwrap_or("default");
        let route_name = route.metadata.name.as_deref().unwrap_or("");
        let identity = RouteIdentity {
            meta: &GRPC_ROUTE_META,
            ns: route_ns,
            name: route_name,
            generation: route.metadata.generation.unwrap_or(1),
            existing_parents: route.status.as_ref().map(|s| s.parents.as_slice()),
        };

        translate_gateway_route_lifecycle(
            ctx,
            gw_state,
            acc,
            &identity,
            &route.spec.parent_refs,
            &route.spec.hostnames,
            |protocol_scopes, rule_acc| {
                for rule in &route.spec.rules {
                    if rule.backend_refs.iter().any(|b| !b.filters.is_empty()) {
                        warn!(
                            grpcroute = %format!("{route_ns}/{route_name}"),
                            "rejecting GRPCRoute rule with unsupported backendRef filters (fail-closed)"
                        );
                        rule_acc
                            .rule_validation_error
                            .get_or_insert("UnsupportedValue");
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
                            rule_acc.rule_validation_error.get_or_insert(reason);
                            continue;
                        }
                    };

                    let Some((resolved_backend, static_status, resolved_mirror)) =
                        resolve_rule_backends_and_mirror(
                            ctx,
                            &RuleBackendSpec {
                                route_kind: "GRPCRoute",
                                route_ns,
                                backend_refs: &rule.backend_refs,
                                backend_timeout: None,
                                parsed_filters: &parsed_filters,
                                force_grpc: true,
                            },
                            rule_acc,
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
                                rule_acc.rule_validation_error.get_or_insert(reason);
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
                                    rule_acc
                                        .rule_validation_error
                                        .get_or_insert("UnsupportedValue");
                                    continue;
                                }
                                let svc = mm.service.as_deref().filter(|s| !s.is_empty());
                                let meth = mm.method.as_deref().filter(|s| !s.is_empty());
                                match (svc, meth) {
                                    (Some(s), Some(me)) => {
                                        if !is_valid_grpc_identifier(s)
                                            || !is_valid_grpc_identifier(me)
                                        {
                                            rule_acc
                                                .rule_validation_error
                                                .get_or_insert("UnsupportedValue");
                                            continue;
                                        }
                                        (PathType::Exact, format!("/{s}/{me}"))
                                    }
                                    (Some(s), None) => {
                                        if !is_valid_grpc_identifier(s) {
                                            rule_acc
                                                .rule_validation_error
                                                .get_or_insert("UnsupportedValue");
                                            continue;
                                        }
                                        (PathType::Prefix, format!("/{s}"))
                                    }
                                    (None, None) => (PathType::Prefix, "/".to_string()),
                                    (None, Some(_)) => {
                                        rule_acc
                                            .rule_validation_error
                                            .get_or_insert("UnsupportedValue");
                                        continue;
                                    }
                                }
                            }
                        };

                        for (proto, effective_hosts) in protocol_scopes {
                            rule_acc.staged_endpoints.push(EndpointConfig {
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
            },
        );
    }
}

struct RuleBackendSpec<'a> {
    route_kind: &'a str,
    route_ns: &'a str,
    backend_refs: &'a [crate::k8s::types::HttpBackendRef],
    backend_timeout: Option<Duration>,
    parsed_filters: &'a ParsedRouteFilters,
    force_grpc: bool,
}

fn resolve_rule_backends_and_mirror(
    ctx: &TranslatorCtx<'_>,
    spec: &RuleBackendSpec<'_>,
    rule_acc: &mut RouteRuleAccumulator,
) -> Option<(Option<BackendConfig>, Option<u16>, Option<MirrorConfig>)> {
    let (resolved_backend, static_status) = if spec.parsed_filters.redirect.is_some() {
        (None, None)
    } else {
        match resolve_route_backend(ctx, spec) {
            Ok((b, warn_reason)) => {
                if let Some(r) = warn_reason {
                    super::gateway::record_ref_error(
                        &mut rule_acc.all_refs_resolved,
                        &mut rule_acc.ref_error_reason,
                        r,
                    );
                }
                (Some(b), None)
            }
            Err(BackendResolveErr::AllZeroWeight) => (None, Some(500)),
            Err(BackendResolveErr::NoReadyEndpoints) => (None, Some(503)),
            Err(BackendResolveErr::MixedProtocols) => {
                rule_acc
                    .rule_validation_error
                    .get_or_insert("UnsupportedValue");
                return None;
            }
            Err(BackendResolveErr::StatusReason(reason)) => {
                super::gateway::record_ref_error(
                    &mut rule_acc.all_refs_resolved,
                    &mut rule_acc.ref_error_reason,
                    reason,
                );
                (None, Some(500))
            }
        }
    };

    // Always evaluate mirror backendRef for ResolvedRefs status even if primary is 503.
    let resolved_mirror = match &spec.parsed_filters.mirror {
        Some((m_filter, pct)) => match resolve_mirror_filter(ctx, spec, m_filter, *pct) {
            Ok(mc) if static_status.is_none() => Some(mc),
            Ok(_)
            | Err(BackendResolveErr::NoReadyEndpoints)
            | Err(BackendResolveErr::AllZeroWeight) => None,
            Err(BackendResolveErr::MixedProtocols) => {
                rule_acc
                    .rule_validation_error
                    .get_or_insert("UnsupportedValue");
                None
            }
            Err(BackendResolveErr::StatusReason(reason)) => {
                super::gateway::record_ref_error(
                    &mut rule_acc.all_refs_resolved,
                    &mut rule_acc.ref_error_reason,
                    reason,
                );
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

pub(super) struct RouteKeySpec<'a> {
    pub(super) proto: Option<ListenerProtocol>,
    pub(super) method: &'a str,
    pub(super) path_type: PathType,
    pub(super) raw_path: &'a str,
    pub(super) match_headers: &'a [HeaderMatch],
    pub(super) match_query_params: &'a [QueryParamMatch],
}

pub(super) fn claim_route_keys(
    seen: &mut HashSet<RouteConflictKey>,
    hosts: &mut Vec<String>,
    spec: &RouteKeySpec<'_>,
) -> bool {
    let RouteKeySpec {
        proto,
        method,
        path_type,
        raw_path,
        match_headers,
        match_query_params,
    } = *spec;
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

struct ServiceBackendRef<'a> {
    group: Option<&'a str>,
    kind: Option<&'a str>,
    namespace: Option<&'a str>,
    name: &'a str,
    port: Option<u16>,
}

fn resolve_gateway_service_ref(
    ctx: &TranslatorCtx<'_>,
    route_kind: &str,
    route_ns: &str,
    bref: ServiceBackendRef<'_>,
) -> Result<ResolvedServiceEndpoints, BackendResolveErr> {
    let group = bref.group.unwrap_or("");
    let kind = bref.kind.filter(|s| !s.is_empty()).unwrap_or("Service");
    if !is_core_group(group) || kind != "Service" {
        return Err(BackendResolveErr::StatusReason("InvalidKind"));
    }
    let target_ns = bref.namespace.filter(|s| !s.is_empty()).unwrap_or(route_ns);
    if !is_ref_permitted(
        ctx.snapshot,
        RefFrom {
            group: "gateway.networking.k8s.io",
            kind: route_kind,
            namespace: route_ns,
        },
        RefTo {
            group: "",
            kind: "Service",
            namespace: target_ns,
            name: bref.name,
        },
    ) {
        return Err(BackendResolveErr::StatusReason("RefNotPermitted"));
    }
    resolve_service_endpoints(
        ctx,
        &ServiceEndpointQuery {
            ns: target_ns,
            svc_name: bref.name,
            port_num: bref.port.map(i32::from),
            port_name: None,
            protocol_override: None,
        },
    )
}

fn resolve_mirror_filter(
    ctx: &TranslatorCtx<'_>,
    spec: &RuleBackendSpec<'_>,
    mirror_filter: &HttpRequestMirrorFilter,
    percentage: f64,
) -> Result<MirrorConfig, BackendResolveErr> {
    let bref = &mirror_filter.backend_ref;
    let resolved = resolve_gateway_service_ref(
        ctx,
        spec.route_kind,
        spec.route_ns,
        ServiceBackendRef {
            group: bref.group.as_deref(),
            kind: bref.kind.as_deref(),
            namespace: bref.namespace.as_deref(),
            name: &bref.name,
            port: bref.port,
        },
    )?;
    let (host_header, preserve_host) = match &spec.parsed_filters.rewrite_hostname {
        Some(hh) => (Some(hh.clone()), false),
        None => (None, true),
    };
    Ok(MirrorConfig {
        backend: BackendConfig {
            hosts: resolved.urls.into_iter().map(HostEntry::Url).collect(),
            timeout: spec.backend_timeout,
            http2_only: spec.force_grpc || resolved.http2_only,
            host_header,
            preserve_host,
            ..Default::default()
        },
        percentage,
        max_body_size: None,
    })
}

fn resolve_route_backend(
    ctx: &TranslatorCtx<'_>,
    spec: &RuleBackendSpec<'_>,
) -> Result<(BackendConfig, Option<&'static str>), BackendResolveErr> {
    if spec.backend_refs.is_empty() {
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

    for bref in spec.backend_refs {
        let weight = bref.weight.unwrap_or(1);
        match resolve_gateway_service_ref(
            ctx,
            spec.route_kind,
            spec.route_ns,
            ServiceBackendRef {
                group: bref.group.as_deref(),
                kind: bref.kind.as_deref(),
                namespace: bref.namespace.as_deref(),
                name: &bref.name,
                port: bref.port,
            },
        ) {
            Ok(resolved) => {
                if weight > 0 {
                    per_svc.push((
                        resolved.urls,
                        weight,
                        spec.force_grpc || resolved.http2_only,
                    ));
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

    let all_http2 = per_svc.iter().all(|(_, _, h2)| *h2);
    let any_http2 = per_svc.iter().any(|(_, _, h2)| *h2);
    if any_http2 && !all_http2 {
        return Err(BackendResolveErr::MixedProtocols);
    }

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

    let (host_header, preserve_host) = match &spec.parsed_filters.rewrite_hostname {
        Some(hh) => (Some(hh.clone()), false),
        None => (None, true),
    };

    Ok((
        BackendConfig {
            hosts: hosts.into(),
            timeout: spec.backend_timeout,
            http2_only: all_http2,
            host_header,
            preserve_host,
            ..Default::default()
        },
        ref_err,
    ))
}
