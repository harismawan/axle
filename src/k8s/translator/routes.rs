use super::endpoints::{
    resolve_service_endpoints, BackendResolveErr, ResolvedServiceEndpoints, ServiceEndpointQuery,
};
use super::filters::{
    parse_grpc_route_filters, parse_header_matches, parse_http_route_filters,
    parse_query_param_matches, ParsedRouteFilters,
};
use super::gateway::{
    emit_detached_route_status_cleanup, GatewayTranslateState, ListenerNames, ParentCandidate,
    RouteIdentity,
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

pub(super) struct RouteRuleAccumulator {
    pub(super) all_refs_resolved: bool,
    pub(super) ref_error_reason: &'static str,
    pub(super) rule_validation_error: Option<&'static str>,
    /// Endpoints without hosts and protocol, which depend on the listeners of the route.
    pub(super) staged_endpoints: Vec<EndpointConfig>,
    /// What the hostnames cost for each of them.
    hosts: Cost,
    /// Counted against the limits of the namespace.
    charged: Cost,
    /// Which limit left no room.
    pub(super) exceeded: Option<&'static str>,
}

/// Status reason of a route that the limits of its namespace leave no room for.
pub(super) const ROUTE_LIMIT_EXCEEDED: &str = "RouteLimitExceeded";

impl RouteRuleAccumulator {
    fn new(hosts: Cost) -> Self {
        Self {
            all_refs_resolved: true,
            ref_error_reason: "ResolvedRefs",
            rule_validation_error: None,
            staged_endpoints: Vec::new(),
            hosts,
            charged: Cost::default(),
            exceeded: None,
        }
    }

    fn exceed(&mut self, limit: &'static str) {
        self.rule_validation_error = Some(ROUTE_LIMIT_EXCEEDED);
        self.exceeded = Some(limit);
    }

    /// Returns false if there is no room, or if the cost is beyond a limit of its own.
    fn charge(
        &mut self,
        ctx: &TranslatorCtx<'_>,
        route_ns: &str,
        cost: Result<Cost, &'static str>,
    ) -> bool {
        match cost.and_then(|cost| ctx.charge(route_ns, cost).map(|()| cost)) {
            Ok(cost) => self.charged = self.charged + cost,
            Err(limit) => self.exceed(limit),
        }
        self.exceeded.is_none()
    }

    /// Returns false if the namespace has no room, in which case the route is rejected.
    fn stage(&mut self, ctx: &TranslatorCtx<'_>, route_ns: &str, ep: EndpointConfig) -> bool {
        let hosts = self.hosts;
        let cost = settings_cost(endpoint_bytes(&ep)).map(|cost| cost + hosts);
        let fits = self.charge(ctx, route_ns, cost);
        if fits {
            self.staged_endpoints.push(ep);
        }
        fits
    }

    /// The settings that all matches of a rule share, or `None` if there is no room.
    fn share(
        &mut self,
        ctx: &TranslatorCtx<'_>,
        route_ns: &str,
        filters: &mut ParsedRouteFilters,
    ) -> Option<Option<Arc<SharedSettings>>> {
        let shared = std::mem::take(&mut filters.shared);
        let bytes = shared_bytes(&shared);
        if bytes == 0 {
            return Some(None);
        }
        let fits = self.charge(ctx, route_ns, settings_cost(bytes));
        fits.then(|| Some(Arc::new(shared)))
    }
}

/// A route with its rules checked, before it is known which hostnames it may serve.
pub(super) struct StagedRoute<'a> {
    pub(super) identity: RouteIdentity<'a>,
    pub(super) parents: Vec<ParentCandidate<'a>>,
    pub(super) rules: RouteRuleAccumulator,
}

impl StagedRoute<'_> {
    pub(super) fn is_valid(&self) -> bool {
        self.rules.rule_validation_error.is_none()
    }
}

/// Check the rules of a route once, whatever number of listeners it attaches to, and count it against
/// the limit of its namespace. Routes of other Gateways get their old status removed.
fn stage_route<'a>(
    ctx: &TranslatorCtx<'_>,
    gw_state: &GatewayTranslateState<'a>,
    names: &ListenerNames<'_>,
    acc: &mut TranslatorAcc,
    identity: RouteIdentity<'a>,
    parent_refs: &'a [ParentReference],
    stage_rules: impl FnOnce(&mut RouteRuleAccumulator),
) -> Option<StagedRoute<'a>> {
    let (parents, charged) = gw_state.candidates(ctx, names, &identity, parent_refs);
    if parents.is_empty() {
        emit_detached_route_status_cleanup(
            identity.meta,
            identity.ns,
            identity.name,
            identity.existing_parents,
            &ctx.ctrl.controller_name,
            &mut acc.status_patches,
        );
        return None;
    }
    let mut hosts: BTreeSet<(bool, Option<String>)> = BTreeSet::new();
    for parent in &parents {
        for listener in &parent.listeners {
            let is_https = listener.protocol == ListenerProtocol::Https;
            // With the hostnames that other listeners have so far, as those may still lose them.
            let used = names.hosts_for(parent.namespace(), listener, &identity);
            let all = used.into_iter().chain(listener.hosts.iter().cloned());
            hosts.extend(all.map(|host| (is_https, host)));
        }
    }

    let names = hosts.iter().flat_map(|(_, host)| host);
    let host_cost = Cost {
        routes: hosts.len(),
        bytes: names.map(|name| text_bytes(name)).sum(),
        pairs: 0,
    };
    let mut rules = RouteRuleAccumulator::new(host_cost);
    if identity.over_limit.is_some() {
        rules.rule_validation_error = Some("UnsupportedValue");
    } else if let Err(limit) = charged {
        rules.exceed(limit);
    } else if !hosts.is_empty() {
        stage_rules(&mut rules);
        if rules.staged_endpoints.is_empty() && rules.rule_validation_error.is_none() {
            rules.charge(ctx, identity.ns, Ok(host_cost));
        }
    }
    if rules.rule_validation_error.is_some() {
        rules.staged_endpoints = Vec::new();
        ctx.refund(identity.ns, rules.charged);
    }
    if let Some(limit) = rules.exceeded {
        ctx.issue(&identity.object(), limit);
    }
    Some(StagedRoute {
        identity,
        parents,
        rules,
    })
}

/// Routes in the order of their precedence, the oldest first.
fn sorted_http_routes<'a>(ctx: &TranslatorCtx<'a>) -> Vec<&'a HttpRoute> {
    let mut routes: Vec<&HttpRoute> = ctx
        .snapshot
        .http_routes
        .values()
        .map(Arc::as_ref)
        .filter(|r| in_watched_namespace(ctx, &r.metadata))
        .collect();
    routes.sort_by(|a, b| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));
    routes
}

fn sorted_grpc_routes<'a>(ctx: &TranslatorCtx<'a>) -> Vec<&'a GrpcRoute> {
    let mut routes: Vec<&GrpcRoute> = ctx
        .snapshot
        .grpc_routes
        .values()
        .map(Arc::as_ref)
        .filter(|r| in_watched_namespace(ctx, &r.metadata))
        .collect();
    routes.sort_by(|a, b| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));
    routes
}

pub(super) fn stage_http_routes<'a>(
    ctx: &TranslatorCtx<'a>,
    gw_state: &GatewayTranslateState<'a>,
    names: &ListenerNames<'_>,
    acc: &mut TranslatorAcc,
    staged: &mut Vec<StagedRoute<'a>>,
) {
    for route in sorted_http_routes(ctx) {
        let identity = RouteIdentity::new(
            &HTTP_ROUTE_META,
            &route.metadata,
            route.status.as_ref(),
            &route.spec.hostnames,
        );
        let (route_ns, object) = (identity.ns, identity.object());

        staged.extend(stage_route(
            ctx,
            gw_state,
            names,
            acc,
            identity,
            &route.spec.parent_refs,
            |rule_acc| {
                for rule in &route.spec.rules {
                    if rule.backend_refs.iter().any(|b| !b.filters.is_empty()) {
                        ctx.issue(&object, "backendRef filters are not supported");
                        rule_acc
                            .rule_validation_error
                            .get_or_insert("UnsupportedValue");
                        continue;
                    }
                    let mut parsed_filters = match parse_http_route_filters(&rule.filters) {
                        Ok(f) => f,
                        Err(reason) => {
                            ctx.issue(&object, format!("unsupported filter: {reason}"));
                            rule_acc.rule_validation_error.get_or_insert(reason);
                            continue;
                        }
                    };

                    let ep_timeout = parse_kube_timeout_value(
                        ctx,
                        &object,
                        rule.timeouts.as_ref().and_then(|t| t.request.as_deref()),
                        "timeouts.request",
                    );
                    let backend_timeout = parse_kube_timeout_value(
                        ctx,
                        &object,
                        rule.timeouts
                            .as_ref()
                            .and_then(|t| t.backend_request.as_deref()),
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
                        // Nothing else of a route is used that is beyond a limit.
                        if rule_acc.exceeded.is_some() {
                            return;
                        }
                        continue;
                    };

                    let Some(shared) = rule_acc.share(ctx, route_ns, &mut parsed_filters) else {
                        return;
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
                                ctx.issue(&object, format!("unsupported header match: {reason}"));
                                rule_acc.rule_validation_error.get_or_insert(reason);
                                continue;
                            }
                        };
                        let match_query_params = match parse_query_param_matches(&m.query_params) {
                            Ok(q) => q,
                            Err(reason) => {
                                ctx.issue(
                                    &object,
                                    format!("unsupported query parameter match: {reason}"),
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
                        if let Some(reason) = kube_path_error(raw_path) {
                            ctx.issue(&object, reason);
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
                                ctx.issue(
                                    &object,
                                    format!("unsupported path match type {other:?}"),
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
                            ctx.issue(
                                &object,
                                "RequestRedirect with replacePrefixMatch needs a PathPrefix match",
                            );
                            rule_acc
                                .rule_validation_error
                                .get_or_insert("IncompatibleFilters");
                            continue;
                        }
                        if parsed_filters.rewrite_replace_prefix.is_some()
                            && path_type != PathType::Prefix
                        {
                            ctx.issue(
                                &object,
                                "URLRewrite with replacePrefixMatch needs a PathPrefix match",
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

                        let endpoint = EndpointConfig {
                            path: raw_path.to_string(),
                            path_type,
                            method: method.clone(),
                            match_headers: match_headers.clone(),
                            match_query_params: match_query_params.clone(),
                            timeout: ep_timeout,
                            output_encoding: OutputEncoding::NoOp,
                            input_headers: Some(vec!["*".to_string()]),
                            input_query_strings: Some(vec!["*".to_string()]),
                            shared: shared.clone(),
                            redirect: parsed_filters.redirect.clone(),
                            static_status,
                            mirror: mirror_opt.clone(),
                            backends: backend_opt.clone().into_iter().collect(),
                            ..Default::default()
                        };
                        if !rule_acc.stage(ctx, route_ns, endpoint) {
                            return;
                        }
                    }
                }
            },
        ));
    }
}

pub(super) fn stage_grpc_routes<'a>(
    ctx: &TranslatorCtx<'a>,
    gw_state: &GatewayTranslateState<'a>,
    names: &ListenerNames<'_>,
    acc: &mut TranslatorAcc,
    staged: &mut Vec<StagedRoute<'a>>,
) {
    for route in sorted_grpc_routes(ctx) {
        let identity = RouteIdentity::new(
            &GRPC_ROUTE_META,
            &route.metadata,
            route.status.as_ref(),
            &route.spec.hostnames,
        );
        let (route_ns, object) = (identity.ns, identity.object());

        staged.extend(stage_route(
            ctx,
            gw_state,
            names,
            acc,
            identity,
            &route.spec.parent_refs,
            |rule_acc| {
                for rule in &route.spec.rules {
                    if rule.backend_refs.iter().any(|b| !b.filters.is_empty()) {
                        ctx.issue(&object, "backendRef filters are not supported");
                        rule_acc
                            .rule_validation_error
                            .get_or_insert("UnsupportedValue");
                        continue;
                    }
                    let mut parsed_filters = match parse_grpc_route_filters(&rule.filters) {
                        Ok(f) => f,
                        Err(reason) => {
                            ctx.issue(&object, format!("unsupported filter: {reason}"));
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
                        // Nothing else of a route is used that is beyond a limit.
                        if rule_acc.exceeded.is_some() {
                            return;
                        }
                        continue;
                    };

                    let Some(shared) = rule_acc.share(ctx, route_ns, &mut parsed_filters) else {
                        return;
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
                                ctx.issue(&object, format!("unsupported header match: {reason}"));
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
                                    ctx.issue(
                                        &object,
                                        format!("unsupported method match type {mt:?}"),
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

                        let endpoint = EndpointConfig {
                            path: grpc_path.clone(),
                            path_type,
                            method: "POST".to_string(),
                            match_headers: match_headers.clone(),
                            output_encoding: OutputEncoding::NoOp,
                            input_headers: Some(vec!["*".to_string()]),
                            input_query_strings: Some(vec!["*".to_string()]),
                            shared: shared.clone(),
                            static_status,
                            mirror: resolved_mirror.clone(),
                            backends: resolved_backend.clone().into_iter().collect(),
                            ..Default::default()
                        };
                        if !rule_acc.stage(ctx, route_ns, endpoint) {
                            return;
                        }
                    }
                }
            },
        ));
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
        match resolve_route_backend(ctx, spec, rule_acc) {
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
            Err(BackendResolveErr::OverLimit(limit)) => {
                rule_acc.exceed(limit);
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
            Err(BackendResolveErr::OverLimit(limit)) => {
                rule_acc.exceed(limit);
                return None;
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

/// One match of a route, or path of an Ingress, with the hosts and protocols it may serve.
pub(super) struct StagedMatch<'a> {
    pub(super) age: MetaKey<'a>,
    pub(super) object: Rc<str>,
    /// From `spec.defaultBackend`, which nobody expects to be used if there is a path `/`.
    pub(super) is_default: bool,
    pub(super) endpoint: EndpointConfig,
}

/// Of matches for the same requests keep the oldest, whatever kind of object it is from. Each host and
/// protocol is looked at for itself, so that a conflict on one of them does not affect the others.
pub(super) fn select_matches(
    ctx: &TranslatorCtx<'_>,
    mut matches: Vec<StagedMatch<'_>>,
) -> Vec<EndpointConfig> {
    matches.sort_by_key(|m| m.age);
    let mut seen: HashSet<RouteConflictKey> = HashSet::new();
    let mut selected = Vec::with_capacity(matches.len());
    for staged in matches {
        let ep = staged.endpoint;
        let is_prefix = ep.path_type == PathType::Prefix;
        let path = match is_prefix {
            true => normalize_k8s_prefix(&ep.path),
            false => ep.path.clone(),
        };
        let mut match_headers: Vec<(String, String)> = ep
            .match_headers
            .iter()
            .map(|h| (h.name.to_ascii_lowercase(), h.value.clone()))
            .collect();
        match_headers.sort();
        let mut match_query_params: Vec<(String, String)> = ep
            .match_query_params
            .iter()
            .map(|q| (q.name.clone(), q.value.clone()))
            .collect();
        match_query_params.sort();

        let mut hosts: Vec<Option<&String>> = ep.hosts.iter().map(Some).collect();
        if hosts.is_empty() {
            hosts.push(None);
        }
        let mut free = Vec::new();
        for protocol in canonical_route_protocols(ep.listener_protocol) {
            let is_free = |host: &Option<&String>| {
                seen.insert(RouteConflictKey {
                    host: host.cloned(),
                    protocol: *protocol,
                    method: ep.method.clone(),
                    is_prefix,
                    path: path.clone(),
                    match_headers: match_headers.clone(),
                    match_query_params: match_query_params.clone(),
                })
            };
            let used: Vec<Option<&String>> = hosts.iter().copied().filter(is_free).collect();
            free.push((Some(*protocol), used));
        }
        if !staged.is_default && free.iter().any(|(_, used)| used.len() < hosts.len()) {
            let reason = format!(
                "path {} is already served by another match or an older object",
                ep.path
            );
            ctx.issue(&staged.object, reason);
        }
        if free.windows(2).all(|pair| pair[0].1 == pair[1].1) {
            free.truncate(1);
            free[0].0 = ep.listener_protocol;
        }
        for (listener_protocol, used) in free.iter().filter(|(_, used)| !used.is_empty()) {
            selected.push(EndpointConfig {
                hosts: used.iter().copied().flatten().cloned().collect(),
                listener_protocol: *listener_protocol,
                ..ep.clone()
            });
        }
    }
    selected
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
        route_ns,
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
            hosts: resolved.hosts,
            timeout: spec.backend_timeout,
            http2_only: spec.force_grpc || resolved.http2_only,
            host_header,
            preserve_host,
            keeps_little: true,
            ..Default::default()
        },
        percentage,
        max_body_size: None,
    })
}

fn resolve_route_backend(
    ctx: &TranslatorCtx<'_>,
    spec: &RuleBackendSpec<'_>,
    rule_acc: &mut RouteRuleAccumulator,
) -> Result<(BackendConfig, Option<&'static str>), BackendResolveErr> {
    if spec.backend_refs.is_empty() {
        return Err(BackendResolveErr::StatusReason("BackendNotFound"));
    }

    let mut per_svc: Vec<(ResolvedServiceEndpoints, u32)> = Vec::new();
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
                    per_svc.push((resolved, weight));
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
            Err(err @ (BackendResolveErr::MixedProtocols | BackendResolveErr::OverLimit(_))) => {
                return Err(err);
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

    let is_http2 =
        |(service, _): &(ResolvedServiceEndpoints, u32)| spec.force_grpc || service.http2_only;
    let all_http2 = per_svc.iter().all(is_http2);
    let any_http2 = per_svc.iter().any(is_http2);
    if any_http2 && !all_http2 {
        return Err(BackendResolveErr::MixedProtocols);
    }

    let hosts = match per_svc.as_slice() {
        [(service, _)] => service.hosts.clone(),
        _ => {
            let weighted = weights(&per_svc);
            let of_all = |f: fn(&ResolvedServiceEndpoints, u32) -> usize| -> usize {
                let services = weighted.iter().map(|(service, weight)| f(service, *weight));
                services.sum()
            };
            let addresses = of_all(|service, _| service.hosts.len());
            let total_weight = of_all(|service, weight| service.hosts.len() * weight as usize);
            let bytes = of_all(|service, _| service.bytes);
            let cost = Cost::bytes(bytes + schedule_bytes(addresses, total_weight));
            if !rule_acc.charge(ctx, spec.route_ns, Ok(cost)) {
                let limit = rule_acc.exceeded.unwrap_or_default();
                return Err(BackendResolveErr::OverLimit(limit));
            }
            weighted_hosts(&weighted)
        }
    };

    let (host_header, preserve_host) = match &spec.parsed_filters.rewrite_hostname {
        Some(hh) => (Some(hh.clone()), false),
        None => (None, true),
    };

    Ok((
        BackendConfig {
            hosts,
            timeout: spec.backend_timeout,
            http2_only: all_http2,
            host_header,
            preserve_host,
            keeps_little: true,
            ..Default::default()
        },
        ref_err,
    ))
}

/// The weight for each address, so that the weight of a Service is spread over them.
fn weights<'a>(
    services: &'a [(ResolvedServiceEndpoints, u32)],
) -> Vec<(&'a ResolvedServiceEndpoints, u32)> {
    let count = |service: &ResolvedServiceEndpoints| (service.hosts.len() as u64).max(1);
    let lcm = services
        .iter()
        .fold(1, |lcm, (service, _)| lcm_capped(lcm, count(service), 1024));
    let weight = |(service, weight): &'a (ResolvedServiceEndpoints, u32)| {
        let of_each = u64::from(*weight).saturating_mul(lcm) / count(service);
        (service, of_each.clamp(1, 10_000) as u32)
    };
    services.iter().map(weight).collect()
}

fn weighted_hosts(services: &[(&ResolvedServiceEndpoints, u32)]) -> HostList {
    let hosts = services.iter().flat_map(|(service, weight)| {
        service.hosts.iter().map(|host| match *weight {
            1 => host.clone(),
            weight => HostEntry::Weighted {
                url: host.url().to_string(),
                weight,
            },
        })
    });
    hosts.collect()
}
