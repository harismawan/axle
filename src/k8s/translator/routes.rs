use super::backend_tls::UsedService;
use super::endpoints::{
    resolve_service_endpoints, tls_client_bytes, BackendResolveErr, ResolvedServiceEndpoints,
    ServiceEndpointQuery,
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
use crate::config::{SplitConfig, SplitTarget};
use crate::k8s::types::HttpRouteTimeouts;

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
    /// Rules that cannot be used, by their number from 1, whose requests get a `500`.
    pub(super) failed_rules: BTreeMap<usize, &'static str>,
    /// Why none of the rules can be used. The route is not accepted then, but its requests still get a `500`,
    /// and do not go on to other routes, as the filters could be what protects them.
    pub(super) all_failed: Option<&'static str>,
    /// Services that the route refers to, if there are policies for any.
    pub(super) services: BTreeSet<UsedService>,
}

const ROUTE_MATCHING: RouteMatching = RouteMatching {
    one_label_wildcards: false,
    exact_methods: true,
};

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
            failed_rules: BTreeMap::new(),
            all_failed: None,
            services: BTreeSet::new(),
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
            let used = names.hosts_for(ctx, parent.namespace(), listener, &identity);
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
        if rules.failed_rules.len() == identity.rule_count {
            let first = rules.failed_rules.first_key_value();
            rules.all_failed = first.map(|(_, reason)| *reason);
        }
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

/// The timeout of a rule for a request, and that for its backend.
fn rule_timeouts(
    ctx: &TranslatorCtx<'_>,
    object: &str,
    timeouts: Option<&HttpRouteTimeouts>,
) -> (Option<Duration>, Option<Duration>) {
    let Some(timeouts) = timeouts else {
        return (None, None);
    };
    let parse = |raw: &Option<String>, field| {
        let none = Some(crate::config::duration::MAX_SAFE_DURATION);
        parse_kube_timeout_value(ctx, object, raw.as_deref(), field, none)
    };
    let request = parse(&timeouts.request, "timeouts.request");
    let backend = parse(&timeouts.backend_request, "timeouts.backendRequest");
    // The default for the whole request must not cut a longer one for the backend off.
    let default = ctx.ctrl.server.timeout;
    (
        request.or(backend.filter(|backend| *backend > default)),
        backend,
    )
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
            route.spec.rules.len(),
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
                for (number, rule) in (1..).zip(&route.spec.rules) {
                    let parsed = check_backend_filters(&rule.backend_refs)
                        .and_then(|()| parse_http_route_filters(&rule.filters));
                    let mut parsed_filters = rule_acc.filters(ctx, &object, number, parsed);
                    let (timeout, backend_timeout) =
                        rule_timeouts(ctx, &object, rule.timeouts.as_ref());
                    let spec = RuleBackendSpec {
                        route_kind: "HTTPRoute",
                        route_ns,
                        backend_refs: &rule.backend_refs,
                        backend_timeout,
                        parsed_filters: &parsed_filters,
                        force_grpc: false,
                    };
                    let redirect = parsed_filters.redirect.as_ref();
                    let replaces_prefix = redirect.is_some_and(|r| r.replace_prefix.is_some())
                        || parsed_filters.rewrite_replace_prefix.is_some();
                    let mut paths = rule.matches.iter().flat_map(|m| &m.path);
                    if replaces_prefix && paths.any(|p| p.match_type.as_deref() == Some("Exact")) {
                        let reason = "replacePrefixMatch needs a PathPrefix in each match";
                        rule_acc.fail(ctx, &object, number, "IncompatibleFilters", reason);
                    }
                    let is_failed = rule_acc.failed_rules.contains_key(&number);
                    let Some(target) = resolve_rule(ctx, &spec, is_failed, rule_acc) else {
                        return;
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

                        let endpoint = EndpointConfig {
                            path: raw_path.to_string(),
                            path_type,
                            method,
                            match_headers,
                            match_query_params,
                            timeout,
                            matching: ROUTE_MATCHING,
                            output_encoding: OutputEncoding::NoOp,
                            input_headers: Some(vec!["*".to_string()]),
                            input_query_strings: Some(vec!["*".to_string()]),
                            shared: shared.clone(),
                            ..Default::default()
                        };
                        let filters = &parsed_filters;
                        let Some(endpoint) =
                            target.apply(ctx, route_ns, rule_acc, filters, endpoint)
                        else {
                            return;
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
            route.spec.rules.len(),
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
                for (number, rule) in (1..).zip(&route.spec.rules) {
                    let parsed = check_backend_filters(&rule.backend_refs)
                        .and_then(|()| parse_grpc_route_filters(&rule.filters));
                    let mut parsed_filters = rule_acc.filters(ctx, &object, number, parsed);
                    let spec = RuleBackendSpec {
                        route_kind: "GRPCRoute",
                        route_ns,
                        backend_refs: &rule.backend_refs,
                        backend_timeout: None,
                        parsed_filters: &parsed_filters,
                        force_grpc: true,
                    };
                    let is_failed = rule_acc.failed_rules.contains_key(&number);
                    let Some(target) = resolve_rule(ctx, &spec, is_failed, rule_acc) else {
                        return;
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
                            path: grpc_path,
                            path_type,
                            method: "POST".to_string(),
                            match_headers,
                            matching: ROUTE_MATCHING,
                            output_encoding: OutputEncoding::NoOp,
                            input_headers: Some(vec!["*".to_string()]),
                            input_query_strings: Some(vec!["*".to_string()]),
                            shared: shared.clone(),
                            ..Default::default()
                        };
                        let filters = &parsed_filters;
                        let Some(endpoint) =
                            target.apply(ctx, route_ns, rule_acc, filters, endpoint)
                        else {
                            return;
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

fn check_backend_filters(
    backend_refs: &[crate::k8s::types::HttpBackendRef],
) -> Result<(), &'static str> {
    match backend_refs.iter().all(|b| b.filters.is_empty()) {
        true => Ok(()),
        false => Err("UnsupportedValue"),
    }
}

impl RouteRuleAccumulator {
    /// Give up on a rule, but not on the others of the route.
    fn fail(
        &mut self,
        ctx: &TranslatorCtx<'_>,
        object: &str,
        number: usize,
        status_reason: &'static str,
        reason: &str,
    ) {
        ctx.issue(
            object,
            format!("rule {number} answers with a 500: {reason}"),
        );
        self.failed_rules.entry(number).or_insert(status_reason);
    }

    /// The filters of a rule, or none if they fail it.
    fn filters(
        &mut self,
        ctx: &TranslatorCtx<'_>,
        object: &str,
        number: usize,
        parsed: Result<ParsedRouteFilters, &'static str>,
    ) -> ParsedRouteFilters {
        parsed.unwrap_or_else(|status_reason| {
            let reason = match status_reason {
                "IncompatibleFilters" => "its filters cannot be combined",
                _ => "it has a filter that is not supported or invalid",
            };
            self.fail(ctx, object, number, status_reason, reason);
            ParsedRouteFilters::default()
        })
    }

    fn ref_error(&mut self, reason: &'static str) {
        super::gateway::record_ref_error(
            &mut self.all_refs_resolved,
            &mut self.ref_error_reason,
            reason,
        );
    }
}

/// What answers the requests of a rule, before the path of a match is known.
#[derive(Default)]
struct RuleTarget {
    status: Option<u16>,
    backend: Option<BackendConfig>,
    split: Option<Arc<SplitConfig>>,
    mirrors: Vec<MirrorConfig>,
}

impl RuleTarget {
    fn status(status: u16) -> Self {
        Self {
            status: Some(status),
            ..Self::default()
        }
    }

    /// Complete the endpoint of a match. `None` if there is no room for it.
    fn apply(
        &self,
        ctx: &TranslatorCtx<'_>,
        route_ns: &str,
        rule_acc: &mut RouteRuleAccumulator,
        filters: &ParsedRouteFilters,
        endpoint: EndpointConfig,
    ) -> Option<EndpointConfig> {
        // Replacing the matched prefix depends on the match, and everything else is the same for all.
        let replaced = filters.rewrite_replace_prefix.as_ref();
        let replaced = replaced.map(|to| (endpoint.path.clone(), to.clone()));
        let rewritten = |backend: &BackendConfig| BackendConfig {
            replace_prefix: replaced.clone(),
            ..backend.clone()
        };
        let split = match (&self.split, &replaced) {
            (Some(split), Some(_)) => {
                let split = SplitConfig {
                    base: rewritten(&split.base),
                    parts: split.parts.clone(),
                };
                let cost = Cost::bytes(split_bytes(&split));
                if !rule_acc.charge(ctx, route_ns, Ok(cost)) {
                    return None;
                }
                Some(Arc::new(split))
            }
            (split, _) => split.clone(),
        };
        let mut mirrors = self.mirrors.iter().map(|mirror| MirrorConfig {
            backend: rewritten(&mirror.backend),
            ..mirror.clone()
        });
        let mirror = mirrors.next();
        let extra_mirrors: Vec<MirrorConfig> = mirrors.collect();
        let cost = Cost::bytes(extra_mirrors.len() * EXTRA_MIRROR_BYTES);
        if !rule_acc.charge(ctx, route_ns, Ok(cost)) {
            return None;
        }
        let redirect = filters.redirect.clone();
        Some(EndpointConfig {
            redirect: redirect.filter(|_| self.status.is_none()),
            static_status: self.status,
            mirror,
            extra_mirrors,
            backends: self.backend.iter().map(rewritten).collect(),
            split,
            ..endpoint
        })
    }
}

/// What a mirror takes for each match besides its settings, mostly for measuring it.
const EXTRA_MIRROR_BYTES: usize = 8 * 1024;

/// What a split takes, for all matches that share it. Its upstreams share the texts of `base`.
fn split_bytes(split: &SplitConfig) -> usize {
    /// Of an upstream as configured and as compiled.
    const PART_BYTES: usize = 1536;
    let weights = split.parts.iter().map(|(weight, _)| *weight as usize);
    let parts = split.parts.len();
    parts * PART_BYTES + backend_bytes(&split.base) + schedule_bytes(parts, weights.sum())
}

/// What answers the requests of a rule, or `None` if a limit leaves no room for the route.
fn resolve_rule(
    ctx: &TranslatorCtx<'_>,
    spec: &RuleBackendSpec<'_>,
    is_failed: bool,
    rule_acc: &mut RouteRuleAccumulator,
) -> Option<RuleTarget> {
    if is_failed {
        return Some(RuleTarget::status(500));
    }
    let mut target = match spec.parsed_filters.redirect {
        Some(_) => RuleTarget::default(),
        None => resolve_route_backends(ctx, spec, rule_acc)?,
    };
    // Even if they are not used, for the status.
    for (filter, percentage) in &spec.parsed_filters.mirrors {
        match resolve_mirror_filter(ctx, rule_acc, spec, filter, *percentage) {
            Ok(mirror) => target.mirrors.push(mirror),
            Err(BackendResolveErr::NoReadyEndpoints | BackendResolveErr::InvalidTls) => {}
            Err(BackendResolveErr::OverLimit(limit)) => {
                rule_acc.exceed(limit);
                return None;
            }
            Err(BackendResolveErr::StatusReason(reason)) => rule_acc.ref_error(reason),
        }
    }
    if target.status.is_some() {
        target.mirrors.clear();
    }
    Some(target)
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
    // Wildcards of routes also stand for more labels, for which those of Ingresses are no conflict.
    let mut seen_wildcards: HashSet<RouteConflictKey> = HashSet::new();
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
        let mut has_conflict = false;
        for protocol in canonical_route_protocols(ep.listener_protocol) {
            let is_free = |host: &Option<&String>| {
                let key = || RouteConflictKey {
                    host: host.cloned(),
                    protocol: *protocol,
                    method: ep.method.clone(),
                    is_prefix,
                    path: path.clone(),
                    match_headers: match_headers.clone(),
                    match_query_params: match_query_params.clone(),
                };
                let is_free = seen.insert(key());
                has_conflict |= !is_free;
                let is_wildcard = host.is_some_and(|host| host.starts_with("*."));
                match is_wildcard && !ep.matching.one_label_wildcards {
                    true => seen_wildcards.insert(key()),
                    false => is_free,
                }
            };
            let used: Vec<Option<&String>> = hosts.iter().copied().filter(is_free).collect();
            free.push((Some(*protocol), used));
        }
        if !staged.is_default && has_conflict {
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
    rule_acc: &mut RouteRuleAccumulator,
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
    let policies = &ctx.backend_policies;
    let used = policies.used_service(ctx, target_ns, bref.name, bref.port);
    rule_acc.services.extend(used);
    resolve_service_endpoints(
        ctx,
        route_ns,
        &ServiceEndpointQuery {
            ns: target_ns,
            svc_name: bref.name,
            port_num: bref.port.map(i32::from),
            port_name: None,
            protocol_override: None,
            tls: None,
        },
    )
}

fn resolve_mirror_filter(
    ctx: &TranslatorCtx<'_>,
    rule_acc: &mut RouteRuleAccumulator,
    spec: &RuleBackendSpec<'_>,
    mirror_filter: &HttpRequestMirrorFilter,
    percentage: f64,
) -> Result<MirrorConfig, BackendResolveErr> {
    let bref = &mirror_filter.backend_ref;
    let resolved = resolve_gateway_service_ref(
        ctx,
        rule_acc,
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
    /// All mirrored requests share a few places, which a Service that does not answer must not keep.
    const MAX_TIME: Duration = Duration::from_secs(30);
    let timeout = spec.backend_timeout.unwrap_or(ctx.ctrl.server.timeout);
    let count = spec.parsed_filters.mirrors.len().max(1);
    Ok(MirrorConfig {
        backend: BackendConfig {
            hosts: resolved.hosts,
            http2_only: spec.force_grpc || resolved.http2_only,
            tls: resolved.tls,
            timeout: Some(timeout.min(MAX_TIME)),
            ..spec.backend(count)
        },
        percentage,
        max_body_size: None,
    })
}

impl RuleBackendSpec<'_> {
    /// The settings for a backend of the rule, of which there are `count`, without its addresses.
    fn backend(&self, count: usize) -> BackendConfig {
        let host_header = self.parsed_filters.rewrite_hostname.clone();
        BackendConfig {
            timeout: self.backend_timeout,
            url_pattern: self.parsed_filters.rewrite_replace_full.clone(),
            preserve_host: host_header.is_none(),
            host_header,
            max_kept_hosts: Some(MAX_KEPT_HOSTS / count),
            ..Default::default()
        }
    }
}

/// The highest weight that the Gateway API allows.
const MAX_WEIGHT: u32 = 1_000_000;

/// Each Service gets its share, and one that cannot be used answers with a `500` or `503` instead. How
/// many addresses a Service has makes no difference.
fn resolve_route_backends(
    ctx: &TranslatorCtx<'_>,
    spec: &RuleBackendSpec<'_>,
    rule_acc: &mut RouteRuleAccumulator,
) -> Option<RuleTarget> {
    if spec.backend_refs.is_empty() {
        rule_acc.ref_error("BackendNotFound");
        return Some(RuleTarget::status(500));
    }
    let mut parts: Vec<(u32, SplitTarget)> = Vec::new();
    for bref in spec.backend_refs {
        let service = ServiceBackendRef {
            group: bref.group.as_deref(),
            kind: bref.kind.as_deref(),
            namespace: bref.namespace.as_deref(),
            name: &bref.name,
            port: bref.port,
        };
        let target = match resolve_gateway_service_ref(
            ctx,
            rule_acc,
            spec.route_kind,
            spec.route_ns,
            service,
        ) {
            Ok(service) => SplitTarget::Hosts {
                hosts: service.hosts,
                http2_only: spec.force_grpc || service.http2_only,
                tls: service.tls.map(Box::new),
            },
            Err(BackendResolveErr::InvalidTls) => SplitTarget::Status(500),
            Err(BackendResolveErr::NoReadyEndpoints) => SplitTarget::Status(503),
            Err(BackendResolveErr::OverLimit(limit)) => {
                rule_acc.exceed(limit);
                return None;
            }
            Err(BackendResolveErr::StatusReason(reason)) => {
                rule_acc.ref_error(reason);
                SplitTarget::Status(500)
            }
        };
        if let SplitTarget::Hosts { tls: Some(_), .. } = &target {
            // Whatever its protocol is otherwise, a GRPCRoute needs one more for HTTP/2.
            let bytes = if spec.force_grpc {
                tls_client_bytes(true)
            } else {
                0
            };
            if !rule_acc.charge(ctx, spec.route_ns, Ok(Cost::bytes(bytes))) {
                return None;
            }
        }
        let weight = bref.weight.unwrap_or(1).min(MAX_WEIGHT);
        if weight == 0 {
            continue;
        }
        match parts.iter_mut().find(|(_, known)| is_same(known, &target)) {
            Some((known, _)) => *known += weight,
            None => parts.push((weight, target)),
        }
    }
    if parts.len() > 1 {
        let split = SplitConfig {
            base: spec.backend(parts.len()),
            parts,
        };
        let cost = Cost::bytes(split_bytes(&split));
        return rule_acc
            .charge(ctx, spec.route_ns, Ok(cost))
            .then(|| RuleTarget {
                split: Some(Arc::new(split)),
                ..RuleTarget::default()
            });
    }
    Some(match parts.pop() {
        Some((
            _,
            SplitTarget::Hosts {
                hosts,
                http2_only,
                tls,
            },
        )) => RuleTarget {
            backend: Some(BackendConfig {
                hosts,
                http2_only,
                tls: tls.map(|tls| *tls),
                ..spec.backend(1)
            }),
            ..RuleTarget::default()
        },
        Some((_, SplitTarget::Status(status))) => RuleTarget::status(status),
        // Nothing has a weight.
        None => RuleTarget::status(500),
    })
}

/// Whether both are the same port of the same Service, or the same status.
fn is_same(a: &SplitTarget, b: &SplitTarget) -> bool {
    match (a, b) {
        (SplitTarget::Status(a), SplitTarget::Status(b)) => a == b,
        (
            SplitTarget::Hosts {
                hosts: a,
                http2_only: a_http2,
                tls: a_tls,
            },
            SplitTarget::Hosts {
                hosts: b,
                http2_only: b_http2,
                tls: b_tls,
            },
        ) => a.shared_id() == b.shared_id() && a_http2 == b_http2 && a_tls == b_tls,
        _ => false,
    }
}
