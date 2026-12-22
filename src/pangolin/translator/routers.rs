use super::http_middlewares::{compile_router_middlewares, RouterMwCompileCtx};
use super::services::{build_backend_for_service, ServicePlan};
use super::tls::{collect_cert_orders, collect_host_tls_options, HostTlsCollectOut};
use super::*;

#[derive(Default)]
pub(super) struct HttpRouterTranslateAcc {
    pub(super) endpoints: Vec<EndpointConfig>,
    pub(super) seen_synthetic_paths: std::collections::HashSet<String>,
    pub(super) pangolin_extras: Vec<Option<CompiledPangolinEndpoint>>,
    pub(super) route_specs: Vec<(String, TraefikRule, i64, Option<ListenerProtocol>)>,
    pub(super) cert_orders: BTreeSet<DesiredCertOrder>,
    pub(super) mtls_host_map: BTreeMap<String, (Vec<String>, bool)>,
    pub(super) host_tls_map: BTreeMap<String, crate::tls::TlsServerOptions>,
    pub(super) router_errors: HashMap<String, Vec<String>>,
    /// Single Redis backend shared by every `rateLimit.redis` middleware in this snapshot.
    pub(super) rate_limit_redis: Option<crate::config::ClusterRedisConfig>,
}

struct RouterProtoEmitCtx<'a> {
    router_name: &'a str,
    api_router_key: &'a str,
    scope: ProviderScope,
    router: &'a crate::pangolin::traefik_types::TraefikHttpRouter,
    rule: &'a TraefikRule,
    require_client_cert: bool,
    split_dual: bool,
    effective_proto: Option<ListenerProtocol>,
    reg: &'a ScopedRegistry<'a>,
    opts: &'a TranslatorOptions,
}

pub(super) fn translate_http_routers(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    default_tls_options: &crate::tls::TlsServerOptions,
    acc: &mut HttpRouterTranslateAcc,
) {
    for (scope, cfg) in [
        (ProviderScope::File, file_cfg),
        (ProviderScope::Http, http_cfg),
    ] {
        let Some(http) = &cfg.http else {
            continue;
        };

        let mut router_names: Vec<&String> = http.routers.keys().collect();
        router_names.sort();

        for router_name in router_names {
            let router = &http.routers[router_name];
            translate_single_http_router(
                router_name,
                scope,
                router,
                reg,
                opts,
                default_tls_options,
                acc,
            );
        }
    }
}

fn translate_single_http_router(
    router_name: &str,
    scope: ProviderScope,
    router: &crate::pangolin::traefik_types::TraefikHttpRouter,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    default_tls_options: &crate::tls::TlsServerOptions,
    acc: &mut HttpRouterTranslateAcc,
) {
    let api_router_key = format!("{}@{}", router_name, scope.tag());
    if router.rule.trim().is_empty() {
        acc.router_errors
            .entry(api_router_key)
            .or_default()
            .push("empty router rule".to_string());
        return;
    }
    let parsed = RuleSyntax::resolve(router.rule_syntax.as_deref(), opts.default_rule_syntax)
        .and_then(|syntax| TraefikRule::parse_with_syntax(&router.rule, syntax));
    let rule = match parsed {
        Ok(r) => r,
        Err(e) => {
            warn!(
                router = %router_name,
                provider = scope.tag(),
                rule = %router.rule,
                error = %e,
                "skipping Traefik router with unparseable rule"
            );
            acc.router_errors
                .entry(api_router_key)
                .or_default()
                .push(format!("invalid rule: {e}"));
            return;
        }
    };

    let listener_protocol = match resolve_listener_protocol(
        &router.entry_points,
        &opts.http_entrypoint,
        &opts.https_entrypoint,
        router.tls.is_some(),
    ) {
        ResolvedEntryPoints::Http => Some(ListenerProtocol::Http),
        ResolvedEntryPoints::Https => Some(ListenerProtocol::Https),
        ResolvedEntryPoints::Both => None,
        ResolvedEntryPoints::Unmatched => {
            warn!(
                router = %router_name,
                provider = scope.tag(),
                entry_points = ?router.entry_points,
                http_entrypoint = %opts.http_entrypoint,
                https_entrypoint = %opts.https_entrypoint,
                "skipping Traefik HTTP router targeting unknown/non-public entryPoints (fail-closed)"
            );
            acc.router_errors
                .entry(api_router_key)
                .or_default()
                .push(format!(
                    "entryPoint(s) {:?} do not match configured HTTP/HTTPS entryPoints",
                    router.entry_points
                ));
            return;
        }
    };

    let mut require_client_cert = false;
    if let Some(tls) = &router.tls {
        collect_cert_orders(tls, &rule, &mut acc.cert_orders);
        if let Some(req) = collect_host_tls_options(
            tls.options.as_deref(),
            scope,
            tls,
            &rule,
            reg,
            default_tls_options,
            HostTlsCollectOut {
                mtls_out: &mut acc.mtls_host_map,
                host_tls_out: &mut acc.host_tls_map,
            },
        ) {
            require_client_cert = req;
        }
    }

    // When a router serves BOTH HTTP and HTTPS (`listener_protocol == None`) and the two
    // entrypoints carry different CLI middlewares (e.g. `redirect-to-https` on `web` vs
    // `crowdsec` on `websecure`), OR any applicable middleware (router or CLI) uses
    // `redirectScheme` or HSTS shorthand without `forceSTSHeader`, emit two separate
    // listener-scoped endpoints so HTTP-only redirects never panic/loop on HTTPS and HSTS
    // is emitted on HTTPS only.
    let is_proto_sensitive = |m: &str, s: ProviderScope| {
        reg.resolve_middleware(m, s).is_some_and(|(mw, _)| {
            mw.redirect_scheme.is_some()
                || mw.headers.as_ref().is_some_and(|h| {
                    (h.sts_seconds.is_some_and(|secs| secs > 0) && h.force_sts_header != Some(true))
                        || h.public_key
                            .as_deref()
                            .is_some_and(|k| !k.trim().is_empty())
                })
        })
    };
    let split_dual = listener_protocol.is_none()
        && (opts.web_middlewares != opts.websecure_middlewares
            || reg
                .flatten_middlewares(&router.middlewares, scope, 0)
                .0
                .iter()
                .any(|(m, s)| is_proto_sensitive(m, *s))
            || reg
                .flatten_middlewares(&opts.web_middlewares, ProviderScope::File, 0)
                .0
                .iter()
                .any(|(m, s)| is_proto_sensitive(m, *s))
            || reg
                .flatten_middlewares(&opts.websecure_middlewares, ProviderScope::File, 0)
                .0
                .iter()
                .any(|(m, s)| is_proto_sensitive(m, *s)));
    let target_protocols: Vec<Option<ListenerProtocol>> = if split_dual {
        vec![Some(ListenerProtocol::Http), Some(ListenerProtocol::Https)]
    } else {
        vec![listener_protocol]
    };

    for effective_proto in target_protocols {
        emit_router_endpoint_for_proto(
            &RouterProtoEmitCtx {
                router_name,
                api_router_key: &api_router_key,
                scope,
                router,
                rule: &rule,
                require_client_cert,
                split_dual,
                effective_proto,
                reg,
                opts,
            },
            acc,
        );
    }
}

fn emit_router_endpoint_for_proto(ctx: &RouterProtoEmitCtx<'_>, acc: &mut HttpRouterTranslateAcc) {
    let mut mw_chain = compile_router_middlewares(
        &RouterMwCompileCtx {
            router_name: ctx.router_name,
            scope: ctx.scope,
            effective_proto: ctx.effective_proto,
            reg: ctx.reg,
            opts: ctx.opts,
        },
        &ctx.router.middlewares,
    );

    // A router that already failed serves only 500s and must not claim the shared Redis backend.
    if let Some(redis) = mw_chain
        .rate_limit_redis
        .take()
        .filter(|_| !mw_chain.any_failed)
    {
        match &acc.rate_limit_redis {
            None => acc.rate_limit_redis = Some(redis),
            Some(existing) if *existing == redis => {}
            Some(_) => {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    "rateLimit.redis settings differ from another middleware (one Redis backend is supported); failing closed with 500"
                );
                mw_chain.any_failed = true;
            }
        }
    }

    let host_override = remove_case_insensitive(&mut mw_chain.req_headers, "host");
    let clear_host = mw_chain
        .remove_req_headers
        .iter()
        .any(|h| h.eq_ignore_ascii_case("host"));

    let clean_service = strip_provider_suffix(&ctx.router.service);
    let is_noop_service =
        ctx.router.service.eq_ignore_ascii_case("noop@internal") || clean_service == "noop";
    let qualified_service = if is_noop_service {
        "noop@internal".to_string()
    } else if let Some((_, svc_scope)) = ctx.reg.resolve_service(&ctx.router.service, ctx.scope) {
        format!("{}@{}", clean_service, svc_scope.tag())
    } else if ctx.router.service.contains('@') {
        ctx.router.service.clone()
    } else if ctx.router.service.is_empty() {
        String::new()
    } else {
        format!("{}@{}", ctx.router.service, ctx.scope.tag())
    };

    let service_plan = if mw_chain.any_failed {
        let errs = acc
            .router_errors
            .entry(ctx.api_router_key.to_string())
            .or_default();
        let msg = "middleware configuration error (fail-closed)".to_string();
        if !errs.contains(&msg) {
            errs.push(msg);
        }
        mw_chain.redirect_cfg = None;
        mw_chain.cors = None;
        ServicePlan::status(500)
    } else if is_noop_service {
        ServicePlan::empty()
    } else if mw_chain.redirect_cfg.is_some() {
        // Still compile `router.service` backends when resolvable so a plain-HTTP
        // router behind a TLS-terminating trusted proxy (`X-Forwarded-Proto: https`)
        // falls through to the app on self-scheme requests instead of returning 508,
        // while still tolerating stub/omitted services on pure redirect routers.
        match ctx.reg.resolve_service(&ctx.router.service, ctx.scope) {
            Some((svc, svc_scope)) => {
                let mut plan = build_backend_for_service(
                    (svc, svc_scope),
                    ctx.scope,
                    ctx.reg,
                    ctx.opts,
                    host_override.as_deref(),
                    clear_host,
                );
                if plan.backends.is_empty() {
                    ServicePlan::empty()
                } else {
                    plan.static_status = None;
                    plan
                }
            }
            None => ServicePlan::empty(),
        }
    } else {
        match ctx.reg.resolve_service(&ctx.router.service, ctx.scope) {
            Some((svc, svc_scope)) => build_backend_for_service(
                (svc, svc_scope),
                ctx.scope,
                ctx.reg,
                ctx.opts,
                host_override.as_deref(),
                clear_host,
            ),
            None => {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    service = %ctx.router.service,
                    "router references unknown HTTP service; returning 503"
                );
                let errs = acc
                    .router_errors
                    .entry(ctx.api_router_key.to_string())
                    .or_default();
                let msg = format!("the service \"{}\" does not exist", ctx.router.service);
                if !errs.contains(&msg) {
                    errs.push(msg);
                }
                ServicePlan::status(503)
            }
        }
    };

    if service_plan.invalid {
        warn!(
            router = %ctx.router_name,
            provider = ctx.scope.tag(),
            "router's service configuration was rejected; returning 503"
        );
        let errs = acc
            .router_errors
            .entry(ctx.api_router_key.to_string())
            .or_default();
        let msg = "service configuration rejected (see logs)".to_string();
        if !errs.contains(&msg) {
            errs.push(msg);
        }
    }

    let ServicePlan {
        mut backends,
        mut fallback_backends,
        mirror,
        extra_mirrors,
        sticky_cookie,
        endpoint_timeout,
        static_status,
        ..
    } = service_plan;

    for b in backends.iter_mut().chain(fallback_backends.iter_mut()) {
        if let Some(ref cb) = mw_chain.circuit_breaker {
            b.circuit_breaker = Some(cb.clone());
        }
        if let Some((retries, backoff)) = mw_chain.retry_cfg {
            b.retries = retries;
            b.retry_backoff = backoff;
        }
    }

    let priority = ctx
        .router
        .priority
        .unwrap_or_else(|| ctx.rule.default_priority());
    let safe_router = sanitize_synthetic_path_segment(ctx.router_name);
    let qualified_name = format!("{}@{}", safe_router, ctx.scope.tag());
    let proto_suffix = if ctx.split_dual {
        match ctx.effective_proto {
            Some(ListenerProtocol::Http) => "__http",
            Some(ListenerProtocol::Https) => "__https",
            None => "",
        }
    } else {
        ""
    };
    let mut synthetic_path = format!("/__pangolin/{qualified_name}{proto_suffix}");
    if !acc.seen_synthetic_paths.insert(synthetic_path.clone()) {
        let mut disambig = acc.endpoints.len();
        loop {
            let cand = format!(
                "/__pangolin/{safe_router}~{disambig}@{}{proto_suffix}",
                ctx.scope.tag()
            );
            if acc.seen_synthetic_paths.insert(cand.clone()) {
                synthetic_path = cand;
                break;
            }
            disambig += 1;
        }
    }

    let effective_static_status = if !is_noop_service
        && backends.is_empty()
        && static_status.is_none()
        && mw_chain.redirect_cfg.is_none()
    {
        Some(503)
    } else {
        static_status
    };

    let ep = EndpointConfig {
        path: synthetic_path,
        path_type: PathType::Exact,
        listener_protocol: ctx.effective_proto,
        method: "ANY".to_string(),
        max_body_bytes: mw_chain.max_request_body_bytes,
        compression: mw_chain.compression,
        cors: mw_chain.cors,
        timeout: endpoint_timeout,
        output_encoding: OutputEncoding::NoOp,
        rate_limit: mw_chain.rate_limit,
        input_headers: Some(vec!["*".to_string()]),
        input_query_strings: Some(vec!["*".to_string()]),
        request_headers: mw_chain.req_headers,
        remove_request_headers: mw_chain.remove_req_headers,
        set_response_headers: mw_chain.set_resp_headers,
        remove_response_headers: mw_chain.remove_resp_headers,
        redirect: mw_chain.redirect_cfg,
        static_status: effective_static_status,
        mirror,
        extra_mirrors,
        backends,
        fallback_backends,
        ..Default::default()
    };

    let extra = CompiledPangolinEndpoint {
        router_name: qualified_name.clone(),
        service_name: qualified_service.clone(),
        router_label: Arc::from(ctx.api_router_key),
        service_label: Arc::from(qualified_service.as_str()),
        crowdsecs: mw_chain.crowdsecs,
        geoblocks: mw_chain.geoblocks,
        badgers: mw_chain.badgers,
        ip_allow_lists: mw_chain.ip_allow_lists,
        basic_auths: mw_chain.basic_auths,
        digest_auths: mw_chain.digest_auths,
        forward_auths: mw_chain.forward_auths,
        in_flight_reqs: mw_chain.in_flight_reqs,
        errors: mw_chain.errors_mws,
        pass_tls_client_cert: mw_chain.pass_tls_client_cert,
        require_client_cert: ctx.require_client_cert,
        redirect_regexes: mw_chain.redirect_regexes,
        path_ops: mw_chain.path_ops,
        sticky_cookie,
        noop_service: is_noop_service,
        max_response_body_bytes: mw_chain.max_response_body_bytes,
        content_type_auto_detect: mw_chain.content_type_auto_detect,
        rate_limit_ip_strategy: mw_chain.rate_limit_ip_strategy,
        rate_limit_use_host: mw_chain.rate_limit_use_host,
        secure_headers: mw_chain.secure_headers,
        grpc_web: mw_chain.grpc_web,
        grpc_web_cors: mw_chain.grpc_web_cors,
        observability: ctx
            .router
            .observability
            .as_ref()
            .map(|o| crate::config::compiled::RouterObservability {
                access_logs_off: o.access_logs == Some(false),
                metrics_off: o.metrics == Some(false),
                tracing_off: o.tracing == Some(false),
            })
            .unwrap_or_default(),
    };

    acc.endpoints.push(ep);
    acc.pangolin_extras.push(Some(extra));
    acc.route_specs.push((
        qualified_name,
        ctx.rule.clone(),
        priority,
        ctx.effective_proto,
    ));
}

pub(super) fn sanitize_synthetic_path_segment(raw: &str) -> String {
    let is_safe = !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':'))
        && !raw.contains("..");
    if is_safe {
        return raw.to_string();
    }
    use sha2::{Digest as _, Sha256};
    let mut sanitized = String::with_capacity(raw.len().min(64) + 18);
    for ch in raw.chars().take(64) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '~' | ':') {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
        }
    }
    let digest = Sha256::digest(raw.as_bytes());
    let hash_hex = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    );
    format!("{sanitized}_{hash_hex}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedEntryPoints {
    Http,
    Https,
    Both,
    Unmatched,
}

fn resolve_listener_protocol(
    entry_points: &[String],
    http_ep: &str,
    https_ep: &str,
    has_tls: bool,
) -> ResolvedEntryPoints {
    if entry_points.is_empty() {
        return if has_tls {
            ResolvedEntryPoints::Https
        } else {
            ResolvedEntryPoints::Both
        };
    }
    let has_http = entry_points
        .iter()
        .any(|e| e.trim().eq_ignore_ascii_case(http_ep));
    let has_https = entry_points
        .iter()
        .any(|e| e.trim().eq_ignore_ascii_case(https_ep));
    match (has_http, has_https) {
        (true, false) => ResolvedEntryPoints::Http,
        (false, true) => ResolvedEntryPoints::Https,
        (true, true) => ResolvedEntryPoints::Both,
        (false, false) => ResolvedEntryPoints::Unmatched,
    }
}

pub(super) fn remove_case_insensitive(
    map: &mut HashMap<String, String>,
    key_lower: &str,
) -> Option<String> {
    let found_key = map
        .keys()
        .find(|k| k.eq_ignore_ascii_case(key_lower))
        .cloned()?;
    map.remove(&found_key)
}
