use super::*;

pub(super) fn compile_tcp_ip_allow_list(
    source_range: &[String],
    router_name: &str,
    mw_ref: &str,
) -> CompiledTcpMiddleware {
    if source_range.is_empty() {
        warn!(
            router = %router_name,
            middleware = %mw_ref,
            "TCP ipAllowList/ipWhiteList has empty sourceRange; failing closed"
        );
        return CompiledTcpMiddleware::RejectAll;
    }
    let mut nets = Vec::with_capacity(source_range.len());
    for raw in source_range {
        let trimmed = raw.trim();
        let net = if let Ok(n) = trimmed.parse::<IpNet>() {
            canonicalize_ip_net(n)
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            IpNet::from(ip.to_canonical())
        } else {
            warn!(
                router = %router_name,
                middleware = %mw_ref,
                entry = %raw,
                "TCP ipAllowList/ipWhiteList contains invalid IP/CIDR; failing closed"
            );
            return CompiledTcpMiddleware::RejectAll;
        };
        nets.push(net);
    }
    CompiledTcpMiddleware::IpAllowList(nets)
}

pub(super) fn compile_tcp_middlewares(
    mw_refs: &[String],
    owner: ProviderScope,
    reg: &ScopedRegistry<'_>,
    router_name: &str,
    inflight_cache: &mut HashMap<(String, String), Arc<TcpInFlightLimiter>>,
) -> Vec<CompiledTcpMiddleware> {
    let mut out = Vec::with_capacity(mw_refs.len());
    for mw_ref in mw_refs {
        let Some((mw, mw_scope, mw_name)) = reg.resolve_tcp_middleware(mw_ref, owner) else {
            warn!(
                router = %router_name,
                provider = owner.tag(),
                middleware = %mw_ref,
                "referenced TCP middleware could not be resolved; failing closed"
            );
            out.push(CompiledTcpMiddleware::RejectAll);
            continue;
        };
        if !mw.extra.is_empty() {
            let mut unknown: Vec<&str> = mw.extra.keys().map(String::as_str).collect();
            unknown.sort_unstable();
            warn!(
                router = %router_name,
                provider = mw_scope.tag(),
                middleware = %mw_ref,
                unsupported_keys = ?unknown,
                "TCP middleware uses unsupported type(s); failing closed"
            );
            out.push(CompiledTcpMiddleware::RejectAll);
            continue;
        }
        let mut matched_any = false;
        if let Some(ref al) = mw.ip_allow_list {
            matched_any = true;
            out.push(compile_tcp_ip_allow_list(
                &al.source_range,
                router_name,
                mw_ref,
            ));
        }
        if let Some(ref wl) = mw.ip_white_list {
            matched_any = true;
            out.push(compile_tcp_ip_allow_list(
                &wl.source_range,
                router_name,
                mw_ref,
            ));
        }
        if let Some(ref ifc) = mw.in_flight_conn {
            matched_any = true;
            if ifc.amount == 0 {
                warn!(
                    router = %router_name,
                    provider = mw_scope.tag(),
                    middleware = %mw_ref,
                    "TCP inFlightConn has amount=0; failing closed"
                );
                out.push(CompiledTcpMiddleware::RejectAll);
            } else {
                let key = (mw_scope.tag().to_string(), mw_name);
                let limiter = inflight_cache
                    .entry(key)
                    .or_insert_with(|| Arc::new(TcpInFlightLimiter::new(ifc.amount)));
                out.push(CompiledTcpMiddleware::InFlightConn(Arc::clone(limiter)));
            }
        }
        if !matched_any {
            warn!(
                router = %router_name,
                provider = mw_scope.tag(),
                middleware = %mw_ref,
                "TCP middleware has no recognized configuration; failing closed"
            );
            out.push(CompiledTcpMiddleware::RejectAll);
        }
    }
    out
}

pub(super) fn resolve_tcp_route_tls(
    explicit_opt: Option<&str>,
    owner: ProviderScope,
    reg: &ScopedRegistry<'_>,
    router_name: &str,
) -> (TcpRouteTlsAuth, Option<crate::tls::TlsServerOptions>) {
    let trimmed = explicit_opt.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        None => (TcpRouteTlsAuth::InheritDefault, None),
        Some(raw) if raw.eq_ignore_ascii_case("default") => (TcpRouteTlsAuth::InheritDefault, None),
        Some(raw) => {
            let Some((opt, opt_scope)) = reg.resolve_tls_option(raw, owner) else {
                warn!(
                    router = %router_name,
                    option = %raw,
                    provider = owner.tag(),
                    "TCP router references unknown tls.options; failing closed"
                );
                return (TcpRouteTlsAuth::FailClosed, None);
            };
            let (compiled_opts, _) = translate_named_tls_option(opt, opt_scope, raw);
            if compiled_opts.fail_closed {
                return (TcpRouteTlsAuth::FailClosed, Some(compiled_opts));
            }
            let auth = match &compiled_opts.default_client_auth {
                Some((cas, req)) => TcpRouteTlsAuth::ClientAuth {
                    ca_entries: cas.clone(),
                    require: *req,
                },
                None => TcpRouteTlsAuth::NoClientAuth,
            };
            (auth, Some(compiled_opts))
        }
    }
}

pub(super) fn translate_l4_state(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    cert_orders: &mut BTreeSet<DesiredCertOrder>,
    tcp_router_errors: &mut HashMap<String, Vec<String>>,
    udp_router_errors: &mut HashMap<String, Vec<String>>,
) -> (L4DesiredState, Vec<TcpRoute>) {
    let mut state = L4DesiredState::default();
    let mut tcp_routes_by_port: BTreeMap<u16, Vec<TcpRoute>> = BTreeMap::new();
    let mut https_passthrough_routes: Vec<TcpRoute> = Vec::new();
    let mut inflight_cache: HashMap<(String, String), Arc<TcpInFlightLimiter>> = HashMap::new();

    let resolve_tcp_svc = |raw: &str, owner: ProviderScope| {
        let lookup = |s: ProviderScope, name: &str| {
            let map = match s {
                ProviderScope::File => file_cfg.tcp.as_ref().map(|t| &t.services),
                ProviderScope::Http => http_cfg.tcp.as_ref().map(|t| &t.services),
            }?;
            map.get(name).map(|svc| (svc, s))
        };
        match split_provider_ref(raw) {
            ProviderRef::External(_, _) => None,
            ProviderRef::Scoped(name, target) => lookup(target, name),
            ProviderRef::Unqualified(name) => match owner {
                ProviderScope::File => lookup(ProviderScope::File, name),
                ProviderScope::Http => {
                    lookup(ProviderScope::Http, name).or_else(|| lookup(ProviderScope::File, name))
                }
            },
        }
    };

    let resolve_udp_svc = |raw: &str, owner: ProviderScope| {
        let lookup = |s: ProviderScope, name: &str| match s {
            ProviderScope::File => file_cfg.udp.as_ref().and_then(|u| u.services.get(name)),
            ProviderScope::Http => http_cfg.udp.as_ref().and_then(|u| u.services.get(name)),
        };
        match split_provider_ref(raw) {
            ProviderRef::External(_, _) => None,
            ProviderRef::Scoped(name, target) => lookup(target, name),
            ProviderRef::Unqualified(name) => match owner {
                ProviderScope::File => lookup(ProviderScope::File, name),
                ProviderScope::Http => {
                    lookup(ProviderScope::Http, name).or_else(|| lookup(ProviderScope::File, name))
                }
            },
        }
    };

    for (scope, cfg) in [
        (ProviderScope::File, file_cfg),
        (ProviderScope::Http, http_cfg),
    ] {
        if let Some(tcp) = &cfg.tcp {
            let mut tcp_names: Vec<&String> = tcp.routers.keys().collect();
            tcp_names.sort();
            for router_name in tcp_names {
                let router = &tcp.routers[router_name];
                let qualified_name = format!("{router_name}@{}", scope.tag());
                if router.rule.trim().is_empty() {
                    warn!(
                        router = %router_name,
                        provider = scope.tag(),
                        "skipping Traefik TCP router with empty rule"
                    );
                    tcp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push("empty TCP router rule".into());
                    continue;
                }
                let parsed =
                    RuleSyntax::resolve(router.rule_syntax.as_deref(), opts.default_rule_syntax)
                        .and_then(|syntax| TraefikTcpRule::parse_with_syntax(&router.rule, syntax));
                let rule = match parsed {
                    Ok(r) => r,
                    Err(e) => {
                        warn!(
                            router = %router_name,
                            provider = scope.tag(),
                            rule = %router.rule,
                            error = %e,
                            "skipping Traefik TCP router with unparseable rule"
                        );
                        tcp_router_errors
                            .entry(qualified_name)
                            .or_default()
                            .push(format!("invalid TCP router rule: {e}"));
                        continue;
                    }
                };
                let Some((svc, svc_scope)) = resolve_tcp_svc(&router.service, scope) else {
                    tcp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("the service \"{}\" does not exist", router.service));
                    continue;
                };
                let Some(lb) = svc.load_balancer.as_ref() else {
                    tcp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!(
                            "service \"{}\" has no loadBalancer",
                            router.service
                        ));
                    continue;
                };
                let servers: Vec<String> = lb
                    .servers
                    .iter()
                    .map(|s| s.address.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                if servers.is_empty() {
                    tcp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("service \"{}\" has no servers", router.service));
                    continue;
                }

                let proxy_protocol = lb.servers_transport.as_deref().and_then(|t_name| {
                    if let Some(t) = reg.resolve_tcp_transport(t_name, svc_scope) {
                        return match t.proxy_protocol.as_ref().map(|p| p.version) {
                            Some(1) => Some(ProxyProtocolOutVersion::V1),
                            Some(2) => Some(ProxyProtocolOutVersion::V2),
                            _ => None,
                        };
                    }
                    let clean = strip_provider_suffix(t_name);
                    if clean.ends_with("v2") {
                        Some(ProxyProtocolOutVersion::V2)
                    } else if clean.ends_with("v1") {
                        Some(ProxyProtocolOutVersion::V1)
                    } else {
                        None
                    }
                });

                let tls_mode = match &router.tls {
                    None => TcpTlsMode::None,
                    Some(t) if t.passthrough => TcpTlsMode::Passthrough,
                    Some(_) => TcpTlsMode::Terminate,
                };
                let (tls_auth, tcp_tls_opts) = if tls_mode == TcpTlsMode::Terminate {
                    resolve_tcp_route_tls(
                        router.tls.as_ref().and_then(|t| t.options.as_deref()),
                        scope,
                        reg,
                        router_name,
                    )
                } else {
                    (TcpRouteTlsAuth::InheritDefault, None)
                };
                if matches!(tls_auth, TcpRouteTlsAuth::FailClosed) {
                    tcp_router_errors
                        .entry(qualified_name.clone())
                        .or_default()
                        .push("TCP tls.options invalid or missing (router failing closed)".into());
                }
                let priority = router.priority.unwrap_or_else(|| rule.default_priority());
                let compiled_mws = compile_tcp_middlewares(
                    &router.middlewares,
                    scope,
                    reg,
                    router_name,
                    &mut inflight_cache,
                );
                if compiled_mws
                    .iter()
                    .any(|m| matches!(m, CompiledTcpMiddleware::RejectAll))
                {
                    tcp_router_errors
                        .entry(qualified_name.clone())
                        .or_default()
                        .push("TCP middleware failed to compile (router failing closed)".into());
                }

                let mut bound_any_ep = false;
                let mut bound_terminating_tcp_port = false;
                for ep in &router.entry_points {
                    if ep == &opts.https_entrypoint {
                        if tls_mode == TcpTlsMode::Passthrough {
                            if !rule.needs_sni() {
                                warn!(
                                    router = %router_name,
                                    entrypoint = %ep,
                                    rule = %router.rule,
                                    "rejecting wildcard/non-SNI TCP passthrough router on HTTPS entrypoint (must match concrete HostSNI/HostSNIRegexp)"
                                );
                                tcp_router_errors
                                    .entry(qualified_name.clone())
                                    .or_default()
                                    .push("wildcard/non-SNI TCP passthrough router rejected on HTTPS entrypoint".into());
                                continue;
                            }
                            bound_any_ep = true;
                            https_passthrough_routes.push(TcpRoute::new(
                                crate::proxy::l4::tcp::TcpRouteSpec {
                                    router_name: qualified_name.clone(),
                                    entrypoint: ep.clone(),
                                    rule: rule.clone(),
                                    priority,
                                    servers: servers.clone(),
                                    proxy_protocol,
                                    sticky_ip: lb.sticky.is_some(),
                                    tls_mode: TcpTlsMode::Passthrough,
                                    tls_auth: TcpRouteTlsAuth::InheritDefault,
                                    middlewares: compiled_mws.clone(),
                                },
                            ));
                        } else {
                            warn!(
                                router = %router_name,
                                entrypoint = %ep,
                                "ignoring non-passthrough TCP router on HTTPS entrypoint (set tls.passthrough: true to multiplex on HTTPS port)"
                            );
                            tcp_router_errors
                                .entry(qualified_name.clone())
                                .or_default()
                                .push(
                                    "non-passthrough TCP router ignored on HTTPS entrypoint".into(),
                                );
                        }
                    } else if let Some(port) =
                        resolve_l4_entrypoint_port(ep, "tcp-", &opts.tcp_entrypoints)
                    {
                        bound_any_ep = true;
                        if tls_mode == TcpTlsMode::Terminate {
                            bound_terminating_tcp_port = true;
                        }
                        tcp_routes_by_port.entry(port).or_default().push(
                            TcpRoute::new(crate::proxy::l4::tcp::TcpRouteSpec {
                                router_name: qualified_name.clone(),
                                entrypoint: ep.clone(),
                                rule: rule.clone(),
                                priority,
                                servers: servers.clone(),
                                proxy_protocol,
                                sticky_ip: lb.sticky.is_some(),
                                tls_mode,
                                tls_auth: tls_auth.clone(),
                                middlewares: compiled_mws.clone(),
                            })
                            .with_tls_options(tcp_tls_opts.clone()),
                        );
                    } else {
                        warn!(
                            router = %router_name,
                            entrypoint = %ep,
                            "ignoring TCP entrypoint without valid port number or --tcp-entrypoint mapping"
                        );
                    }
                }
                if !bound_any_ep && !tcp_router_errors.contains_key(&qualified_name) {
                    tcp_router_errors
                        .entry(qualified_name.clone())
                        .or_default()
                        .push("TCP router matched no valid entrypoint".into());
                }

                if bound_terminating_tcp_port {
                    if let Some(ref tcp_tls) = router.tls {
                        let rule_domains = rule.extract_domains();
                        collect_cert_orders_from_domains(
                            &tcp_tls.domains,
                            tcp_tls.cert_resolver.as_deref(),
                            &rule_domains,
                            cert_orders,
                        );
                    }
                }
            }
        }

        if let Some(udp) = &cfg.udp {
            let mut udp_names: Vec<&String> = udp.routers.keys().collect();
            udp_names.sort();
            for router_name in udp_names {
                let router = &udp.routers[router_name];
                let qualified_name = format!("{router_name}@{}", scope.tag());
                let Some(svc) = resolve_udp_svc(&router.service, scope) else {
                    udp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("the service \"{}\" does not exist", router.service));
                    continue;
                };
                let Some(lb) = svc.load_balancer.as_ref() else {
                    udp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!(
                            "service \"{}\" has no loadBalancer",
                            router.service
                        ));
                    continue;
                };
                let servers: Vec<String> = lb
                    .servers
                    .iter()
                    .map(|s| s.address.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                if servers.is_empty() {
                    udp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("service \"{}\" has no servers", router.service));
                    continue;
                }
                let mut bound_any_udp = false;
                for ep in &router.entry_points {
                    if let Some(port) =
                        resolve_l4_entrypoint_port(ep, "udp-", &opts.udp_entrypoints)
                    {
                        // Never allow remote `@http` to silently hijack an operator `@file` UDP port.
                        if scope == ProviderScope::Http
                            && state
                                .udp_ports
                                .get(&port)
                                .and_then(|existing| existing.router_name.as_deref())
                                .is_some_and(|r| r.ends_with("@file"))
                        {
                            warn!(
                                router = %qualified_name,
                                port,
                                "rejecting @http UDP router attempting to overwrite @file UDP port"
                            );
                            udp_router_errors
                                .entry(qualified_name.clone())
                                .or_default()
                                .push(format!("UDP port {port} is already owned by @file"));
                            continue;
                        }
                        bound_any_udp = true;
                        let target_set = UdpTargetSet {
                            servers: servers.clone(),
                            sticky_ip: lb.sticky.is_some(),
                            router_name: Some(qualified_name.clone()),
                            entrypoint: Some(ep.clone()),
                        };
                        state.udp_ports.insert(port, target_set);
                    } else {
                        warn!(
                            router = %router_name,
                            entrypoint = %ep,
                            "ignoring UDP entrypoint without valid port number or --udp-entrypoint mapping"
                        );
                    }
                }
                if !bound_any_udp && !udp_router_errors.contains_key(&qualified_name) {
                    udp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push("UDP router matched no valid entrypoint".into());
                }
            }
        }
    }

    https_passthrough_routes.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.router_name.cmp(&b.router_name))
    });

    for (port, mut routes) in tcp_routes_by_port {
        routes.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.router_name.cmp(&b.router_name))
        });
        let target_set = if routes.len() == 1
            && routes[0].rule.is_unconditional_wildcard()
            && routes[0].tls_mode == TcpTlsMode::None
            && routes[0].middlewares.is_empty()
        {
            let r = routes.pop().unwrap();
            TcpTargetSet {
                servers: r.servers,
                proxy_protocol: r.proxy_protocol,
                sticky_ip: r.sticky_ip,
                router_name: Some(r.router_name),
                entrypoint: Some(r.entrypoint),
                routes: Vec::new(),
            }
        } else {
            TcpTargetSet {
                servers: Vec::new(),
                proxy_protocol: None,
                sticky_ip: false,
                router_name: None,
                entrypoint: None,
                routes,
            }
        };
        state.tcp_ports.insert(port, target_set);
    }

    (state, https_passthrough_routes)
}

pub(crate) fn resolve_l4_entrypoint_port(
    ep: &str,
    prefix: &str,
    custom_map: &BTreeMap<String, u16>,
) -> Option<u16> {
    if let Some(&port) = custom_map.get(ep) {
        if port > 0 {
            return Some(port);
        }
    }
    parse_l4_entrypoint_port(ep, prefix)
}

pub(super) fn parse_l4_entrypoint_port(ep: &str, prefix: &str) -> Option<u16> {
    let parsed = if let Some(rest) = ep.strip_prefix(prefix) {
        rest.parse::<u16>().ok()
    } else {
        ep.rsplit_once('-').and_then(|(_, p)| p.parse::<u16>().ok())
    };
    parsed.filter(|&p| p > 0)
}
