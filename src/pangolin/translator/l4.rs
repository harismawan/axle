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

type CompiledTcpTransport =
    Result<Option<Arc<crate::proxy::l4::tcp::TcpUpstreamTransport>>, String>;

const MAX_L4_SERVICE_DEPTH: usize = 8;
/// Upper bound on expanded weighted L4 target slots so large weights cannot blow up memory.
const MAX_L4_WEIGHTED_TARGETS: usize = 1024;

pub(super) struct ResolvedL4Service {
    pub(super) servers: Vec<String>,
    pub(super) tls: bool,
    pub(super) transport: Option<(String, ProviderScope)>,
    pub(super) sticky: bool,
}

/// Expand `(weight, servers)` children into a smooth weighted round-robin schedule so each
/// child's share is `weight / sum(weights)`, split evenly across its servers.
pub(super) fn expand_weighted_l4_targets(children: &[(u32, Vec<String>)]) -> Vec<String> {
    use crate::util::{gcd_u128, lcm_u128};
    let live: Vec<&(u32, Vec<String>)> = children
        .iter()
        .filter(|(w, servers)| *w > 0 && !servers.is_empty())
        .collect();
    if live.is_empty() {
        return Vec::new();
    }
    let mut common: u128 = 1;
    let mut overflow = false;
    for (_, servers) in &live {
        match lcm_u128(common, servers.len() as u128) {
            Some(v) if v <= 1 << 40 => common = v,
            _ => {
                overflow = true;
                break;
            }
        }
    }
    let mut entries: Vec<(&String, u128)> = Vec::new();
    for (w, servers) in &live {
        let per_server = if overflow {
            ((*w as u128) * 1_000_000 / servers.len() as u128).max(1)
        } else {
            (*w as u128) * (common / servers.len() as u128)
        };
        for srv in servers {
            entries.push((srv, per_server.max(1)));
        }
    }
    let g = entries
        .iter()
        .map(|(_, w)| *w)
        .fold(0u128, |acc, w| if acc == 0 { w } else { gcd_u128(acc, w) })
        .max(1);
    for e in entries.iter_mut() {
        e.1 /= g;
    }
    let total: u128 = entries.iter().map(|(_, w)| *w).sum();
    let cap = MAX_L4_WEIGHTED_TARGETS.max(entries.len()) as u128;
    if total > cap {
        let scale = total.div_ceil(cap);
        for e in entries.iter_mut() {
            e.1 = (e.1 / scale).max(1);
        }
    }
    let total: i128 = entries.iter().map(|(_, w)| *w as i128).sum();
    let mut current: Vec<i128> = vec![0; entries.len()];
    let mut out = Vec::with_capacity(total as usize);
    for _ in 0..total {
        let mut best = 0usize;
        for (i, (_, w)) in entries.iter().enumerate() {
            current[i] += *w as i128;
            if current[i] > current[best] {
                best = i;
            }
        }
        current[best] -= total;
        out.push(entries[best].0.clone());
    }
    out
}

fn lookup_tcp_service<'a>(
    file_cfg: &'a TraefikDynamicConfig,
    http_cfg: &'a TraefikDynamicConfig,
    raw: &str,
    owner: ProviderScope,
) -> Option<(
    &'a crate::pangolin::traefik_types::TraefikTcpService,
    ProviderScope,
)> {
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
}

fn lookup_udp_service<'a>(
    file_cfg: &'a TraefikDynamicConfig,
    http_cfg: &'a TraefikDynamicConfig,
    raw: &str,
    owner: ProviderScope,
) -> Option<(
    &'a crate::pangolin::traefik_types::TraefikUdpService,
    ProviderScope,
)> {
    let lookup = |s: ProviderScope, name: &str| {
        match s {
            ProviderScope::File => file_cfg.udp.as_ref().and_then(|u| u.services.get(name)),
            ProviderScope::Http => http_cfg.udp.as_ref().and_then(|u| u.services.get(name)),
        }
        .map(|svc| (svc, s))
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
}

pub(super) fn resolve_tcp_service(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    svc: &crate::pangolin::traefik_types::TraefikTcpService,
    scope: ProviderScope,
    depth: usize,
) -> Result<ResolvedL4Service, String> {
    if depth > MAX_L4_SERVICE_DEPTH {
        return Err("cyclic or overly deep TCP weighted service reference".into());
    }
    match (&svc.load_balancer, &svc.weighted) {
        (Some(lb), None) => {
            let mut servers = Vec::with_capacity(lb.servers.len());
            let mut tls_flags = Vec::with_capacity(lb.servers.len());
            for srv in &lb.servers {
                let addr = srv.address.trim();
                if addr.is_empty() {
                    continue;
                }
                servers.push(addr.to_string());
                tls_flags.push(srv.tls == Some(true));
            }
            if servers.is_empty() {
                return Err("has no servers".into());
            }
            if tls_flags.iter().any(|t| *t != tls_flags[0]) {
                return Err("mixes TLS and plain-TCP servers".into());
            }
            Ok(ResolvedL4Service {
                servers,
                tls: tls_flags[0],
                transport: lb
                    .servers_transport
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(|t| (t.to_string(), scope)),
                sticky: lb.sticky.is_some(),
            })
        }
        (None, Some(weighted)) => {
            let mut children: Vec<(u32, ResolvedL4Service)> = Vec::new();
            for entry in &weighted.services {
                let w = entry.weight.unwrap_or(1);
                if w == 0 {
                    continue;
                }
                let Some((child, child_scope)) =
                    lookup_tcp_service(file_cfg, http_cfg, &entry.name, scope)
                else {
                    warn!(child = %entry.name, provider = scope.tag(), "TCP weighted service references unknown child; skipping child");
                    continue;
                };
                children.push((
                    w,
                    resolve_tcp_service(file_cfg, http_cfg, child, child_scope, depth + 1)?,
                ));
            }
            let Some((_, first)) = children.first() else {
                return Err("weighted service has no resolvable children".into());
            };
            let normalized_transport = |r: &ResolvedL4Service| {
                r.transport
                    .as_ref()
                    .map(|(n, s)| (strip_provider_suffix(n).to_string(), *s))
            };
            let first_transport = normalized_transport(first);
            if children
                .iter()
                .any(|(_, c)| c.tls != first.tls || normalized_transport(c) != first_transport)
            {
                return Err(
                    "weighted service mixes children with different serversTransport/TLS settings"
                        .into(),
                );
            }
            let tls = first.tls;
            let transport = first.transport.clone();
            let expanded: Vec<(u32, Vec<String>)> =
                children.into_iter().map(|(w, c)| (w, c.servers)).collect();
            let servers = expand_weighted_l4_targets(&expanded);
            if servers.is_empty() {
                return Err("weighted service has no servers".into());
            }
            Ok(ResolvedL4Service {
                servers,
                tls,
                transport,
                sticky: false,
            })
        }
        (Some(_), Some(_)) => Err("specifies both loadBalancer and weighted".into()),
        (None, None) => Err("has no loadBalancer or weighted".into()),
    }
}

pub(super) fn resolve_udp_service(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    svc: &crate::pangolin::traefik_types::TraefikUdpService,
    scope: ProviderScope,
    depth: usize,
) -> Result<ResolvedL4Service, String> {
    if depth > MAX_L4_SERVICE_DEPTH {
        return Err("cyclic or overly deep UDP weighted service reference".into());
    }
    match (&svc.load_balancer, &svc.weighted) {
        (Some(lb), None) => {
            let servers: Vec<String> = lb
                .servers
                .iter()
                .map(|s| s.address.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect();
            if servers.is_empty() {
                return Err("has no servers".into());
            }
            Ok(ResolvedL4Service {
                servers,
                tls: false,
                transport: None,
                sticky: lb.sticky.is_some(),
            })
        }
        (None, Some(weighted)) => {
            let mut children: Vec<(u32, Vec<String>)> = Vec::new();
            for entry in &weighted.services {
                let w = entry.weight.unwrap_or(1);
                if w == 0 {
                    continue;
                }
                let Some((child, child_scope)) =
                    lookup_udp_service(file_cfg, http_cfg, &entry.name, scope)
                else {
                    warn!(child = %entry.name, provider = scope.tag(), "UDP weighted service references unknown child; skipping child");
                    continue;
                };
                let resolved =
                    resolve_udp_service(file_cfg, http_cfg, child, child_scope, depth + 1)?;
                children.push((w, resolved.servers));
            }
            let servers = expand_weighted_l4_targets(&children);
            if servers.is_empty() {
                return Err("weighted service has no resolvable servers".into());
            }
            Ok(ResolvedL4Service {
                servers,
                tls: false,
                transport: None,
                sticky: false,
            })
        }
        (Some(_), Some(_)) => Err("specifies both loadBalancer and weighted".into()),
        (None, None) => Err("has no loadBalancer or weighted".into()),
    }
}

/// Compile a TCP `serversTransport` into runtime dial/TLS settings. Returns `Ok(None)` when the
/// transport only configures PROXY protocol (keeping the zero-overhead listener fast path).
pub(super) fn compile_tcp_upstream_transport(
    t: &TraefikTcpServersTransport,
    t_scope: ProviderScope,
    servers_use_tls: bool,
    opts: &TranslatorOptions,
) -> CompiledTcpTransport {
    use sha2::{Digest as _, Sha256};
    if !t.extra.is_empty() {
        let mut keys: Vec<&str> = t.extra.keys().map(String::as_str).collect();
        keys.sort_unstable();
        return Err(format!(
            "unsupported TCP serversTransport option(s) {keys:?}"
        ));
    }
    let parse_dur = |raw: &Option<String>, label: &str| -> Result<Option<Duration>, String> {
        match raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(None),
            Some(v) => parse_traefik_duration(v, true)
                .map(Some)
                .map_err(|e| format!("invalid {label} '{v}': {e}")),
        }
    };
    let dial_timeout = parse_dur(&t.dial_timeout, "dialTimeout")?.filter(|d| !d.is_zero());
    let keep_alive = parse_dur(&t.dial_keep_alive, "dialKeepAlive")?;
    let termination_delay = match t
        .termination_delay
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(v) if v.starts_with('-') => None,
        Some(v) => Some(
            parse_traefik_duration(v, true)
                .map_err(|e| format!("invalid terminationDelay '{v}': {e}"))?,
        ),
    };
    let mut fp = Sha256::new();
    fp.update(format!("{dial_timeout:?}|{keep_alive:?}|{termination_delay:?}|").as_bytes());

    let tls = if servers_use_tls {
        let tcfg = t.tls.clone().unwrap_or_default();
        if !tcfg.extra.is_empty() {
            let mut keys: Vec<&str> = tcfg.extra.keys().map(String::as_str).collect();
            keys.sort_unstable();
            return Err(format!(
                "unsupported serversTransport.tls option(s) {keys:?}"
            ));
        }
        if tcfg
            .peer_cert_uri
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
        {
            return Err("serversTransport.tls.peerCertURI is not supported".into());
        }
        let mut ca_files = Vec::new();
        let mut ca_pems = Vec::new();
        for raw in &tcfg.root_cas {
            let entry = raw.trim();
            if entry.is_empty() {
                return Err("empty serversTransport.tls.rootCAs entry".into());
            }
            if entry.contains("-----BEGIN ") {
                ca_pems.push(entry.to_string());
                fp.update(entry.as_bytes());
            } else if t_scope == ProviderScope::Http {
                return Err(
                    "remote @http serversTransport.tls.rootCAs may only contain inline PEM".into(),
                );
            } else {
                let bytes = crate::tls::read_bounded_tls_file(
                    entry,
                    "serversTransport.tls.rootCAs",
                    crate::tls::MAX_TLS_FILE_BYTES,
                )
                .map_err(|e| e.to_string())?;
                fp.update(&bytes);
                ca_files.push(entry.to_string());
            }
        }
        let (client_cert_file, client_key_file) = match tcfg.certificates.first() {
            Some(_) if t_scope == ProviderScope::Http => {
                return Err("remote @http serversTransport.tls.certificates is disallowed".into());
            }
            Some(c) => {
                let (cf, kf) = (c.cert_file.trim(), c.key_file.trim());
                super::services::validate_transport_client_cert_pair(cf, kf)?;
                fp.update(cf.as_bytes());
                fp.update(kf.as_bytes());
                (Some(cf.to_string()), Some(kf.to_string()))
            }
            None => (None, None),
        };
        let server_name = match tcfg
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sn) => Some(
                rustls::pki_types::ServerName::try_from(sn.to_string())
                    .map_err(|e| format!("invalid serversTransport.tls.serverName '{sn}': {e}"))?,
            ),
            None => None,
        };
        let has_custom_cas = !ca_files.is_empty() || !ca_pems.is_empty();
        let insecure = tcfg
            .insecure_skip_verify
            .unwrap_or(!has_custom_cas && opts.insecure_skip_verify);
        fp.update(format!("tls|{server_name:?}|{insecure}").as_bytes());
        let client_cfg = crate::proxy::l7::client::build_custom_tls_config(&BackendTlsConfig {
            ca_file: None,
            ca_files,
            ca_pems,
            client_cert_file,
            client_key_file,
            server_name: None,
            insecure_skip_verify: insecure,
        })
        .map_err(|e| e.to_string())?;
        Some(crate::proxy::l4::tcp::TcpUpstreamTls {
            connector: tokio_rustls::TlsConnector::from(Arc::new(client_cfg)),
            server_name,
        })
    } else {
        None
    };

    if dial_timeout.is_none()
        && keep_alive.is_none()
        && termination_delay.is_none()
        && tls.is_none()
    {
        return Ok(None);
    }
    let digest = fp.finalize();
    Ok(Some(Arc::new(
        crate::proxy::l4::tcp::TcpUpstreamTransport {
            dial_timeout,
            keep_alive,
            termination_delay,
            tls,
            fingerprint: digest.iter().map(|b| format!("{b:02x}")).collect(),
        },
    )))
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

    let mut transport_cache: HashMap<(String, &'static str, bool), CompiledTcpTransport> =
        HashMap::new();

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
                let Some((svc, svc_scope)) =
                    lookup_tcp_service(file_cfg, http_cfg, &router.service, scope)
                else {
                    tcp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("the service \"{}\" does not exist", router.service));
                    continue;
                };
                let resolved = match resolve_tcp_service(file_cfg, http_cfg, svc, svc_scope, 0) {
                    Ok(r) => r,
                    Err(e) => {
                        tcp_router_errors
                            .entry(qualified_name)
                            .or_default()
                            .push(format!("service \"{}\" {e}", router.service));
                        continue;
                    }
                };
                let servers = resolved.servers;
                let sticky_ip = resolved.sticky;

                let resolved_transport = resolved
                    .transport
                    .as_ref()
                    .and_then(|(t_name, t_owner)| reg.resolve_tcp_transport(t_name, *t_owner));
                let proxy_protocol = match (&resolved.transport, resolved_transport) {
                    (_, Some((t, _))) => match t.proxy_protocol.as_ref().map(|p| p.version) {
                        Some(1) => Some(ProxyProtocolOutVersion::V1),
                        Some(2) => Some(ProxyProtocolOutVersion::V2),
                        _ => None,
                    },
                    (Some((t_name, _)), None) => {
                        let clean = strip_provider_suffix(t_name);
                        if clean.ends_with("v2") {
                            Some(ProxyProtocolOutVersion::V2)
                        } else if clean.ends_with("v1") {
                            Some(ProxyProtocolOutVersion::V1)
                        } else {
                            None
                        }
                    }
                    (None, None) => None,
                };
                let transport = match resolved_transport {
                    Some((t, t_scope)) => {
                        let key = (
                            strip_provider_suffix(&resolved.transport.as_ref().unwrap().0)
                                .to_string(),
                            t_scope.tag(),
                            resolved.tls,
                        );
                        transport_cache
                            .entry(key)
                            .or_insert_with(|| {
                                compile_tcp_upstream_transport(t, t_scope, resolved.tls, opts)
                            })
                            .clone()
                    }
                    None if resolved.tls => compile_tcp_upstream_transport(
                        &TraefikTcpServersTransport::default(),
                        svc_scope,
                        true,
                        opts,
                    ),
                    None => Ok(None),
                };
                let transport = match transport {
                    Ok(t) => t,
                    Err(e) => {
                        warn!(router = %router_name, provider = scope.tag(), error = %e, "invalid TCP serversTransport; failing closed");
                        tcp_router_errors
                            .entry(qualified_name)
                            .or_default()
                            .push(format!("invalid TCP serversTransport: {e}"));
                        continue;
                    }
                };

                let tls_mode = match &router.tls {
                    None => TcpTlsMode::None,
                    Some(t) if t.passthrough => TcpTlsMode::Passthrough,
                    Some(_) => TcpTlsMode::Terminate,
                };
                if tls_mode == TcpTlsMode::Passthrough
                    && transport.as_ref().is_some_and(|t| t.tls.is_some())
                {
                    tcp_router_errors.entry(qualified_name).or_default().push(
                        "tls.passthrough cannot be combined with TLS upstream servers".into(),
                    );
                    continue;
                }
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
                                    sticky_ip,
                                    tls_mode: TcpTlsMode::Passthrough,
                                    tls_auth: TcpRouteTlsAuth::InheritDefault,
                                    middlewares: compiled_mws.clone(),
                                    transport: transport.clone(),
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
                                sticky_ip,
                                tls_mode,
                                tls_auth: tls_auth.clone(),
                                middlewares: compiled_mws.clone(),
                                transport: transport.clone(),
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
                let Some((svc, svc_scope)) =
                    lookup_udp_service(file_cfg, http_cfg, &router.service, scope)
                else {
                    udp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("the service \"{}\" does not exist", router.service));
                    continue;
                };
                let resolved = match resolve_udp_service(file_cfg, http_cfg, svc, svc_scope, 0) {
                    Ok(r) => r,
                    Err(e) => {
                        udp_router_errors
                            .entry(qualified_name)
                            .or_default()
                            .push(format!("service \"{}\" {e}", router.service));
                        continue;
                    }
                };
                let servers = resolved.servers;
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
                            sticky_ip: resolved.sticky,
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
            && routes[0].transport.is_none()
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
