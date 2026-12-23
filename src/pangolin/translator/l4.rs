use super::*;
use crate::proxy::l4::L4Weights;
use crate::tls::TlsServerOptions;
use std::cell::RefCell;
use std::rc::Rc;

fn compile_tcp_ip_allow_list(source_range: &[String]) -> Result<Arc<IpSet>, String> {
    if source_range.is_empty() {
        return Err("ipAllowList/ipWhiteList has empty sourceRange".into());
    }
    source_range
        .iter()
        .map(|raw| {
            let trimmed = raw.trim();
            if let Ok(n) = trimmed.parse::<IpNet>() {
                Ok(canonicalize_ip_net(n))
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                Ok(IpNet::from(ip.to_canonical()))
            } else {
                Err(format!(
                    "ipAllowList/ipWhiteList contains invalid IP/CIDR '{}'",
                    clip(raw, 128)
                ))
            }
        })
        .collect::<Result<IpSet, _>>()
        .map(Arc::new)
}

pub(super) fn compile_tcp_middlewares(
    mw_refs: &[String],
    owner: ProviderScope,
    reg: &ScopedRegistry<'_>,
    router_name: &str,
    inflight_cache: &mut HashMap<(String, String), Arc<TcpInFlightLimiter>>,
) -> Arc<[CompiledTcpMiddleware]> {
    let mut problems = ProblemLog::default();
    let mut reject = |mw_ref: &str, kind: &'static str, error: &str| {
        if problems.should_log(mw_ref, kind) {
            warn!(
                router = %clip(router_name, 256),
                provider = owner.tag(),
                middleware = %clip(mw_ref, 128),
                kind,
                error = %clip(error, 512),
                "invalid TCP middleware; failing closed"
            );
        }
        CompiledTcpMiddleware::RejectAll
    };
    if mw_refs.len() > MAX_ROUTER_MIDDLEWARES {
        let error = format!(
            "{} references (at most {MAX_ROUTER_MIDDLEWARES} are allowed)",
            mw_refs.len()
        );
        return Arc::new([reject("(all middlewares)", "middleware", &error)]);
    }
    let mut out = Vec::with_capacity(mw_refs.len());
    // Checking one list again for a connection cannot change the outcome. `inFlightConn` is
    // different: each use counts the connection.
    let mut used_lists = std::collections::HashSet::new();
    for mw_ref in mw_refs {
        let Some((mw, mw_scope, mw_name)) = reg.resolve_tcp_middleware(mw_ref, owner) else {
            out.push(reject(mw_ref, "middleware", "could not be resolved"));
            continue;
        };
        if !mw.extra.is_empty() {
            let keys = reg
                .shared
                .unknown_keys
                .get(&mw.extra, || abbreviate_keys(mw.extra.keys()).into());
            out.push(reject(
                mw_ref,
                "middleware",
                &format!("unsupported type(s) {keys:?}"),
            ));
            continue;
        }
        let mut matched_any = false;
        for list in mw.ip_allow_list.iter().chain(&mw.ip_white_list) {
            matched_any = true;
            let nets = reg
                .shared
                .tcp_ip_allow_lists
                .compile(list, || compile_tcp_ip_allow_list(&list.source_range));
            match nets {
                Ok(nets) if used_lists.insert(Arc::as_ptr(&nets)) => {
                    out.push(CompiledTcpMiddleware::IpAllowList(nets));
                }
                Ok(_) => {}
                Err(e) => out.push(reject(mw_ref, "ipAllowList", &e)),
            }
        }
        if let Some(ref ifc) = mw.in_flight_conn {
            matched_any = true;
            if ifc.amount == 0 {
                out.push(reject(mw_ref, "inFlightConn", "amount is 0"));
            } else {
                let kept = &reg.kept.tcp_in_flight;
                let counts = kept.take_over(mw_scope, &mw_name, Default::default(), |_, _| true);
                let limiter = inflight_cache
                    .entry((mw_scope.tag().to_string(), mw_name))
                    .or_insert_with(|| Arc::new(TcpInFlightLimiter::new(ifc.amount, counts)));
                out.push(CompiledTcpMiddleware::InFlightConn(Arc::clone(limiter)));
            }
        }
        if !matched_any {
            out.push(reject(mw_ref, "middleware", "no recognized configuration"));
        }
    }
    problems.finish(router_name, owner);
    out.into()
}

fn resolve_tcp_route_tls(
    explicit_opt: Option<&str>,
    owner: ProviderScope,
    reg: &ScopedRegistry<'_>,
    router_name: &str,
    default_options: &Arc<TlsServerOptions>,
) -> (TcpRouteTlsAuth, Arc<TlsServerOptions>) {
    let default = || (TcpRouteTlsAuth::InheritDefault, Arc::clone(default_options));
    let trimmed = explicit_opt.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        None => default(),
        Some(raw) if raw.eq_ignore_ascii_case("default") => default(),
        Some(raw) => {
            let Some((opt, opt_scope)) = reg.resolve_tls_option(raw, owner) else {
                warn!(
                    router = %router_name,
                    option = %clip(raw, 128),
                    provider = owner.tag(),
                    "TCP router references unknown tls.options; failing closed"
                );
                return (TcpRouteTlsAuth::FailClosed, Arc::default());
            };
            let compiled = shared_tls_option(opt, opt_scope, raw, reg);
            (compiled.tcp_auth.clone(), Arc::clone(&compiled.options))
        }
    }
}

type CompiledTcpTransport =
    Result<Option<Arc<crate::proxy::l4::tcp::TcpUpstreamTransport>>, TcpTransportError>;

#[derive(Debug, Clone)]
pub(super) struct TcpTransportError {
    message: String,
    /// The settings are fine, but a certificate or key file cannot be loaded, perhaps only while it
    /// is being replaced.
    local_files: bool,
}

impl From<String> for TcpTransportError {
    fn from(message: String) -> Self {
        Self {
            message,
            local_files: false,
        }
    }
}

const MAX_L4_SERVICE_DEPTH: usize = 8;
/// Distinct server addresses one weighted service may resolve to.
const MAX_L4_WEIGHTED_TARGETS: usize = 1024;
/// Longest accepted `host:port` (a DNS name is at most 253 bytes).
const MAX_L4_ADDRESS_BYTES: usize = 512;

pub(super) struct ResolvedL4Service {
    pub(super) servers: Arc<[String]>,
    /// Per-server weights for `weighted` services (`None` = plain round-robin).
    pub(super) weights: Option<Arc<L4Weights>>,
    pub(super) tls: bool,
    pub(super) transport: Option<L4TransportRef>,
    pub(super) sticky: bool,
}

/// `serversTransport` reference together with the provider it resolved in (`None` = unknown).
#[derive(Clone, PartialEq, Eq)]
pub(super) struct L4TransportRef {
    pub(super) name: String,
    pub(super) owner: ProviderScope,
    pub(super) resolved_in: Option<ProviderScope>,
}

impl L4TransportRef {
    fn same_target(&self, other: &Self) -> bool {
        self.resolved_in == other.resolved_in
            && strip_provider_suffix(&self.name) == strip_provider_suffix(&other.name)
    }
}

/// Merge weighted children into distinct servers with relative weights: each child receives
/// `weight / sum(weights)`, divided among its servers by their own weights.
pub(super) fn merge_weighted_l4_children(
    children: &[(u32, Rc<ResolvedL4Service>)],
) -> Result<(Vec<String>, Vec<u32>), String> {
    use crate::util::{gcd_u128, lcm_u128};
    // Keeps `child weight * server weight * factor`, summed over all targets, within `u128`.
    const MAX_COMMON: u128 = 1 << 50;

    let sums: Vec<u128> = children
        .iter()
        .map(|(_, c)| match &c.weights {
            Some(w) => w.weights().iter().map(|&x| u128::from(x)).sum(),
            None => c.servers.len() as u128,
        })
        .collect();
    let common = sums
        .iter()
        .try_fold(1u128, |acc, &s| {
            lcm_u128(acc, s).filter(|v| *v <= MAX_COMMON)
        })
        .unwrap_or(MAX_COMMON);

    let mut index: HashMap<&str, usize> = HashMap::new();
    let mut servers: Vec<String> = Vec::new();
    let mut raw: Vec<u128> = Vec::new();
    for ((child_weight, child), sum) in children.iter().zip(sums) {
        let factor = (common / sum.max(1)).max(1);
        for (i, server) in child.servers.iter().enumerate() {
            let own = child
                .weights
                .as_ref()
                .map_or(1, |w| u128::from(w.weights()[i]));
            let share = u128::from(*child_weight) * own * factor;
            match index.get(server.as_str()) {
                Some(&at) => raw[at] += share,
                None => {
                    if servers.len() >= MAX_L4_WEIGHTED_TARGETS {
                        return Err(format!(
                            "weighted service exceeds {MAX_L4_WEIGHTED_TARGETS} distinct servers"
                        ));
                    }
                    index.insert(server, servers.len());
                    servers.push(server.clone());
                    raw.push(share);
                }
            }
        }
    }
    let gcd = raw.iter().copied().fold(0, gcd_u128).max(1);
    let max = raw.iter().copied().max().unwrap_or(1) / gcd;
    let scale = max.div_ceil(u128::from(u32::MAX)).max(1);
    let weights = raw
        .into_iter()
        .map(|w| u32::try_from((w / gcd / scale).max(1)).unwrap_or(u32::MAX))
        .collect();
    Ok((servers, weights))
}

/// Services resolved so far in this translation, by address, so that all routers and ports share
/// their server lists and weights.
type SharedL4Services = RefCell<HashMap<*const (), Rc<ResolvedL4Service>>>;

/// Per-router resolution state. Every router is charged for what it references, no matter which
/// router came first, but the result is taken from `shared` if it is there.
struct L4ResolveCtx<'a> {
    file_cfg: &'a TraefikDynamicConfig,
    http_cfg: &'a TraefikDynamicConfig,
    reg: &'a ScopedRegistry<'a>,
    budget: ResolutionBudget<'a>,
    resolved: RefCell<HashMap<*const (), Rc<ResolvedL4Service>>>,
    shared: &'a SharedL4Services,
}

impl L4ResolveCtx<'_> {
    fn charge(&self, units: usize, bytes: usize) -> Result<(), String> {
        if self.budget.charge(units, bytes) {
            Ok(())
        } else {
            Err("expands to too much configuration".into())
        }
    }

    fn enter(
        &self,
        depth: usize,
        servers: &[crate::pangolin::traefik_types::TraefikL4Server],
        weighted: Option<&crate::pangolin::traefik_types::TraefikL4WeightedService>,
    ) -> Result<(), String> {
        if depth > MAX_L4_SERVICE_DEPTH {
            return Err("cyclic or overly deep weighted service reference".into());
        }
        let children = weighted.map_or(&[][..], |w| &w.services);
        self.charge(1 + servers.len() + children.len(), 0)?;
        if servers
            .iter()
            .any(|s| s.address.trim().len() > MAX_L4_ADDRESS_BYTES)
        {
            return Err(format!(
                "has a server address longer than {MAX_L4_ADDRESS_BYTES} bytes"
            ));
        }
        self.charge(
            0,
            servers.iter().map(|s| s.address.len()).sum::<usize>()
                + children.iter().map(|c| c.name.len()).sum::<usize>(),
        )
    }

    /// Charge every reference to a weighted child for the servers it contributes.
    fn charge_children(&self, children: &[(u32, Rc<ResolvedL4Service>)]) -> Result<(), String> {
        children
            .iter()
            .try_for_each(|(_, child)| self.charge(child.servers.len(), 0))
    }

    /// Finish the service at `key`, whose costs have been charged.
    fn finish(
        &self,
        key: *const (),
        resolve: impl FnOnce() -> Result<ResolvedL4Service, String>,
    ) -> Result<Rc<ResolvedL4Service>, String> {
        let hit = self.shared.borrow().get(&key).cloned();
        let resolved = match hit {
            Some(resolved) => resolved,
            None => Rc::new(resolve()?),
        };
        for memo in [self.shared, &self.resolved] {
            memo.borrow_mut().insert(key, Rc::clone(&resolved));
        }
        Ok(resolved)
    }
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

fn resolve_tcp_service(
    ctx: &L4ResolveCtx<'_>,
    (svc, scope): (
        &crate::pangolin::traefik_types::TraefikTcpService,
        ProviderScope,
    ),
    depth: usize,
) -> Result<Rc<ResolvedL4Service>, String> {
    let key = std::ptr::from_ref(svc).cast::<()>();
    if let Some(hit) = ctx.resolved.borrow().get(&key) {
        return Ok(Rc::clone(hit));
    }
    ctx.enter(
        depth,
        svc.load_balancer.as_ref().map_or(&[], |lb| &lb.servers),
        svc.weighted.as_ref(),
    )?;
    match (&svc.load_balancer, &svc.weighted) {
        (Some(lb), None) => ctx.finish(key, || {
            let live = || lb.servers.iter().filter(|s| !s.address.trim().is_empty());
            let servers: Arc<[String]> = live().map(|s| s.address.trim().to_string()).collect();
            if servers.is_empty() {
                return Err("has no servers".into());
            }
            let tls = live().any(|s| s.tls == Some(true));
            if tls && live().any(|s| s.tls != Some(true)) {
                return Err("mixes TLS and plain-TCP servers".into());
            }
            if lb
                .servers_transport
                .as_ref()
                .is_some_and(|t| t.len() > MAX_L4_ADDRESS_BYTES)
            {
                return Err("has an overlong serversTransport name".into());
            }
            let transport = lb
                .servers_transport
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(|t| L4TransportRef {
                    name: t.to_string(),
                    owner: scope,
                    resolved_in: ctx.reg.resolve_tcp_transport(t, scope).map(|(_, s)| s),
                });
            Ok(ResolvedL4Service {
                servers,
                weights: None,
                tls,
                transport,
                sticky: lb.sticky.is_some(),
            })
        }),
        (None, Some(weighted)) => {
            let mut children: Vec<(u32, Rc<ResolvedL4Service>)> = Vec::new();
            for entry in &weighted.services {
                let w = entry.weight.unwrap_or(1);
                if w == 0 {
                    continue;
                }
                let child = lookup_tcp_service(ctx.file_cfg, ctx.http_cfg, &entry.name, scope)
                    .ok_or_else(|| {
                        format!("references unknown service \"{}\"", clip(&entry.name, 128))
                    })?;
                children.push((w, resolve_tcp_service(ctx, child, depth + 1)?));
            }
            let Some((_, first)) = children.first() else {
                return Err("weighted service has no children".into());
            };
            let compatible = |c: &Rc<ResolvedL4Service>| {
                Rc::ptr_eq(c, first)
                    || c.tls == first.tls
                        && match (&c.transport, &first.transport) {
                            (Some(a), Some(b)) => a.same_target(b),
                            (None, None) => true,
                            _ => false,
                        }
            };
            if !children.iter().all(|(_, c)| compatible(c)) {
                return Err(
                    "weighted service mixes children with different serversTransport/TLS settings"
                        .into(),
                );
            }
            ctx.charge_children(&children)?;
            ctx.finish(key, || {
                let (servers, weights) = merge_weighted_l4_children(&children)?;
                Ok(ResolvedL4Service {
                    servers: servers.into(),
                    weights: Some(Arc::new(L4Weights::new(weights))),
                    tls: first.tls,
                    transport: first.transport.clone(),
                    sticky: false,
                })
            })
        }
        (Some(_), Some(_)) => Err("specifies both loadBalancer and weighted".into()),
        (None, None) => Err("has no loadBalancer or weighted".into()),
    }
}

fn resolve_udp_service(
    ctx: &L4ResolveCtx<'_>,
    (svc, scope): (
        &crate::pangolin::traefik_types::TraefikUdpService,
        ProviderScope,
    ),
    depth: usize,
) -> Result<Rc<ResolvedL4Service>, String> {
    let key = std::ptr::from_ref(svc).cast::<()>();
    if let Some(hit) = ctx.resolved.borrow().get(&key) {
        return Ok(Rc::clone(hit));
    }
    ctx.enter(
        depth,
        svc.load_balancer.as_ref().map_or(&[], |lb| &lb.servers),
        svc.weighted.as_ref(),
    )?;
    let udp = |servers: Arc<[String]>, weights, sticky| {
        if servers.is_empty() {
            return Err("has no servers".to_string());
        }
        Ok(ResolvedL4Service {
            servers,
            weights,
            tls: false,
            transport: None,
            sticky,
        })
    };
    match (&svc.load_balancer, &svc.weighted) {
        (Some(lb), None) => ctx.finish(key, || {
            let servers = lb
                .servers
                .iter()
                .map(|s| s.address.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect();
            udp(servers, None, lb.sticky.is_some())
        }),
        (None, Some(weighted)) => {
            let mut children: Vec<(u32, Rc<ResolvedL4Service>)> = Vec::new();
            for entry in &weighted.services {
                let w = entry.weight.unwrap_or(1);
                if w == 0 {
                    continue;
                }
                let child = lookup_udp_service(ctx.file_cfg, ctx.http_cfg, &entry.name, scope)
                    .ok_or_else(|| {
                        format!("references unknown service \"{}\"", clip(&entry.name, 128))
                    })?;
                children.push((w, resolve_udp_service(ctx, child, depth + 1)?));
            }
            ctx.charge_children(&children)?;
            ctx.finish(key, || {
                let (servers, weights) = merge_weighted_l4_children(&children)?;
                udp(
                    servers.into(),
                    Some(Arc::new(L4Weights::new(weights))),
                    false,
                )
            })
        }
        (Some(_), Some(_)) => Err("specifies both loadBalancer and weighted".into()),
        (None, None) => Err("has no loadBalancer or weighted".into()),
    }
}

/// Record why an L4 router is not served. `reason` may quote values shared by many routers.
fn reject_l4_router(
    errors: &mut HashMap<String, Vec<String>>,
    protocol: &str,
    qualified_name: String,
    reason: &str,
) {
    let reason = clip(reason, 512);
    warn!(router = %qualified_name, protocol, error = %reason, "L4 router rejected");
    errors
        .entry(qualified_name)
        .or_default()
        .push(reason.to_string());
}

/// Compile a TCP `serversTransport` into runtime dial/TLS settings. Returns `Ok(None)` when the
/// transport only configures PROXY protocol (keeping the zero-overhead listener fast path).
pub(super) fn compile_tcp_upstream_transport(
    t: &TraefikTcpServersTransport,
    t_scope: ProviderScope,
    servers_use_tls: bool,
    opts: &TranslatorOptions,
    identities: &ClientIdentities,
) -> CompiledTcpTransport {
    use sha2::{Digest as _, Sha256};
    if !t.extra.is_empty() {
        return Err(format!(
            "unsupported TCP serversTransport option(s) {:?}",
            abbreviate_keys(t.extra.keys())
        )
        .into());
    }
    let parse_dur = |raw: &Option<String>, label: &str| -> Result<Option<Duration>, String> {
        match raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(None),
            Some(v) => parse_traefik_duration(v, true)
                .map(Some)
                .map_err(|e| format!("invalid {label} '{}': {e}", clip(v, 128))),
        }
    };
    let dial_timeout = parse_dur(&t.dial_timeout, "dialTimeout")?.filter(|d| !d.is_zero());
    // Go treats a negative keep-alive as "disabled", which is also Axle's default.
    let keep_alive = match t.dial_keep_alive.as_deref().map(str::trim) {
        Some(v) if v.starts_with('-') => None,
        _ => parse_dur(&t.dial_keep_alive, "dialKeepAlive")?,
    };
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
                .map_err(|e| format!("invalid terminationDelay '{}': {e}", clip(v, 128)))?,
        ),
    };
    let mut fp = Sha256::new();
    fp.update(format!("{dial_timeout:?}|{keep_alive:?}|{termination_delay:?}|").as_bytes());

    let file_error = |message: String| TcpTransportError {
        message,
        local_files: true,
    };
    let tls = if servers_use_tls {
        let tcfg = t.tls.clone().unwrap_or_default();
        if !tcfg.extra.is_empty() {
            return Err(format!(
                "unsupported serversTransport.tls option(s) {:?}",
                abbreviate_keys(tcfg.extra.keys())
            )
            .into());
        }
        if tcfg
            .peer_cert_uri
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
        {
            return Err("serversTransport.tls.peerCertURI is not supported"
                .to_string()
                .into());
        }
        let mut ca_files = Vec::new();
        let mut ca_pems = Vec::new();
        for raw in &tcfg.root_cas {
            let entry = raw.trim();
            if entry.is_empty() {
                return Err("empty serversTransport.tls.rootCAs entry"
                    .to_string()
                    .into());
            }
            if entry.contains("-----BEGIN ") {
                crate::tls::load_root_cert_store_from_bytes(
                    entry.as_bytes(),
                    "inline rootCA",
                    "serversTransport.tls.rootCAs",
                )
                .map_err(|e| e.to_string())?;
                ca_pems.push(entry.to_string());
                fp.update(entry.as_bytes());
            } else if t_scope == ProviderScope::Http {
                return Err(
                    "remote @http serversTransport.tls.rootCAs may only contain inline PEM"
                        .to_string()
                        .into(),
                );
            } else {
                let bytes = crate::tls::read_bounded_tls_file(
                    entry,
                    "serversTransport.tls.rootCAs",
                    crate::tls::MAX_TLS_FILE_BYTES,
                )
                .map_err(|e| file_error(e.to_string()))?;
                fp.update(&bytes);
                ca_files.push(entry.to_string());
            }
        }
        let client_identity = match tcfg.certificates.first() {
            Some(_) if t_scope == ProviderScope::Http => {
                return Err(
                    "remote @http serversTransport.tls.certificates is disallowed"
                        .to_string()
                        .into(),
                );
            }
            Some(c) => {
                let (cf, kf) = (c.cert_file.trim(), c.key_file.trim());
                let are_paths = [cf, kf]
                    .iter()
                    .all(|p| !p.is_empty() && !p.contains("-----BEGIN"));
                let identity = identities.load(cf, kf).map_err(|e| TcpTransportError {
                    message: e.message().to_string(),
                    local_files: are_paths,
                })?;
                fp.update(identity.digest());
                Some(identity)
            }
            None => None,
        };
        let server_name = match tcfg
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sn) => Some(
                rustls::pki_types::ServerName::try_from(sn.to_string()).map_err(|e| {
                    format!(
                        "invalid serversTransport.tls.serverName '{}': {e}",
                        clip(sn, 128)
                    )
                })?,
            ),
            None => None,
        };
        let has_custom_cas = !ca_files.is_empty() || !ca_pems.is_empty();
        let uses_files = !ca_files.is_empty() || client_identity.is_some();
        let insecure = tcfg
            .insecure_skip_verify
            .unwrap_or(!has_custom_cas && opts.insecure_skip_verify);
        fp.update(format!("tls|{server_name:?}|{insecure}").as_bytes());
        let client_cfg = crate::proxy::l7::client::build_custom_tls_config(&BackendTlsConfig {
            ca_files,
            ca_pems: ca_pems.into(),
            client_identity,
            insecure_skip_verify: insecure,
            ..Default::default()
        })
        .map_err(|e| TcpTransportError {
            message: e.to_string(),
            local_files: uses_files,
        })?;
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

/// Warn once per router about the entry points it could not be bound to.
fn warn_unbound_entrypoints(protocol: &str, router_name: &str, unbound: &BTreeSet<&str>) {
    if !unbound.is_empty() {
        warn!(
            router = %clip(router_name, 256),
            protocol,
            count = unbound.len(),
            entrypoints = ?abbreviate_keys(unbound),
            "ignoring entry points without valid port number or --tcp-entrypoint/--udp-entrypoint mapping"
        );
    }
}

pub(super) fn translate_l4_state(
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    default_tls_options: &Arc<TlsServerOptions>,
    cert_orders: &mut BTreeSet<DesiredCertOrder>,
    tcp_router_errors: &mut HashMap<String, Vec<String>>,
    udp_router_errors: &mut HashMap<String, Vec<String>>,
) -> (L4DesiredState, Vec<TcpRoute>) {
    let (file_cfg, http_cfg) = (reg.file, reg.http);
    let mut state = L4DesiredState::default();
    let mut tcp_routes_by_port: BTreeMap<u16, Vec<TcpRoute>> = BTreeMap::new();
    let mut https_passthrough_routes: Vec<TcpRoute> = Vec::new();
    let mut inflight_cache: HashMap<(String, String), Arc<TcpInFlightLimiter>> = HashMap::new();

    let mut transport_cache: HashMap<(String, &'static str, bool), CompiledTcpTransport> =
        HashMap::new();
    let shared_services = SharedL4Services::default();
    // For servers with `tls: true` and no transport of their own.
    let default_tls_transport = std::cell::OnceCell::new();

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
                    Ok(r) => Arc::new(r),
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
                    reject_l4_router(
                        tcp_router_errors,
                        "tcp",
                        qualified_name,
                        &missing_service_error(&router.service),
                    );
                    continue;
                };
                let resolve_ctx = L4ResolveCtx {
                    file_cfg,
                    http_cfg,
                    reg,
                    budget: reg.service_budget(scope),
                    resolved: RefCell::default(),
                    shared: &shared_services,
                };
                let resolved = match resolve_tcp_service(&resolve_ctx, (svc, svc_scope), 0) {
                    Ok(r) => r,
                    Err(e) => {
                        let name = clip(&router.service, 128);
                        reject_l4_router(
                            tcp_router_errors,
                            "tcp",
                            qualified_name,
                            &format!("service \"{name}\" {e}"),
                        );
                        continue;
                    }
                };
                let sticky_ip = resolved.sticky;

                let resolved_transport = resolved
                    .transport
                    .as_ref()
                    .and_then(|t| reg.resolve_tcp_transport(&t.name, t.owner));
                let unresolved_name = resolved
                    .transport
                    .as_ref()
                    .filter(|_| resolved_transport.is_none())
                    .map(|t| strip_provider_suffix(&t.name));
                // Dialing TLS with default trust settings would silently drop the custom CAs or
                // client certificate the operator meant to use.
                if let Some(name) =
                    unresolved_name.filter(|n| resolved.tls && !n.eq_ignore_ascii_case("default"))
                {
                    reject_l4_router(
                        tcp_router_errors,
                        "tcp",
                        qualified_name,
                        &format!(
                            "the serversTransport \"{}\" does not exist",
                            clip(name, 128)
                        ),
                    );
                    continue;
                }
                let proxy_protocol = match (resolved_transport, unresolved_name) {
                    (Some((t, _)), _) => match t.proxy_protocol.as_ref().map(|p| p.version) {
                        Some(1) => Some(ProxyProtocolOutVersion::V1),
                        Some(2) => Some(ProxyProtocolOutVersion::V2),
                        _ => None,
                    },
                    (None, Some(name)) if name.ends_with("v2") => Some(ProxyProtocolOutVersion::V2),
                    (None, Some(name)) if name.ends_with("v1") => Some(ProxyProtocolOutVersion::V1),
                    (None, _) => None,
                };
                let transport = match resolved_transport {
                    Some((t, t_scope)) => {
                        let key = (
                            strip_provider_suffix(&resolved.transport.as_ref().unwrap().name)
                                .to_string(),
                            t_scope.tag(),
                            resolved.tls,
                        );
                        transport_cache
                            .entry(key)
                            .or_insert_with(|| {
                                compile_tcp_upstream_transport(
                                    t,
                                    t_scope,
                                    resolved.tls,
                                    opts,
                                    &reg.kept.identities,
                                )
                            })
                            .clone()
                    }
                    None if resolved.tls => default_tls_transport
                        .get_or_init(|| {
                            let settings = TraefikTcpServersTransport::default();
                            compile_tcp_upstream_transport(
                                &settings,
                                svc_scope,
                                true,
                                opts,
                                &reg.kept.identities,
                            )
                        })
                        .clone(),
                    None => Ok(None),
                };
                let tls_mode = match &router.tls {
                    None => TcpTlsMode::None,
                    Some(t) if t.passthrough => TcpTlsMode::Passthrough,
                    Some(_) => TcpTlsMode::Terminate,
                };
                if tls_mode == TcpTlsMode::Passthrough && resolved.tls {
                    tcp_router_errors.entry(qualified_name).or_default().push(
                        "tls.passthrough cannot be combined with TLS upstream servers".into(),
                    );
                    continue;
                }
                let mut files_missing = false;
                let transport = match transport {
                    Ok(t) => t,
                    Err(e) => {
                        reject_l4_router(
                            tcp_router_errors,
                            "tcp",
                            qualified_name.clone(),
                            &format!("invalid TCP serversTransport: {}", e.message),
                        );
                        if !e.local_files {
                            continue;
                        }
                        files_missing = true;
                        None
                    }
                };
                let (tls_auth, tcp_tls_opts) = if tls_mode == TcpTlsMode::Terminate {
                    resolve_tcp_route_tls(
                        router.tls.as_ref().and_then(|t| t.options.as_deref()),
                        scope,
                        reg,
                        router_name,
                        default_tls_options,
                    )
                } else {
                    (TcpRouteTlsAuth::InheritDefault, Arc::default())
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
                // Stay bound and reject new connections until the files can be loaded. Closing the
                // port would cut open tunnels, and leaving out the route would hand its connections
                // to another router.
                let compiled_mws = if files_missing {
                    Arc::new([CompiledTcpMiddleware::RejectAll]) as Arc<[_]>
                } else {
                    compiled_mws
                };

                let mut bound_any_ep = false;
                let mut bound_terminating_tcp_port = false;
                // Several names may resolve to one port; the router is bound to it once, under the
                // first name.
                let mut bound_ports = BTreeSet::new();
                let mut seen_https = false;
                let mut unbound = BTreeSet::new();
                for ep in &router.entry_points {
                    if ep == &opts.https_entrypoint {
                        if std::mem::replace(&mut seen_https, true) {
                            continue;
                        }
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
                                    rule: Arc::clone(&rule),
                                    priority,
                                    servers: Arc::clone(&resolved.servers),
                                    proxy_protocol,
                                    sticky_ip,
                                    tls_mode: TcpTlsMode::Passthrough,
                                    tls_auth: TcpRouteTlsAuth::InheritDefault,
                                    middlewares: Arc::clone(&compiled_mws),
                                    transport: transport.clone(),
                                    weights: resolved.weights.clone(),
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
                        if !bound_ports.insert(port) {
                            continue;
                        }
                        bound_any_ep = true;
                        if tls_mode == TcpTlsMode::Terminate {
                            bound_terminating_tcp_port = true;
                        }
                        tcp_routes_by_port.entry(port).or_default().push(
                            TcpRoute::new(crate::proxy::l4::tcp::TcpRouteSpec {
                                router_name: qualified_name.clone(),
                                entrypoint: ep.clone(),
                                rule: Arc::clone(&rule),
                                priority,
                                servers: Arc::clone(&resolved.servers),
                                proxy_protocol,
                                sticky_ip,
                                tls_mode,
                                tls_auth: tls_auth.clone(),
                                middlewares: Arc::clone(&compiled_mws),
                                transport: transport.clone(),
                                weights: resolved.weights.clone(),
                            })
                            .with_tls_options(Arc::clone(&tcp_tls_opts))
                            .with_default_client_cas(Arc::clone(
                                &reg.shared.default_tcp_client_cas,
                            )),
                        );
                    } else {
                        unbound.insert(ep.as_str());
                    }
                }
                warn_unbound_entrypoints("tcp", router_name, &unbound);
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
                    reject_l4_router(
                        udp_router_errors,
                        "udp",
                        qualified_name,
                        &missing_service_error(&router.service),
                    );
                    continue;
                };
                let resolve_ctx = L4ResolveCtx {
                    file_cfg,
                    http_cfg,
                    reg,
                    budget: reg.service_budget(scope),
                    resolved: RefCell::default(),
                    shared: &shared_services,
                };
                let resolved = match resolve_udp_service(&resolve_ctx, (svc, svc_scope), 0) {
                    Ok(r) => r,
                    Err(e) => {
                        let name = clip(&router.service, 128);
                        reject_l4_router(
                            udp_router_errors,
                            "udp",
                            qualified_name,
                            &format!("service \"{name}\" {e}"),
                        );
                        continue;
                    }
                };
                let mut bound_any_udp = false;
                // Several names may resolve to one port; the last name labels it.
                let mut ports: BTreeMap<u16, &String> = BTreeMap::new();
                let mut unbound = BTreeSet::new();
                for ep in &router.entry_points {
                    match resolve_l4_entrypoint_port(ep, "udp-", &opts.udp_entrypoints) {
                        Some(port) => {
                            ports.insert(port, ep);
                        }
                        None => {
                            unbound.insert(ep.as_str());
                        }
                    }
                }
                warn_unbound_entrypoints("udp", router_name, &unbound);
                for (port, ep) in ports {
                    // Never allow remote `@http` to silently hijack an operator `@file` UDP port.
                    if scope == ProviderScope::Http
                        && state
                            .udp_ports
                            .get(&port)
                            .and_then(|existing| existing.router_name.as_deref())
                            .is_some_and(|r| r.ends_with("@file"))
                    {
                        warn!(
                            router = %clip(&qualified_name, 256),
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
                        servers: Arc::clone(&resolved.servers),
                        sticky_ip: resolved.sticky,
                        router_name: Some(qualified_name.clone()),
                        entrypoint: Some(ep.clone()),
                        weights: resolved.weights.clone(),
                    };
                    state.udp_ports.insert(port, target_set);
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
                weights: r.weights,
            }
        } else {
            TcpTargetSet {
                servers: Arc::default(),
                proxy_protocol: None,
                sticky_ip: false,
                router_name: None,
                entrypoint: None,
                routes,
                weights: None,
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
