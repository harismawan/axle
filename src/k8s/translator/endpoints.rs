use super::ingress::IngressBackendSettings;
use super::*;
use crate::config::BackendTlsConfig;

pub(super) fn tls_secret<'a>(
    ctx: &TranslatorCtx<'a>,
    ns: &str,
    name: &str,
) -> Result<&'a Arc<TlsCert>, &'static str> {
    secret(ctx, ns, name)?.tls()
}

/// A Secret, or why it cannot be used.
pub(super) fn secret<'a>(
    ctx: &TranslatorCtx<'a>,
    ns: &str,
    name: &str,
) -> Result<&'a Secret, &'static str> {
    if let Some(secret) = ctx.snapshot.secrets.get(&ResourceKey::new(ns, name)) {
        return Ok(secret);
    }
    let read = ctx.ctrl.tls_secret_namespaces.as_ref();
    if read.is_some_and(|read| !read.iter().any(|read| read == ns)) {
        return Err("is in a namespace that is not in --tls-secret-namespaces");
    }
    if ctx.snapshot.unreadable_secrets.contains(ns) {
        return Err("cannot be read, as Axle has no permission to list and watch Secrets there");
    }
    Err("does not exist or is not of type kubernetes.io/tls")
}

/// What [`ServiceEndpointQuery`] asks for.
pub(super) type ServiceKey = (
    String,
    String,
    Option<i32>,
    Option<String>,
    Option<Scheme>,
    Option<BackendTlsConfig>,
);
pub(super) type ServiceResult = Result<ResolvedServiceEndpoints, BackendResolveErr>;

#[derive(Clone)]
pub(super) struct ResolvedServiceEndpoints {
    pub(super) hosts: HostList,
    /// What the list takes.
    pub(super) bytes: usize,
    pub(super) http2_only: bool,
    pub(super) tls: Option<BackendTlsConfig>,
}

impl ResolvedServiceEndpoints {
    fn new(urls: Vec<String>, http2_only: bool, tls: Option<&BackendTlsConfig>) -> Self {
        let hosts: HostList = urls.into_iter().map(HostEntry::Url).collect();
        Self {
            bytes: address_bytes(&hosts) + tls.map_or(0, |_| tls_client_bytes(http2_only)),
            hosts,
            http2_only,
            tls: tls.cloned(),
        }
    }
}

/// What the clients for a backend take that is verified by settings of its own. For HTTP/2, there is one
/// for each worker thread.
pub(super) fn tls_client_bytes(http2_only: bool) -> usize {
    const CLIENTS: usize = 16 * 1024;
    const PER_WORKER: usize = 2 * 1024;
    match http2_only {
        true => CLIENTS + PER_WORKER * crate::proxy::l7::client::default_h2_shard_count(),
        false => CLIENTS,
    }
}

#[derive(Clone, Copy)]
pub(super) enum BackendResolveErr {
    NoReadyEndpoints,
    /// A policy says how to verify it, but cannot be used.
    InvalidTls,
    /// The namespace of the route has no room for another list of addresses, by this limit.
    OverLimit(&'static str),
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

pub(super) struct ServiceEndpointQuery<'a> {
    pub(super) ns: &'a str,
    pub(super) svc_name: &'a str,
    pub(super) port_num: Option<i32>,
    pub(super) port_name: Option<&'a str>,
    pub(super) protocol_override: Option<Scheme>,
    /// Instead of what a BackendTLSPolicy says.
    pub(super) tls: Option<&'a BackendTlsConfig>,
}

/// How to connect to a backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Scheme {
    pub(super) is_tls: bool,
    pub(super) http2_only: bool,
}

impl Scheme {
    fn name(self) -> &'static str {
        match self.is_tls {
            true => "https",
            false => "http",
        }
    }
}

pub(super) fn known_scheme(protocol: &str) -> Option<Scheme> {
    let (is_tls, http2_only) = match protocol.to_ascii_lowercase().as_str() {
        "http" | "ws" | "kubernetes.io/ws" => (false, false),
        "https" | "wss" | "kubernetes.io/wss" => (true, false),
        "h2c" | "kubernetes.io/h2c" | "grpc" => (false, true),
        "grpcs" => (true, true),
        _ => return None,
    };
    Some(Scheme { is_tls, http2_only })
}

/// `appProtocol` is a hint, which can name what Axle does not know, such as `tcp`.
fn scheme_of(port: &crate::k8s::types::ServicePort) -> Scheme {
    let known = port.app_protocol.as_deref().and_then(known_scheme);
    known.unwrap_or(Scheme {
        is_tls: false,
        http2_only: false,
    })
}

/// Resolve a Service port once for all routes to it. `route_ns` is charged for the first use.
pub(super) fn resolve_service_endpoints(
    ctx: &TranslatorCtx<'_>,
    route_ns: &str,
    q: &ServiceEndpointQuery<'_>,
) -> ServiceResult {
    let key: ServiceKey = (
        q.ns.to_string(),
        q.svc_name.to_string(),
        q.port_num,
        q.port_name.map(str::to_string),
        q.protocol_override,
        q.tls.cloned(),
    );
    if let Some(known) = ctx.services.borrow().get(&key) {
        return known.clone();
    }
    // Before the list is built, as a Service can have many addresses for each of a thousand ports.
    let may_have_clients = q.tls.is_some() || ctx.backend_policies.concern(q.ns, q.svc_name);
    let clients = if may_have_clients {
        tls_client_bytes(true)
    } else {
        0
    };
    let expected = expected_address_bytes(ctx, q) + clients;
    ctx.charge(route_ns, Cost::bytes(expected))
        .map_err(BackendResolveErr::OverLimit)?;
    let resolved = lookup_service_endpoints(ctx, q);
    let bytes = resolved.as_ref().map_or(0, |service| service.bytes);
    ctx.refund(route_ns, Cost::bytes(expected.saturating_sub(bytes)));

    ctx.services.borrow_mut().insert(key, resolved.clone());
    resolved
}

/// The most that the list for one port of a Service can take.
fn expected_address_bytes(ctx: &TranslatorCtx<'_>, q: &ServiceEndpointQuery<'_>) -> usize {
    /// Of an address with the longest scheme and port.
    const URL: &str = "https://[]:65535";
    let service = (q.ns.to_string(), q.svc_name.to_string());
    if let Some(known) = ctx.address_bytes.borrow().get(&service) {
        return *known;
    }
    let slices = ctx.slices_by_svc.get(&service).into_iter().flatten();
    let addresses = slices.flat_map(|slice| &slice.endpoints);
    let addresses = addresses.flat_map(|endpoint| &endpoint.addresses);
    /// IPv6 addresses can be shorter here than in the URL.
    const LONGEST: usize = "ffff:".len() * 8;
    let bytes = |address: &String| match address.contains(':') {
        true => 2 * (text_bytes(URL) + LONGEST),
        false => 2 * (text_bytes(URL) + address.len()),
    };
    // At least that of the Service itself.
    let cluster_ip = 2 * (text_bytes(URL) + LONGEST);
    let expected = addresses.map(bytes).sum::<usize>().max(cluster_ip);
    ctx.address_bytes.borrow_mut().insert(service, expected);
    expected
}

fn lookup_service_endpoints(
    ctx: &TranslatorCtx<'_>,
    q: &ServiceEndpointQuery<'_>,
) -> ServiceResult {
    let snapshot = ctx.snapshot;
    let slices_by_svc = &ctx.slices_by_svc;
    let allow_loopback_endpoints = ctx.ctrl.allow_loopback_endpoints;
    let ServiceEndpointQuery {
        ns,
        svc_name,
        port_num,
        port_name,
        protocol_override,
        tls,
    } = *q;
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

    let scheme = protocol_override.unwrap_or_else(|| scheme_of(svc_port));
    let object = || format!("Service {ns}/{svc_name}");
    let port_name = svc_port.name.as_deref().unwrap_or("");
    let tls = match tls {
        Some(tls) => Some(tls),
        None => match ctx.backend_policies.find(ns, svc_name, port_name) {
            Ok(tls) => tls,
            Err(reason) => {
                let reason = format!("port {} is not used, as {reason}", svc_port.port);
                ctx.issue(&object(), reason);
                return Err(BackendResolveErr::InvalidTls);
            }
        },
    };
    let is_tls = scheme.is_tls || tls.is_some();
    let scheme = Scheme { is_tls, ..scheme };
    if is_tls && tls.is_none() {
        let reason = format!(
            "the certificate for port {} has to be from a public CA and valid for the addresses, as \
             there is neither a BackendTLSPolicy for it nor annotations of an Ingress",
            svc_port.port
        );
        ctx.issue(&object(), reason);
    }
    let (scheme, http2_only) = (scheme.name(), scheme.http2_only);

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
                            ctx.issue(
                                &format!("Service {ns}/{svc_name}"),
                                format!("address {ip} is not allowed (SSRF protection)"),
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
        return Ok(ResolvedServiceEndpoints::new(urls, http2_only, tls));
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
                    ctx.issue(
                        &format!("Service {ns}/{svc_name}"),
                        format!("address {ip} is not allowed (SSRF protection)"),
                    );
                    return Err(BackendResolveErr::NoReadyEndpoints);
                }
                let url = match ip {
                    IpAddr::V4(v4) => format!("{scheme}://{v4}:{}", svc_port.port),
                    IpAddr::V6(v6) => format!("{scheme}://[{v6}]:{}", svc_port.port),
                };
                urls.push(url);
                return Ok(ResolvedServiceEndpoints::new(urls, http2_only, tls));
            }
        }
    }

    Err(BackendResolveErr::NoReadyEndpoints)
}

pub(super) fn resolve_ingress_backend(
    ctx: &TranslatorCtx<'_>,
    ns: &str,
    backend: &IngressBackend,
    settings: &IngressBackendSettings,
) -> Result<BackendConfig, BackendResolveErr> {
    let svc_ref = backend
        .service
        .as_ref()
        .ok_or(BackendResolveErr::StatusReason("BackendNotFound"))?;
    let port_num = svc_ref.port.as_ref().and_then(|p| p.number);
    let port_name = svc_ref.port.as_ref().and_then(|p| p.name.as_deref());

    let tls = settings.tls(&svc_ref.name, ns);
    let resolved = resolve_service_endpoints(
        ctx,
        ns,
        &ServiceEndpointQuery {
            ns,
            svc_name: &svc_ref.name,
            port_num,
            port_name,
            protocol_override: settings.scheme,
            tls: tls.as_ref(),
        },
    )?;

    Ok(BackendConfig {
        hosts: resolved.hosts,
        strip_prefix: settings.strip_prefix.clone(),
        add_prefix: settings.add_prefix.clone(),
        retries: settings.retries,
        http2_only: resolved.http2_only,
        tls: resolved.tls,
        preserve_host: settings.preserve_host,
        max_kept_hosts: Some(MAX_KEPT_HOSTS),
        ..Default::default()
    })
}
