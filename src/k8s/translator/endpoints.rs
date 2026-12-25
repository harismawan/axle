use super::*;

pub(super) fn tls_secret<'a>(
    snapshot: &'a KubeSnapshot,
    ns: &str,
    name: &str,
) -> Result<&'a Arc<TlsCert>, &'static str> {
    snapshot
        .secrets
        .get(&ResourceKey::new(ns, name))
        .ok_or("does not exist or is not of type kubernetes.io/tls")?
        .tls()
}

/// Namespace, Service and what selects one of its ports and the protocol.
pub(super) type ServiceKey = (
    String,
    String,
    Option<i32>,
    Option<String>,
    Option<(&'static str, bool)>,
);
pub(super) type ServiceResult = Result<ResolvedServiceEndpoints, BackendResolveErr>;

#[derive(Clone)]
pub(super) struct ResolvedServiceEndpoints {
    pub(super) hosts: HostList,
    /// What the list takes.
    pub(super) bytes: usize,
    pub(super) http2_only: bool,
}

impl ResolvedServiceEndpoints {
    fn new(urls: Vec<String>, http2_only: bool) -> Self {
        let hosts: HostList = urls.into_iter().map(HostEntry::Url).collect();
        Self {
            bytes: address_bytes(&hosts),
            hosts,
            http2_only,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum BackendResolveErr {
    NoReadyEndpoints,
    MixedProtocols,
    /// All backendRefs resolved and were permitted, but every backendRef has `weight == 0`.
    AllZeroWeight,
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
    pub(super) protocol_override: Option<&'a str>,
}

fn scheme_for(app_protocol: &str) -> (&'static str, bool) {
    match app_protocol.to_ascii_lowercase().as_str() {
        "https" => ("https", false),
        "grpcs" => ("https", true),
        "h2c" | "kubernetes.io/h2c" | "grpc" => ("http", true),
        _ => ("http", false),
    }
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
        q.protocol_override.map(scheme_for),
    );
    if let Some(known) = ctx.services.borrow().get(&key) {
        return known.clone();
    }
    let refused_key = (route_ns.to_string(), key);
    if let Some(limit) = ctx.refused_services.borrow().get(&refused_key) {
        return Err(BackendResolveErr::OverLimit(limit));
    }
    // Before the list is built, as a Service can have many addresses for each of a thousand ports.
    let expected = expected_address_bytes(ctx, q);
    if let Err(limit) = ctx.charge(route_ns, Cost::bytes(expected)) {
        ctx.refused_services.borrow_mut().insert(refused_key, limit);
        return Err(BackendResolveErr::OverLimit(limit));
    }
    let resolved = lookup_service_endpoints(ctx, q);
    let bytes = resolved.as_ref().map_or(0, |service| service.bytes);
    ctx.refund(route_ns, Cost::bytes(expected.saturating_sub(bytes)));
    let (_, key) = refused_key;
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

    let (scheme, http2_only) = scheme_for(
        protocol_override
            .or(svc_port.app_protocol.as_deref())
            .unwrap_or("http"),
    );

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
        return Ok(ResolvedServiceEndpoints::new(urls, http2_only));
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
                return Ok(ResolvedServiceEndpoints::new(urls, http2_only));
            }
        }
    }

    Err(BackendResolveErr::NoReadyEndpoints)
}

pub(super) fn resolve_ingress_backend(
    ctx: &TranslatorCtx<'_>,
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
        ctx,
        ns,
        &ServiceEndpointQuery {
            ns,
            svc_name: &svc_ref.name,
            port_num,
            port_name,
            protocol_override: proto_override,
        },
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
        .filter(|v| kube_path_error(v).is_none())
        .cloned();
    let add_prefix = ann
        .get("axle.io/add-prefix")
        .filter(|v| kube_path_error(v).is_none())
        .cloned();

    Ok(BackendConfig {
        hosts: resolved.hosts,
        strip_prefix,
        add_prefix,
        retries,
        http2_only: resolved.http2_only,
        preserve_host,
        keeps_little: true,
        ..Default::default()
    })
}
