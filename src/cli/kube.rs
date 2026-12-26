use super::common::{
    parse_nonzero_port, parse_positive_byte_size, split_os_flag, CommonServerFlags,
};
use std::ffi::OsString;
use std::path::PathBuf;

pub(super) const KUBE_USAGE: &str = "\
Run Axle as an embedded Kubernetes Ingress & Gateway API controller

Usage: axle kube [OPTIONS]

Options:
  --mode <auto|ingress|gateway>         Control-plane watch mode [default: auto]
  --listen <IP:PORT>                    Primary listener (HTTPS when --tls or --http-listen is set) [default: 0.0.0.0:8080]
  --tls                                 Enable TLS SNI termination on --listen (implied when --http-listen is set)
  --http3                               Enable HTTP/3 (QUIC) on --listen UDP port (implies --tls)
  --http3-advertised-port <PORT>        Override UDP port advertised in Alt-Svc header
  --http-listen <IP:PORT>               Optional plain-HTTP listener alongside TLS --listen
  --admin-listen <IP:PORT>              Optional dedicated listener for /__health, /__ready, /__metrics, /ping
  --https-redirect                      Redirect plain-HTTP requests to HTTPS (308, ACME excluded)
  --https-redirect-port <PORT>          Optional explicit HTTPS port in redirect Location header
  --proxy-protocol                      Enable HAProxy PROXY protocol v1/v2 on public listeners
  --trusted-proxies <CIDR,...>          Comma-separated trusted proxy IPs/CIDRs
  --proxy-protocol-trusted-proxies <..> Separate L4 PROXY protocol trusted IPs/CIDRs
  --default-timeout <DURATION>          Default upstream request timeout (e.g. 60s, 5m) [default: 3s]
  --connect-timeout <DURATION>          Upstream TCP connect timeout (defaults to --default-timeout)
  --max-body-bytes <SIZE>               Default max request body size, binary units (e.g. 10m, 50Mi, 10g) [default: 4Mi]
  --idle-timeout <DURATION>             Keep-alive and WebSocket tunnel idle timeout (e.g. 1h) [default: 60s]
  --write-timeout <DURATION>            Slow-reader response write stall timeout (e.g. 60s) [default: 60s]
  --controller-name <NAME>              GatewayClass controllerName [default: axle.io/gateway-controller]
  --ingress-class <NAME>                IngressClass name [default: axle]
  --namespace <NS>                      Watch only a single Kubernetes namespace (default: all)
  --tls-secret-namespaces <NS,...>      Namespaces whose Secrets are read [default: all watched ones]
  --kubeconfig <PATH>                   Path to kubeconfig (default: $KUBECONFIG, in-cluster, or ~/.kube/config)
  --gateway-namespaces <NS,...>         Namespaces whose Gateways are used, which are trusted with all hostnames [default: all]
  --gateway-http-ports <PORT,...>       Ports that reach the plain-HTTP listener, for Gateway listeners [default: 80 and its own port]
  --gateway-https-ports <PORT,...>      Ports that reach the HTTPS listener, for Gateway listeners [default: 443 and its own port]
  --allow-ingress-on-gateway-hosts      Let Ingresses of any namespace add paths and certificates to hostnames of a Gateway
  --default-backend-ingress <NS/NAME>   Ingress whose spec.defaultBackend answers unmatched requests for all hosts
  --max-connections <N>                 Most client connections at the same time, over all listeners [default: 10000]
  --max-namespace-bytes <SIZE>          Most bytes of Kubernetes objects held for one namespace [default: 32Mi]
  --max-namespace-routes <N>            Most routes (hostname and path pairs) of one namespace [default: 5000]
  --publish-address <IP_OR_HOST>        External address written to Ingress/Gateway status
  --no-leader-election                  Disable coordination.k8s.io/v1 Lease leader election
  --allow-loopback-endpoints            Allow loopback EndpointSlice/ClusterIP targets (local dev/bench only)
  --lease-namespace <NS>                Namespace for leader election Lease [default: $POD_NAMESPACE or default]
  --lease-name <NAME>                   Name for leader election Lease [default: axle-controller-leader]
  --tracing-enabled                     Enable OpenTelemetry span export & W3C trace propagation
  --tracing-endpoint <URL>              OTLP collector endpoint URL (fallback: $OTEL_EXPORTER_OTLP_TRACES_ENDPOINT / $OTEL_EXPORTER_OTLP_ENDPOINT)
  --tracing-protocol <grpc|http>        OTLP transport protocol [default: $OTEL_EXPORTER_OTLP_TRACES_PROTOCOL / $OTEL_EXPORTER_OTLP_PROTOCOL or grpc]
  --tracing-service-name <NAME>         OpenTelemetry service.name [default: $OTEL_SERVICE_NAME or axle-kube]
  --tracing-sample-ratio <FLOAT>        ParentBased head sampling ratio in [0.0, 1.0] [default: 1.0]
  --tracing-trust-incoming              Trust incoming W3C traceparent/tracestate headers as parent context
  --log-level <LEVEL>                   Log level (trace|debug|info|warn|error) [default: info]
  --log-format <pretty|json>            Log format [default: json]
  -h, --help                            Print help";

#[derive(Debug, PartialEq)]
pub(crate) struct KubeCliArgs {
    pub mode: axle::k8s::KubeMode,
    pub listen: String,
    pub tls: bool,
    pub http3: bool,
    pub http3_advertised_port: Option<u16>,
    pub http_listen: Option<String>,
    pub admin_listen: Option<String>,
    pub https_redirect: bool,
    pub https_redirect_port: Option<u16>,
    pub proxy_protocol: bool,
    pub trusted_proxies: Vec<String>,
    pub proxy_protocol_trusted_proxies: Vec<String>,
    pub default_timeout: Option<std::time::Duration>,
    pub connect_timeout: Option<std::time::Duration>,
    pub max_body_bytes: Option<usize>,
    pub idle_timeout: Option<std::time::Duration>,
    pub write_timeout: Option<std::time::Duration>,
    pub controller_name: String,
    pub ingress_class: String,
    pub namespace: Option<String>,
    pub tls_secret_namespaces: Option<Vec<String>>,
    pub kubeconfig: Option<PathBuf>,
    pub publish_address: Option<String>,
    pub gateway_namespaces: Option<Vec<String>>,
    pub gateway_http_ports: Vec<u16>,
    pub gateway_https_ports: Vec<u16>,
    pub allow_ingress_on_gateway_hosts: bool,
    pub default_backend_ingress: Option<axle::k8s::types::ResourceKey>,
    pub max_connections: Option<usize>,
    pub max_namespace_bytes: Option<usize>,
    pub max_namespace_routes: Option<usize>,
    pub leader_election: bool,
    pub allow_loopback_endpoints: bool,
    pub lease_namespace: Option<String>,
    pub lease_name: Option<String>,
    pub tracing: axle::config::TracingConfig,
    pub log_level: String,
    pub log_format: String,
}

fn is_dns1123(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

pub(super) fn parse_kube_flags(
    mut args: impl Iterator<Item = OsString>,
) -> Result<KubeCliArgs, i32> {
    let mut common = CommonServerFlags::new("0.0.0.0:8080");
    let mut mode = axle::k8s::KubeMode::Auto;
    let mut tls = false;
    let mut http3 = false;
    let mut http_listen = None;
    let mut https_redirect = false;
    let mut https_redirect_port = None;
    let mut controller_name = "axle.io/gateway-controller".to_string();
    let mut ingress_class = "axle".to_string();
    let mut namespace = None;
    let mut tls_secret_namespaces = None;
    let mut kubeconfig = None;
    let mut publish_address = None;
    let mut gateway_namespaces = None;
    let mut gateway_http_ports = Vec::new();
    let mut gateway_https_ports = Vec::new();
    let mut allow_ingress_on_gateway_hosts = false;
    let mut default_backend_ingress = None;
    let mut max_connections = None;
    let mut max_namespace_bytes = None;
    let mut max_namespace_routes = None;
    let mut leader_election = true;
    let mut allow_loopback_endpoints = false;
    let mut lease_namespace = None;
    let mut lease_name = None;

    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            println!("{KUBE_USAGE}");
            return Err(0);
        }
        if common.try_parse_bool(&arg) {
            continue;
        }
        if arg == "--tls" {
            tls = true;
            continue;
        }
        if arg == "--http3" {
            http3 = true;
            tls = true;
            continue;
        }
        if arg == "--https-redirect" {
            https_redirect = true;
            continue;
        }
        if arg == "--no-leader-election" {
            leader_election = false;
            continue;
        }
        if arg == "--allow-ingress-on-gateway-hosts" {
            allow_ingress_on_gateway_hosts = true;
            continue;
        }
        if arg == "--allow-loopback-endpoints" {
            allow_loopback_endpoints = true;
            continue;
        }

        let (flag_owned, inline_os_val) = split_os_flag(&arg);
        let flag = flag_owned.as_str();
        let mut next_os_val = |name: &str| -> Result<OsString, i32> {
            if let Some(v) = inline_os_val.clone() {
                return Ok(v);
            }
            match args.next() {
                Some(v) => Ok(v),
                None => {
                    eprintln!("error: a value is required for '{name}'");
                    Err(2)
                }
            }
        };
        let mut next_val = |name: &str| -> Result<String, i32> {
            next_os_val(name).map(|v| v.to_string_lossy().into_owned())
        };

        if common.try_parse_kv(flag, &mut next_val)? {
            continue;
        }

        match flag {
            "--mode" => {
                let v = next_val("--mode")?;
                mode = match v.to_ascii_lowercase().as_str() {
                    "auto" => axle::k8s::KubeMode::Auto,
                    "ingress" => axle::k8s::KubeMode::Ingress,
                    "gateway" => axle::k8s::KubeMode::Gateway,
                    _ => {
                        eprintln!(
                            "error: invalid --mode '{v}' (expected auto, ingress, or gateway)"
                        );
                        return Err(2);
                    }
                };
            }
            "--http-listen" => http_listen = Some(next_val("--http-listen")?),
            "--https-redirect-port" => {
                let v = next_val("--https-redirect-port")?;
                https_redirect_port = Some(parse_nonzero_port("--https-redirect-port", &v)?);
            }
            "--kubeconfig" => kubeconfig = Some(PathBuf::from(next_os_val("--kubeconfig")?)),
            "--controller-name" => controller_name = next_val("--controller-name")?,
            "--ingress-class" => ingress_class = next_val("--ingress-class")?,
            "--namespace" => namespace = Some(next_val("--namespace")?),
            "--gateway-http-ports" | "--gateway-https-ports" => {
                let ports = next_val(flag)?
                    .split(',')
                    .map(|port| parse_nonzero_port(flag, port.trim()))
                    .collect::<Result<Vec<_>, _>>()?;
                match flag {
                    "--gateway-http-ports" => gateway_http_ports = ports,
                    _ => gateway_https_ports = ports,
                }
            }
            "--gateway-namespaces" | "--tls-secret-namespaces" => {
                let v = next_val(flag)?;
                let mut namespaces: Vec<String> =
                    v.split(',').map(|ns| ns.trim().to_string()).collect();
                if let Some(bad) = namespaces.iter().find(|ns| !is_dns1123(ns)) {
                    eprintln!("error: invalid Kubernetes namespace '{bad}' in {flag}");
                    return Err(2);
                }
                if flag == "--gateway-namespaces" {
                    gateway_namespaces = Some(namespaces);
                } else {
                    // Each of them is watched on its own.
                    namespaces.sort_unstable();
                    namespaces.dedup();
                    tls_secret_namespaces = Some(namespaces);
                }
            }
            "--default-backend-ingress" => {
                let v = next_val("--default-backend-ingress")?;
                let key = v
                    .split_once('/')
                    .filter(|(ns, name)| is_dns1123(ns) && !name.is_empty() && !name.contains('/'))
                    .map(|(ns, name)| axle::k8s::types::ResourceKey::new(ns, name));
                if key.is_none() {
                    eprintln!(
                        "error: invalid --default-backend-ingress '{v}' (expected <namespace>/<name>)"
                    );
                    return Err(2);
                }
                default_backend_ingress = key;
            }
            "--max-namespace-bytes" => {
                let v = next_val("--max-namespace-bytes")?;
                max_namespace_bytes = Some(parse_positive_byte_size("--max-namespace-bytes", &v)?);
            }
            "--max-namespace-routes" | "--max-connections" => {
                let v = next_val(flag)?;
                let number = match v.parse::<u32>() {
                    Ok(number) if number > 0 => Some(number as usize),
                    _ => {
                        eprintln!("error: invalid {flag} '{v}'");
                        return Err(2);
                    }
                };
                match flag {
                    "--max-connections" => max_connections = number,
                    _ => max_namespace_routes = number,
                }
            }
            "--publish-address" => publish_address = Some(next_val("--publish-address")?),
            "--lease-namespace" => lease_namespace = Some(next_val("--lease-namespace")?),
            "--lease-name" => lease_name = Some(next_val("--lease-name")?),
            _ => {
                eprintln!(
                    "error: unexpected argument '{}'",
                    super::shown_argument(&arg)
                );
                return Err(2);
            }
        }
    }

    common.validate_common(http_listen.as_deref())?;

    if https_redirect && http_listen.is_none() {
        eprintln!("error: --https-redirect requires --http-listen");
        return Err(2);
    }
    if https_redirect_port.is_some() && !https_redirect {
        eprintln!("error: --https-redirect-port requires --https-redirect");
        return Err(2);
    }
    if let Some(ns) = &namespace {
        if !is_dns1123(ns) {
            eprintln!("error: invalid Kubernetes --namespace '{ns}'");
            return Err(2);
        }
    }
    if let Some(namespaces) = &tls_secret_namespaces {
        // Each of them is a request that stays open, like those for up to 13 kinds of objects, on a
        // connection for which the API server allows 100 at a time by default.
        const MAX_SECRET_NAMESPACES: usize = 64;
        if namespace.is_some() {
            eprintln!("error: --tls-secret-namespaces cannot be used with --namespace, which already limits the Secrets to that namespace");
            return Err(2);
        }
        if namespaces.len() > MAX_SECRET_NAMESPACES {
            eprintln!(
                "error: --tls-secret-namespaces takes at most {MAX_SECRET_NAMESPACES} namespaces"
            );
            return Err(2);
        }
    }
    if let Some(ns) = &lease_namespace {
        if !is_dns1123(ns) {
            eprintln!("error: invalid Kubernetes --lease-namespace '{ns}'");
            return Err(2);
        }
    }
    if let Some(name) = &lease_name {
        if !is_dns1123(name) {
            eprintln!("error: invalid Kubernetes --lease-name '{name}'");
            return Err(2);
        }
    }

    Ok(KubeCliArgs {
        mode,
        listen: common.listen,
        tls,
        http3,
        http3_advertised_port: common.http3_advertised_port,
        http_listen,
        admin_listen: common.admin_listen,
        https_redirect,
        https_redirect_port,
        proxy_protocol: common.proxy_protocol,
        trusted_proxies: common.trusted_proxies,
        proxy_protocol_trusted_proxies: common.proxy_protocol_trusted_proxies,
        default_timeout: common.default_timeout,
        connect_timeout: common.connect_timeout,
        max_body_bytes: common.max_body_bytes,
        idle_timeout: common.idle_timeout,
        write_timeout: common.write_timeout,
        controller_name,
        ingress_class,
        namespace,
        tls_secret_namespaces,
        kubeconfig,
        publish_address,
        gateway_namespaces,
        gateway_http_ports,
        gateway_https_ports,
        allow_ingress_on_gateway_hosts,
        default_backend_ingress,
        max_connections,
        max_namespace_bytes,
        max_namespace_routes,
        leader_election,
        allow_loopback_endpoints,
        lease_namespace,
        lease_name,
        tracing: common.tracing,
        log_level: common.log_level,
        log_format: common.log_format,
    })
}
