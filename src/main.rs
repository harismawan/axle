use arc_swap::ArcSwap;
use axle::config::GatewayConfig;
use axle::proxy::l7::GatewayState;
use axle::server::{
    build_tls_acceptor, reload_state_from_file_with_tls, run_server_thread_per_core,
    TlsAcceptorHolder,
};
use axle::telemetry::init_logging_and_tracing;
use mimalloc::MiMalloc;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tracing::{error, info};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn top_usage() -> String {
    let mut s = String::from(
        "High-performance stateless YAML-configured API Gateway\n\n\
Usage: axle <COMMAND>\n\n\
Commands:\n  \
run       Start the API gateway server (supports SIGHUP zero-downtime config reload)\n  \
check     Validate configuration syntax, routes, and backend definitions (dry run)\n",
    );
    #[cfg(feature = "k8s")]
    s.push_str("  kube      Run as an embedded Kubernetes Ingress & Gateway API controller\n");
    #[cfg(feature = "pangolin")]
    s.push_str("  pangolin  Run as a full drop-in Traefik replacement for Pangolin DMZ\n");
    s.push_str(
        "  help      Print this message or the help of the given subcommand\n\n\
Options:\n  \
-h, --help     Print help\n  \
-V, --version  Print version",
    );
    s
}

#[cfg(feature = "pangolin")]
const PANGOLIN_USAGE: &str = "\
Run Axle as a full drop-in Traefik replacement in a Pangolin DMZ

Usage: axle pangolin [OPTIONS]

Options:
  --endpoint <URL>                      Pangolin traefik-config HTTP endpoint [default: $PANGOLIN_ENDPOINT or http://pangolin:3001/api/v1/traefik-config]
  --poll-interval <DURATION>            Config polling interval [default: 5s]
  --config-token <TOKEN>                Optional Bearer token for traefik-config [default: $TRAEFIK_CONFIG_TOKEN]
  --api-base-url <URL>                  Pangolin API base URL for Badger auth [default: derived from --endpoint]
  --dynamic-config <PATH>               Optional Traefik-format dynamic_config.yml (dashboard routes, middlewares, TCP transports)
  --dashboard-domain <DOMAIN>           Auto-generate Pangolin dashboard routes without dynamic_config.yml [default: $PANGOLIN_DASHBOARD_DOMAIN]
  --dashboard-next-url <URL>            Pangolin Next.js upstream URL [default: http://pangolin:3002]
  --dashboard-api-url <URL>             Pangolin API/WS upstream URL [default: http://pangolin:3000]
  --listen <IP:PORT>                    Primary HTTPS listener [default: 0.0.0.0:443]
  --http-listen <IP:PORT>               Plain-HTTP listener (redirects + ACME HTTP-01) [default: 0.0.0.0:80]
  --no-tls                              Run HTTP-only on --listen (disables TLS & ACME)
  --http3                               Enable HTTP/3 (QUIC) on --listen UDP port and advertise Alt-Svc
  --http3-advertised-port <PORT>        Override UDP port advertised in Alt-Svc header
  --admin-listen <IP:PORT>              Optional dedicated listener for /__health, /__ready, /__metrics, /ping
  --proxy-protocol                      Enable HAProxy PROXY protocol v1/v2 on public listeners
  --trusted-proxies <CIDR,...>          Comma-separated trusted proxy IPs/CIDRs
  --proxy-protocol-trusted-proxies <..> Separate L4 PROXY protocol trusted IPs/CIDRs
  --ping-on-web                         Serve GET/HEAD /ping on plain-HTTP listener (matches Traefik ping.entryPoint=web)
  --traefik-api                         Serve Traefik v3 read-only REST API (/api/*) on --admin-listen
  --traefik-api-listen <IP:PORT>        Optional dedicated listener for Traefik v3 read-only API (/api/*, /ping)
  --traefik-metrics                     Expose Traefik v3 Prometheus metrics on /__metrics (and /metrics on admin/API listeners)
  --http-entrypoint <NAME>              Traefik HTTP entryPoint name [default: web]
  --https-entrypoint <NAME>             Traefik HTTPS entryPoint name [default: websecure]
  --web-middlewares <NAME,...>          Middlewares prepended to every HTTP entryPoint router
  --websecure-middlewares <NAME,...>    Middlewares prepended to every HTTPS entryPoint router (e.g. crowdsec@file)
  --allow-encoded-slash                 Allow %2F/%2f in request paths (matches Traefik allowEncodedSlash; still blocks .. traversal)
  --access-log-file <PATH>              Write Traefik-format JSON Lines access logs for CrowdSec log parser
  --acme-email <EMAIL>                  Let's Encrypt registration email [default: $ACME_EMAIL]
  --acme-storage <DIR>                  Directory for ACME account & certificates [default: $ACME_STORAGE or /letsencrypt]
  --acme-directory <URL>                ACME v2 directory URL [default: Let's Encrypt production]
  --acme-staging                        Use Let's Encrypt staging directory URL
  --acme-disable                        Disable built-in ACME client (use --static-cert/--static-key)
  --acme-challenge <MODE>               Default ACME challenge (auto|http01|tlsalpn01|dns01) [default: auto]
  --acme-resolver <NAME=CHALLENGE>      Per-certResolver challenge mapping (repeatable, e.g. letsencrypt-dns=dns01)
  --acme-eab-kid <KID>                  ACME External Account Binding (EAB) key ID [default: $ACME_EAB_KID]
  --acme-eab-hmac <BASE64URL_KEY>       ACME EAB base64url HMAC key [default: $ACME_EAB_HMAC]
  --acme-dns-provider <PROVIDER>        DNS-01 provider (cloudflare|digitalocean|porkbun|hetzner|duckdns|desec|route53|webhook|hook)
  --acme-cf-api-token <TOKEN>           Cloudflare API token for DNS-01 wildcard certs [default: $CF_DNS_API_TOKEN]
  --acme-dns-webhook-url <URL>          HTTP webhook URL for DNS-01 present/cleanup JSON requests
  --acme-dns-webhook-token <TOKEN>      Optional Bearer token for --acme-dns-webhook-url [default: $ACME_DNS_WEBHOOK_TOKEN]
  --acme-dns-hook <PATH>                External DNS-01 hook executable (present/cleanup <fqdn> <value>)
  --acme-dns-propagation-delay <DUR>    DNS-01 propagation wait before ACME trigger (1s..300s) [default: 10s]
  --import-traefik-acme <PATH>          Import existing certs from Traefik acme.json [default: <acme-storage>/acme.json]
  --acme-export-traefik-json <PATH>     Atomically write active ACME certs to Traefik acme.json (mode 0600)
  --static-cert <PATH>                  Optional static/wildcard TLS certificate PEM file
  --static-key <PATH>                   Optional static/wildcard TLS private key PEM file
  --insecure-skip-verify                Skip upstream HTTPS certificate verification (NOT recommended in production)
  --verify-upstream-tls                 Verify upstream HTTPS certificates (default)
  --trust-ips <CIDR,...>                Extra trusted proxy CIDRs for Badger real-IP extraction
  --disable-default-cf-ips              Disable Badger's built-in Cloudflare IP trust list
  --disable-raw-resources               Disable dynamic L4 raw TCP/UDP proxy listeners
  --l4-bind-ip <IP>                     Bind IP for dynamic L4 TCP/UDP listeners [default: 0.0.0.0]
  --tcp-entrypoint <NAME=PORT>          Map custom TCP entryPoint name to port (repeatable, e.g. ssh=2222)
  --udp-entrypoint <NAME=PORT>          Map custom UDP entryPoint name to port (repeatable, e.g. wg=51820)
  --default-timeout <DURATION>          Default upstream timeout [default: 30m]
  --connect-timeout <DURATION>          Upstream TCP connect timeout [default: 10s]
  --max-body-bytes <SIZE>               Max request body size [default: 10g]
  --idle-timeout <DURATION>             Keep-alive and WebSocket idle timeout [default: 5m]
  --write-timeout <DURATION>            Slow-reader response write timeout [default: 5m]
  --tracing-enabled                     Enable OpenTelemetry span export & W3C trace propagation
  --tracing-endpoint <URL>              OTLP collector endpoint URL (fallback: $OTEL_EXPORTER_OTLP_TRACES_ENDPOINT / $OTEL_EXPORTER_OTLP_ENDPOINT)
  --tracing-protocol <grpc|http>        OTLP transport protocol [default: $OTEL_EXPORTER_OTLP_TRACES_PROTOCOL / $OTEL_EXPORTER_OTLP_PROTOCOL or grpc]
  --tracing-service-name <NAME>         OpenTelemetry service.name [default: $OTEL_SERVICE_NAME or axle-pangolin]
  --tracing-sample-ratio <FLOAT>        ParentBased head sampling ratio in [0.0, 1.0] [default: 1.0]
  --tracing-trust-incoming              Trust incoming W3C traceparent/tracestate headers as parent context
  --log-level <LEVEL>                   Log level (trace|debug|info|warn|error) [default: info]
  --log-format <pretty|json>            Log format [default: json]
  -h, --help                            Print help";

#[cfg(feature = "k8s")]
const KUBE_USAGE: &str = "\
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
  --kubeconfig <PATH>                   Path to kubeconfig (default: $KUBECONFIG, in-cluster, or ~/.kube/config)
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
enum Commands {
    Run {
        config: PathBuf,
    },
    Check {
        config: PathBuf,
    },
    #[cfg(feature = "k8s")]
    Kube(Box<KubeCliArgs>),
    #[cfg(feature = "pangolin")]
    Pangolin(Box<PangolinCliArgs>),
}

#[cfg(feature = "pangolin")]
#[derive(PartialEq)]
struct PangolinCliArgs {
    endpoint: String,
    poll_interval: std::time::Duration,
    config_token: Option<String>,
    api_base_url: Option<String>,
    dynamic_config: Option<PathBuf>,
    dashboard_domain: Option<String>,
    dashboard_next_url: String,
    dashboard_api_url: String,
    listen: String,
    http_listen: Option<String>,
    no_tls: bool,
    http3: bool,
    http3_advertised_port: Option<u16>,
    admin_listen: Option<String>,
    proxy_protocol: bool,
    trusted_proxies: Vec<String>,
    proxy_protocol_trusted_proxies: Vec<String>,
    ping_on_web: bool,
    traefik_api: bool,
    traefik_api_listen: Option<String>,
    traefik_metrics: bool,
    http_entrypoint: String,
    https_entrypoint: String,
    web_middlewares: Vec<String>,
    websecure_middlewares: Vec<String>,
    allow_encoded_slash: bool,
    access_log_file: Option<PathBuf>,
    acme_email: String,
    acme_storage: PathBuf,
    acme_directory: String,
    acme_disable: bool,
    acme_challenge: axle::acme::client::AcmeChallengeType,
    acme_resolvers: std::collections::HashMap<String, axle::acme::client::AcmeChallengeType>,
    acme_eab: Option<axle::acme::crypto::AcmeEabConfig>,
    acme_dns_provider: Option<axle::acme::dns::Dns01Provider>,
    acme_dns_propagation_delay: std::time::Duration,
    import_traefik_acme: Option<PathBuf>,
    acme_export_traefik_json: Option<PathBuf>,
    static_cert: Option<PathBuf>,
    static_key: Option<PathBuf>,
    insecure_skip_verify: bool,
    trust_ips: Vec<String>,
    disable_default_cf_ips: bool,
    allow_raw_resources: bool,
    l4_bind_ip: std::net::IpAddr,
    tcp_entrypoints: std::collections::BTreeMap<String, u16>,
    udp_entrypoints: std::collections::BTreeMap<String, u16>,
    default_timeout: std::time::Duration,
    connect_timeout: std::time::Duration,
    max_body_bytes: usize,
    idle_timeout: std::time::Duration,
    write_timeout: std::time::Duration,
    tracing: axle::config::TracingConfig,
    log_level: String,
    log_format: String,
}

#[cfg(feature = "pangolin")]
impl std::fmt::Debug for PangolinCliArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PangolinCliArgs")
            .field(
                "endpoint",
                &axle::config::redact_url_userinfo(&self.endpoint),
            )
            .field("poll_interval", &self.poll_interval)
            .field(
                "config_token",
                &self.config_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "api_base_url",
                &self
                    .api_base_url
                    .as_deref()
                    .map(axle::config::redact_url_userinfo),
            )
            .field("dynamic_config", &self.dynamic_config)
            .field("listen", &self.listen)
            .field("http_listen", &self.http_listen)
            .field("no_tls", &self.no_tls)
            .field("http3", &self.http3)
            .field("admin_listen", &self.admin_listen)
            .field("proxy_protocol", &self.proxy_protocol)
            .field("trusted_proxies", &self.trusted_proxies)
            .field(
                "proxy_protocol_trusted_proxies",
                &self.proxy_protocol_trusted_proxies,
            )
            .field("ping_on_web", &self.ping_on_web)
            .field("traefik_api", &self.traefik_api)
            .field("traefik_api_listen", &self.traefik_api_listen)
            .field("traefik_metrics", &self.traefik_metrics)
            .field("acme_challenge", &self.acme_challenge)
            .field("acme_resolvers", &self.acme_resolvers)
            .field("acme_eab", &self.acme_eab)
            .field("acme_dns_provider", &self.acme_dns_provider)
            .field(
                "acme_dns_propagation_delay",
                &self.acme_dns_propagation_delay,
            )
            .field("acme_export_traefik_json", &self.acme_export_traefik_json)
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field("allow_raw_resources", &self.allow_raw_resources)
            .finish()
    }
}

#[cfg(feature = "k8s")]
#[derive(Debug, PartialEq)]
struct KubeCliArgs {
    mode: axle::k8s::KubeMode,
    listen: String,
    tls: bool,
    http3: bool,
    http3_advertised_port: Option<u16>,
    http_listen: Option<String>,
    admin_listen: Option<String>,
    https_redirect: bool,
    https_redirect_port: Option<u16>,
    proxy_protocol: bool,
    trusted_proxies: Vec<String>,
    proxy_protocol_trusted_proxies: Vec<String>,
    default_timeout: Option<std::time::Duration>,
    connect_timeout: Option<std::time::Duration>,
    max_body_bytes: Option<usize>,
    idle_timeout: Option<std::time::Duration>,
    write_timeout: Option<std::time::Duration>,
    controller_name: String,
    ingress_class: String,
    namespace: Option<String>,
    kubeconfig: Option<PathBuf>,
    publish_address: Option<String>,
    leader_election: bool,
    allow_loopback_endpoints: bool,
    lease_namespace: Option<String>,
    lease_name: Option<String>,
    tracing: axle::config::TracingConfig,
    log_level: String,
    log_format: String,
}

fn subcommand_usage(subcmd: &str) -> String {
    let about = match subcmd {
        "run" => "Start the API gateway server (supports SIGHUP zero-downtime config reload)",
        _ => "Validate configuration syntax, routes, and backend definitions (dry run)",
    };
    format!(
        "\
{about}

Usage: axle {subcmd} [OPTIONS]

Options:
  -c, --config <CONFIG>  Path to the YAML configuration file [default: axle.yaml]
  -h, --help             Print help"
    )
}

/// Strip a valid ASCII prefix from an `OsStr` without forcing UTF-8 conversion of the suffix.
fn strip_ascii_prefix(arg: &OsStr, prefix: &str) -> Option<PathBuf> {
    let bytes = arg.as_encoded_bytes();
    let suffix = bytes.strip_prefix(prefix.as_bytes())?;
    // SAFETY: `prefix` is valid ASCII so splitting immediately after it preserves
    // `OsStr`'s platform encoding invariants on the remainder `suffix`.
    let os_suffix = unsafe { OsStr::from_encoded_bytes_unchecked(suffix) };
    Some(PathBuf::from(os_suffix))
}

fn parse_config_flag(
    subcmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Result<PathBuf, i32> {
    let mut config = PathBuf::from("axle.yaml");
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            println!("{}", subcommand_usage(subcmd));
            return Err(0);
        }
        if arg == "--" {
            if let Some(extra) = args.next() {
                eprintln!("error: unexpected argument '{}'", extra.to_string_lossy());
                return Err(2);
            }
            break;
        }
        if arg == "-c" || arg == "--config" {
            let Some(val) = args.next() else {
                eprintln!(
                    "error: a value is required for '{} <CONFIG>' but none was supplied",
                    arg.to_string_lossy()
                );
                return Err(2);
            };
            config = PathBuf::from(val);
            continue;
        }
        if let Some(rest) = strip_ascii_prefix(&arg, "--config=") {
            config = rest;
            continue;
        }
        if let Some(rest) = strip_ascii_prefix(&arg, "-c=") {
            config = rest;
            continue;
        }
        if let Some(rest) = strip_ascii_prefix(&arg, "-c") {
            if !rest.as_os_str().is_empty() {
                config = rest;
                continue;
            }
        }
        eprintln!("error: unexpected argument '{}'", arg.to_string_lossy());
        return Err(2);
    }
    Ok(config)
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
fn parse_positive_kube_duration(flag: &str, raw: &str) -> Result<std::time::Duration, i32> {
    match axle::config::duration::parse_duration(raw) {
        Ok(d) if !d.is_zero() && d <= axle::config::duration::MAX_SAFE_DURATION => Ok(d),
        Ok(d) if d.is_zero() => {
            eprintln!("error: {flag} must be greater than 0");
            Err(2)
        }
        Ok(_) => {
            eprintln!("error: {flag} '{raw}' exceeds maximum supported duration (365d)");
            Err(2)
        }
        Err(msg) => {
            eprintln!("error: invalid {flag} '{raw}': {msg}");
            Err(2)
        }
    }
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
fn parse_tracing_protocol_flag(raw: &str) -> Result<axle::config::OtlpProtocol, i32> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "grpc" => Ok(axle::config::OtlpProtocol::Grpc),
        "http" | "http/protobuf" => Ok(axle::config::OtlpProtocol::Http),
        _ => {
            eprintln!("error: invalid --tracing-protocol '{raw}' (expected 'grpc' or 'http')");
            Err(2)
        }
    }
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
fn parse_tracing_sample_ratio_flag(raw: &str) -> Result<f64, i32> {
    match raw.trim().parse::<f64>() {
        Ok(r) if r.is_finite() && (0.0..=1.0).contains(&r) => Ok(r),
        _ => {
            eprintln!(
                "error: invalid --tracing-sample-ratio '{raw}' (expected finite number in 0.0..=1.0)"
            );
            Err(2)
        }
    }
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
fn validate_cli_tracing(tracing: &mut axle::config::TracingConfig) -> Result<(), i32> {
    if !tracing.sample_ratio.is_finite() || !(0.0..=1.0).contains(&tracing.sample_ratio) {
        eprintln!("error: --tracing-sample-ratio must be between 0.0 and 1.0");
        return Err(2);
    }
    if let Some(ep) = &mut tracing.otlp_endpoint {
        let trimmed = ep.trim();
        let valid_url = trimmed.parse::<http::Uri>().ok().is_some_and(|u| {
            matches!(u.scheme_str(), Some("http") | Some("https")) && u.authority().is_some()
        });
        if !valid_url {
            eprintln!(
                "error: invalid --tracing-endpoint '{}' (expected http:// or https:// URL)",
                axle::config::redact_url_userinfo(ep)
            );
            return Err(2);
        }
        *ep = trimmed.to_string();
    }
    if let Some(svc) = &mut tracing.service_name {
        let trimmed = svc.trim();
        if trimmed.is_empty() {
            eprintln!("error: --tracing-service-name must not be empty");
            return Err(2);
        }
        *svc = trimmed.to_string();
    }
    Ok(())
}

#[cfg(feature = "k8s")]
fn parse_kube_flags(mut args: impl Iterator<Item = OsString>) -> Result<KubeCliArgs, i32> {
    let mut mode = axle::k8s::KubeMode::Auto;
    let mut listen = "0.0.0.0:8080".to_string();
    let mut tls = false;
    let mut http3 = false;
    let mut http3_advertised_port = None;
    let mut http_listen = None;
    let mut admin_listen = None;
    let mut https_redirect = false;
    let mut https_redirect_port = None;
    let mut proxy_protocol = false;
    let mut trusted_proxies = Vec::new();
    let mut proxy_protocol_trusted_proxies = Vec::new();
    let mut default_timeout = None;
    let mut connect_timeout = None;
    let mut max_body_bytes = None;
    let mut idle_timeout = None;
    let mut write_timeout = None;
    let mut controller_name = "axle.io/gateway-controller".to_string();
    let mut ingress_class = "axle".to_string();
    let mut namespace = None;
    let mut kubeconfig = None;
    let mut publish_address = None;
    let mut leader_election = true;
    let mut allow_loopback_endpoints = false;
    let mut lease_namespace = None;
    let mut lease_name = None;
    let mut tracing = axle::config::TracingConfig::default();
    let mut log_level = "info".to_string();
    let mut log_format = "json".to_string();

    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            println!("{KUBE_USAGE}");
            return Err(0);
        }
        if arg == "--tracing-enabled" {
            tracing.enabled = true;
            continue;
        }
        if arg == "--tracing-trust-incoming" {
            tracing.trust_incoming_trace = true;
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
        if arg == "--proxy-protocol" {
            proxy_protocol = true;
            continue;
        }
        if arg == "--no-leader-election" {
            leader_election = false;
            continue;
        }
        if arg == "--allow-loopback-endpoints" {
            allow_loopback_endpoints = true;
            continue;
        }
        if arg == "--kubeconfig" {
            let Some(v) = args.next() else {
                eprintln!("error: a value is required for '--kubeconfig <PATH>'");
                return Err(2);
            };
            kubeconfig = Some(PathBuf::from(v));
            continue;
        }
        if let Some(p) = strip_ascii_prefix(&arg, "--kubeconfig=") {
            kubeconfig = Some(p);
            continue;
        }

        let s = arg.to_string_lossy();
        let (flag, inline_val) = match s.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (s.as_ref(), None),
        };
        let mut next_val = |name: &str| -> Result<String, i32> {
            if let Some(v) = inline_val.clone() {
                return Ok(v);
            }
            match args.next() {
                Some(v) => Ok(v.to_string_lossy().into_owned()),
                None => {
                    eprintln!("error: a value is required for '{name}'");
                    Err(2)
                }
            }
        };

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
            "--listen" => listen = next_val("--listen")?,
            "--http3-advertised-port" => {
                let v = next_val("--http3-advertised-port")?;
                let p: u16 = v.parse().map_err(|_| {
                    eprintln!("error: invalid --http3-advertised-port '{v}'");
                    2
                })?;
                if p == 0 {
                    eprintln!("error: --http3-advertised-port must be 1..=65535");
                    return Err(2);
                }
                http3_advertised_port = Some(p);
            }
            "--http-listen" => http_listen = Some(next_val("--http-listen")?),
            "--admin-listen" => admin_listen = Some(next_val("--admin-listen")?),
            "--https-redirect-port" => {
                let v = next_val("--https-redirect-port")?;
                let p: u16 = v.parse().map_err(|_| {
                    eprintln!("error: invalid --https-redirect-port '{v}'");
                    2
                })?;
                if p == 0 {
                    eprintln!("error: --https-redirect-port must be 1..=65535");
                    return Err(2);
                }
                https_redirect_port = Some(p);
            }
            "--trusted-proxies" => {
                let v = next_val("--trusted-proxies")?;
                trusted_proxies.extend(
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty()),
                );
            }
            "--proxy-protocol-trusted-proxies" => {
                let v = next_val("--proxy-protocol-trusted-proxies")?;
                proxy_protocol_trusted_proxies.extend(
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty()),
                );
            }
            "--default-timeout" => {
                let v = next_val("--default-timeout")?;
                default_timeout = Some(parse_positive_kube_duration("--default-timeout", &v)?);
            }
            "--connect-timeout" => {
                let v = next_val("--connect-timeout")?;
                connect_timeout = Some(parse_positive_kube_duration("--connect-timeout", &v)?);
            }
            "--max-body-bytes" => {
                let v = next_val("--max-body-bytes")?;
                match axle::config::size::parse_byte_size(&v) {
                    Ok(0) => {
                        eprintln!("error: --max-body-bytes must be greater than 0");
                        return Err(2);
                    }
                    Ok(sz) => max_body_bytes = Some(sz),
                    Err(msg) => {
                        eprintln!("error: invalid --max-body-bytes '{v}': {msg}");
                        return Err(2);
                    }
                }
            }
            "--idle-timeout" => {
                let v = next_val("--idle-timeout")?;
                idle_timeout = Some(parse_positive_kube_duration("--idle-timeout", &v)?);
            }
            "--write-timeout" => {
                let v = next_val("--write-timeout")?;
                write_timeout = Some(parse_positive_kube_duration("--write-timeout", &v)?);
            }
            "--controller-name" => controller_name = next_val("--controller-name")?,
            "--ingress-class" => ingress_class = next_val("--ingress-class")?,
            "--namespace" => namespace = Some(next_val("--namespace")?),
            "--publish-address" => publish_address = Some(next_val("--publish-address")?),
            "--lease-namespace" => lease_namespace = Some(next_val("--lease-namespace")?),
            "--lease-name" => lease_name = Some(next_val("--lease-name")?),
            "--tracing-endpoint" => tracing.otlp_endpoint = Some(next_val("--tracing-endpoint")?),
            "--tracing-protocol" => {
                let v = next_val("--tracing-protocol")?;
                tracing.protocol = Some(parse_tracing_protocol_flag(&v)?);
            }
            "--tracing-service-name" => {
                tracing.service_name = Some(next_val("--tracing-service-name")?)
            }
            "--tracing-sample-ratio" => {
                let v = next_val("--tracing-sample-ratio")?;
                tracing.sample_ratio = parse_tracing_sample_ratio_flag(&v)?;
            }
            "--log-level" => log_level = next_val("--log-level")?,
            "--log-format" => log_format = next_val("--log-format")?,
            _ => {
                eprintln!("error: unexpected argument '{s}'");
                return Err(2);
            }
        }
    }

    let parsed_listen: std::net::SocketAddr = match listen.parse() {
        Ok(a) => a,
        Err(_) => {
            eprintln!("error: invalid --listen socket address '{listen}'");
            return Err(2);
        }
    };
    let parsed_http = if let Some(hl) = &http_listen {
        match hl.parse::<std::net::SocketAddr>() {
            Ok(a) => {
                if a == parsed_listen && a.port() != 0 {
                    eprintln!("error: --http-listen must not be identical to --listen");
                    return Err(2);
                }
                Some(a)
            }
            Err(_) => {
                eprintln!("error: invalid --http-listen socket address '{hl}'");
                return Err(2);
            }
        }
    } else {
        None
    };
    if let Some(al) = &admin_listen {
        match al.parse::<std::net::SocketAddr>() {
            Ok(a) => {
                if (a == parsed_listen && a.port() != 0)
                    || parsed_http.is_some_and(|h| h == a && a.port() != 0)
                {
                    eprintln!(
                        "error: --admin-listen must not collide with --listen or --http-listen"
                    );
                    return Err(2);
                }
            }
            Err(_) => {
                eprintln!("error: invalid --admin-listen socket address '{al}'");
                return Err(2);
            }
        }
    }
    if https_redirect && http_listen.is_none() {
        eprintln!("error: --https-redirect requires --http-listen");
        return Err(2);
    }
    if https_redirect_port.is_some() && !https_redirect {
        eprintln!("error: --https-redirect-port requires --https-redirect");
        return Err(2);
    }
    if proxy_protocol && trusted_proxies.is_empty() && proxy_protocol_trusted_proxies.is_empty() {
        eprintln!(
            "error: --proxy-protocol requires --trusted-proxies or --proxy-protocol-trusted-proxies"
        );
        return Err(2);
    }
    for cidr in trusted_proxies
        .iter()
        .chain(proxy_protocol_trusted_proxies.iter())
    {
        if cidr.parse::<ipnet::IpNet>().is_err() && cidr.parse::<std::net::IpAddr>().is_err() {
            eprintln!("error: invalid proxy CIDR/IP '{cidr}'");
            return Err(2);
        }
    }
    let is_dns1123 = |s: &str| {
        !s.is_empty()
            && s.len() <= 63
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !s.starts_with('-')
            && !s.ends_with('-')
    };
    if let Some(ns) = &namespace {
        if !is_dns1123(ns) {
            eprintln!("error: invalid Kubernetes --namespace '{ns}'");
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
    if !matches!(log_format.to_ascii_lowercase().as_str(), "pretty" | "json") {
        eprintln!("error: invalid --log-format '{log_format}' (expected pretty or json)");
        return Err(2);
    }
    if !matches!(
        log_level.to_ascii_lowercase().as_str(),
        "trace" | "debug" | "info" | "warn" | "error"
    ) {
        eprintln!("error: invalid --log-level '{log_level}'");
        return Err(2);
    }
    validate_cli_tracing(&mut tracing)?;

    Ok(KubeCliArgs {
        mode,
        listen,
        tls,
        http3,
        http3_advertised_port,
        http_listen,
        admin_listen,
        https_redirect,
        https_redirect_port,
        proxy_protocol,
        trusted_proxies,
        proxy_protocol_trusted_proxies,
        default_timeout,
        connect_timeout,
        max_body_bytes,
        idle_timeout,
        write_timeout,
        controller_name,
        ingress_class,
        namespace,
        kubeconfig,
        publish_address,
        leader_election,
        allow_loopback_endpoints,
        lease_namespace,
        lease_name,
        tracing,
        log_level,
        log_format,
    })
}

#[cfg(feature = "pangolin")]
fn parse_l4_entrypoint_mapping(
    flag: &str,
    raw: &str,
    out: &mut std::collections::BTreeMap<String, u16>,
) -> Result<(), i32> {
    let mut added = false;
    for part in raw.split(',') {
        let entry = part.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((name_raw, port_raw)) = entry.split_once('=') else {
            eprintln!("error: invalid {flag} '{entry}' (expected NAME=PORT)");
            return Err(2);
        };
        let name = name_raw.trim();
        if name.is_empty() {
            eprintln!("error: empty entrypoint name in {flag} '{entry}'");
            return Err(2);
        }
        let port: u16 = port_raw.trim().parse().map_err(|_| {
            eprintln!("error: invalid port in {flag} '{entry}' (expected 1..=65535)");
            2
        })?;
        if port == 0 {
            eprintln!("error: port must be 1..=65535 in {flag} '{entry}'");
            return Err(2);
        }
        out.insert(name.to_string(), port);
        added = true;
    }
    if !added {
        eprintln!("error: empty value for {flag} (expected NAME=PORT)");
        return Err(2);
    }
    Ok(())
}

#[cfg(feature = "pangolin")]
fn parse_pangolin_flags(mut args: impl Iterator<Item = OsString>) -> Result<PangolinCliArgs, i32> {
    let mut endpoint = std::env::var("PANGOLIN_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://pangolin:3001/api/v1/traefik-config".to_string());
    let mut poll_interval = std::time::Duration::from_secs(5);
    let mut config_token = std::env::var("TRAEFIK_CONFIG_TOKEN")
        .ok()
        .or_else(|| std::env::var("PANGOLIN_CONFIG_TOKEN").ok())
        .filter(|s| !s.trim().is_empty());
    let mut api_base_url = None;
    let mut dynamic_config = None;
    let mut dashboard_domain = std::env::var("PANGOLIN_DASHBOARD_DOMAIN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut dashboard_next_url = "http://pangolin:3002".to_string();
    let mut dashboard_api_url = "http://pangolin:3000".to_string();
    let mut listen = "0.0.0.0:443".to_string();
    let mut http_listen: Option<String> = Some("0.0.0.0:80".to_string());
    let mut no_tls = false;
    let mut http3 = false;
    let mut http3_advertised_port = None;
    let mut admin_listen = None;
    let mut proxy_protocol = false;
    let mut trusted_proxies = Vec::new();
    let mut proxy_protocol_trusted_proxies = Vec::new();
    let mut ping_on_web = false;
    let mut traefik_api = false;
    let mut traefik_api_listen = None;
    let mut traefik_metrics = false;
    let mut http_entrypoint = "web".to_string();
    let mut https_entrypoint = "websecure".to_string();
    let mut web_middlewares = Vec::new();
    let mut websecure_middlewares = Vec::new();
    let mut allow_encoded_slash = false;
    let mut access_log_file = None;
    let mut acme_email = std::env::var("ACME_EMAIL").unwrap_or_default();
    let mut acme_storage = PathBuf::from(
        std::env::var("ACME_STORAGE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/letsencrypt".to_string()),
    );
    let mut acme_directory = axle::acme::client::LETS_ENCRYPT_PRODUCTION.to_string();
    let mut acme_disable = false;
    let mut acme_challenge = axle::acme::client::AcmeChallengeType::Auto;
    let mut acme_resolvers: std::collections::HashMap<
        String,
        axle::acme::client::AcmeChallengeType,
    > = std::collections::HashMap::new();
    let mut acme_eab_kid = std::env::var("ACME_EAB_KID")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut acme_eab_hmac = std::env::var("ACME_EAB_HMAC")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut acme_dns_provider_name: Option<String> = None;
    let mut acme_cf_api_token = std::env::var("CF_DNS_API_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut acme_cf_cli_explicit = false;
    let mut acme_dns_webhook_url: Option<String> = None;
    let mut acme_dns_webhook_token = std::env::var("ACME_DNS_WEBHOOK_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut acme_dns_hook: Option<PathBuf> = None;
    let mut acme_dns_propagation_delay = axle::acme::dns::DEFAULT_DNS_PROPAGATION_DELAY;
    let mut import_traefik_acme = None;
    let mut acme_export_traefik_json = None;
    let mut static_cert = None;
    let mut static_key = None;
    let mut insecure_skip_verify = false;
    let mut trust_ips = Vec::new();
    let mut disable_default_cf_ips = false;
    let mut allow_raw_resources = true;
    let mut l4_bind_ip: std::net::IpAddr = "0.0.0.0".parse().unwrap();
    let mut tcp_entrypoints = std::collections::BTreeMap::new();
    let mut udp_entrypoints = std::collections::BTreeMap::new();
    let mut default_timeout = std::time::Duration::from_secs(30 * 60);
    let mut connect_timeout = std::time::Duration::from_secs(10);
    #[cfg(target_pointer_width = "64")]
    let mut max_body_bytes: usize = 10 * 1024 * 1024 * 1024; // 10 GiB
    #[cfg(not(target_pointer_width = "64"))]
    let mut max_body_bytes: usize = 1024 * 1024 * 1024; // 1 GiB
    let mut idle_timeout = std::time::Duration::from_secs(300);
    let mut write_timeout = std::time::Duration::from_secs(300);
    let mut tracing = axle::config::TracingConfig::default();
    let mut log_level = "info".to_string();
    let mut log_format = "json".to_string();

    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            println!("{PANGOLIN_USAGE}");
            return Err(0);
        }
        if arg == "--tracing-enabled" {
            tracing.enabled = true;
            continue;
        }
        if arg == "--tracing-trust-incoming" {
            tracing.trust_incoming_trace = true;
            continue;
        }
        if arg == "--no-tls" {
            no_tls = true;
            acme_disable = true;
            http_listen = None;
            continue;
        }
        if arg == "--http3" {
            http3 = true;
            continue;
        }
        if arg == "--acme-staging" {
            acme_directory = axle::acme::client::LETS_ENCRYPT_STAGING.to_string();
            continue;
        }
        if arg == "--acme-disable" {
            acme_disable = true;
            continue;
        }
        if arg == "--verify-upstream-tls" {
            insecure_skip_verify = false;
            continue;
        }
        if arg == "--insecure-skip-verify" {
            insecure_skip_verify = true;
            continue;
        }
        if arg == "--disable-default-cf-ips" {
            disable_default_cf_ips = true;
            continue;
        }
        if arg == "--disable-raw-resources" {
            allow_raw_resources = false;
            continue;
        }
        if arg == "--allow-encoded-slash" {
            allow_encoded_slash = true;
            continue;
        }
        if arg == "--proxy-protocol" {
            proxy_protocol = true;
            continue;
        }
        if arg == "--ping-on-web" {
            ping_on_web = true;
            continue;
        }
        if arg == "--traefik-api" {
            traefik_api = true;
            continue;
        }
        if arg == "--traefik-metrics" {
            traefik_metrics = true;
            continue;
        }

        let s = arg.to_string_lossy();
        let (flag, inline_val) = match s.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (s.as_ref(), None),
        };
        let mut next_val = |name: &str| -> Result<String, i32> {
            if let Some(v) = inline_val.clone() {
                return Ok(v);
            }
            match args.next() {
                Some(v) => Ok(v.to_string_lossy().into_owned()),
                None => {
                    eprintln!("error: a value is required for '{name}'");
                    Err(2)
                }
            }
        };

        match flag {
            "--endpoint" => endpoint = next_val("--endpoint")?,
            "--poll-interval" => {
                let v = next_val("--poll-interval")?;
                poll_interval = parse_positive_kube_duration("--poll-interval", &v)?;
            }
            "--config-token" => config_token = Some(next_val("--config-token")?),
            "--api-base-url" => api_base_url = Some(next_val("--api-base-url")?),
            "--dynamic-config" => {
                dynamic_config = Some(PathBuf::from(next_val("--dynamic-config")?))
            }
            "--dashboard-domain" => dashboard_domain = Some(next_val("--dashboard-domain")?),
            "--dashboard-next-url" => dashboard_next_url = next_val("--dashboard-next-url")?,
            "--dashboard-api-url" => dashboard_api_url = next_val("--dashboard-api-url")?,
            "--listen" => listen = next_val("--listen")?,
            "--http3-advertised-port" => {
                let v = next_val("--http3-advertised-port")?;
                let p: u16 = v.parse().map_err(|_| {
                    eprintln!("error: invalid --http3-advertised-port '{v}'");
                    2
                })?;
                if p == 0 {
                    eprintln!("error: --http3-advertised-port must be 1..=65535");
                    return Err(2);
                }
                http3_advertised_port = Some(p);
            }
            "--http-listen" => {
                let v = next_val("--http-listen")?;
                http_listen = if v.is_empty() || v.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(v)
                };
            }
            "--admin-listen" => admin_listen = Some(next_val("--admin-listen")?),
            "--trusted-proxies" => {
                let v = next_val("--trusted-proxies")?;
                trusted_proxies.extend(
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty()),
                );
            }
            "--proxy-protocol-trusted-proxies" => {
                let v = next_val("--proxy-protocol-trusted-proxies")?;
                proxy_protocol_trusted_proxies.extend(
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty()),
                );
            }
            "--traefik-api-listen" => {
                traefik_api_listen = Some(next_val("--traefik-api-listen")?);
            }
            "--http-entrypoint" => http_entrypoint = next_val("--http-entrypoint")?,
            "--https-entrypoint" => https_entrypoint = next_val("--https-entrypoint")?,
            "--web-middlewares" => {
                let v = next_val("--web-middlewares")?;
                web_middlewares.extend(
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty()),
                );
            }
            "--websecure-middlewares" => {
                let v = next_val("--websecure-middlewares")?;
                websecure_middlewares.extend(
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty()),
                );
            }
            "--access-log-file" => {
                access_log_file = Some(PathBuf::from(next_val("--access-log-file")?));
            }
            "--acme-email" => acme_email = next_val("--acme-email")?,
            "--acme-storage" => acme_storage = PathBuf::from(next_val("--acme-storage")?),
            "--acme-directory" => acme_directory = next_val("--acme-directory")?,
            "--acme-challenge" => {
                let v = next_val("--acme-challenge")?;
                acme_challenge = axle::acme::client::AcmeChallengeType::parse(&v).map_err(|e| {
                    eprintln!("error: {e}");
                    2
                })?;
            }
            "--acme-resolver" => {
                let v = next_val("--acme-resolver")?;
                for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let Some((name, chal)) = item.split_once('=') else {
                        eprintln!(
                            "error: invalid --acme-resolver '{item}' (expected NAME=CHALLENGE)"
                        );
                        return Err(2);
                    };
                    let name = name.trim();
                    if name.is_empty() {
                        eprintln!("error: --acme-resolver name must not be empty");
                        return Err(2);
                    }
                    let parsed =
                        axle::acme::client::AcmeChallengeType::parse(chal).map_err(|e| {
                            eprintln!("error: invalid --acme-resolver '{item}': {e}");
                            2
                        })?;
                    acme_resolvers.insert(name.to_string(), parsed);
                }
            }
            "--acme-eab-kid" => acme_eab_kid = Some(next_val("--acme-eab-kid")?),
            "--acme-eab-hmac" => acme_eab_hmac = Some(next_val("--acme-eab-hmac")?),
            "--acme-dns-provider" => {
                acme_dns_provider_name = Some(next_val("--acme-dns-provider")?)
            }
            "--acme-cf-api-token" => {
                acme_cf_api_token = Some(next_val("--acme-cf-api-token")?);
                acme_cf_cli_explicit = true;
            }
            "--acme-dns-webhook-url" => {
                acme_dns_webhook_url = Some(next_val("--acme-dns-webhook-url")?)
            }
            "--acme-dns-webhook-token" => {
                acme_dns_webhook_token = Some(next_val("--acme-dns-webhook-token")?)
            }
            "--acme-dns-hook" => acme_dns_hook = Some(PathBuf::from(next_val("--acme-dns-hook")?)),
            "--acme-dns-propagation-delay" => {
                let v = next_val("--acme-dns-propagation-delay")?;
                let dur = parse_positive_kube_duration("--acme-dns-propagation-delay", &v)?;
                if dur < std::time::Duration::from_secs(1)
                    || dur > axle::acme::dns::MAX_DNS_PROPAGATION_DELAY
                {
                    eprintln!(
                        "error: --acme-dns-propagation-delay must be between 1s and {}s",
                        axle::acme::dns::MAX_DNS_PROPAGATION_DELAY.as_secs()
                    );
                    return Err(2);
                }
                acme_dns_propagation_delay = dur;
            }
            "--import-traefik-acme" => {
                import_traefik_acme = Some(PathBuf::from(next_val("--import-traefik-acme")?))
            }
            "--acme-export-traefik-json" => {
                acme_export_traefik_json =
                    Some(PathBuf::from(next_val("--acme-export-traefik-json")?))
            }
            "--static-cert" => static_cert = Some(PathBuf::from(next_val("--static-cert")?)),
            "--static-key" => static_key = Some(PathBuf::from(next_val("--static-key")?)),
            "--trust-ips" => {
                let v = next_val("--trust-ips")?;
                trust_ips.extend(
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty()),
                );
            }
            "--l4-bind-ip" => {
                let v = next_val("--l4-bind-ip")?;
                l4_bind_ip = v.parse().map_err(|_| {
                    eprintln!("error: invalid --l4-bind-ip '{v}'");
                    2
                })?;
            }
            "--tcp-entrypoint" => {
                let v = next_val("--tcp-entrypoint")?;
                parse_l4_entrypoint_mapping("--tcp-entrypoint", &v, &mut tcp_entrypoints)?;
            }
            "--udp-entrypoint" => {
                let v = next_val("--udp-entrypoint")?;
                parse_l4_entrypoint_mapping("--udp-entrypoint", &v, &mut udp_entrypoints)?;
            }
            "--default-timeout" => {
                let v = next_val("--default-timeout")?;
                default_timeout = parse_positive_kube_duration("--default-timeout", &v)?;
            }
            "--connect-timeout" => {
                let v = next_val("--connect-timeout")?;
                connect_timeout = parse_positive_kube_duration("--connect-timeout", &v)?;
            }
            "--max-body-bytes" => {
                let v = next_val("--max-body-bytes")?;
                let parsed = axle::config::size::parse_byte_size(&v).map_err(|msg| {
                    eprintln!("error: invalid --max-body-bytes '{v}': {msg}");
                    2
                })?;
                if parsed == 0 {
                    eprintln!("error: --max-body-bytes must be greater than 0");
                    return Err(2);
                }
                max_body_bytes = parsed;
            }
            "--idle-timeout" => {
                let v = next_val("--idle-timeout")?;
                idle_timeout = parse_positive_kube_duration("--idle-timeout", &v)?;
            }
            "--write-timeout" => {
                let v = next_val("--write-timeout")?;
                write_timeout = parse_positive_kube_duration("--write-timeout", &v)?;
            }
            "--tracing-endpoint" => tracing.otlp_endpoint = Some(next_val("--tracing-endpoint")?),
            "--tracing-protocol" => {
                let v = next_val("--tracing-protocol")?;
                tracing.protocol = Some(parse_tracing_protocol_flag(&v)?);
            }
            "--tracing-service-name" => {
                tracing.service_name = Some(next_val("--tracing-service-name")?)
            }
            "--tracing-sample-ratio" => {
                let v = next_val("--tracing-sample-ratio")?;
                tracing.sample_ratio = parse_tracing_sample_ratio_flag(&v)?;
            }
            "--log-level" => log_level = next_val("--log-level")?,
            "--log-format" => log_format = next_val("--log-format")?,
            other => {
                eprintln!("error: unrecognized flag '{other}' for 'axle pangolin'");
                return Err(2);
            }
        }
    }

    // Validate listener socket addresses and reject collisions (exempting ephemeral port 0)
    let parsed_listen: std::net::SocketAddr = listen.parse().map_err(|_| {
        eprintln!("error: invalid --listen address '{listen}'");
        2
    })?;
    let parsed_http_listen: Option<std::net::SocketAddr> = match &http_listen {
        Some(addr) => {
            let sa: std::net::SocketAddr = addr.parse().map_err(|_| {
                eprintln!("error: invalid --http-listen address '{addr}'");
                2
            })?;
            if sa.port() != 0 && sa == parsed_listen {
                eprintln!("error: --http-listen '{addr}' must not collide with --listen");
                return Err(2);
            }
            Some(sa)
        }
        None => None,
    };
    let parsed_admin_listen: Option<std::net::SocketAddr> = match &admin_listen {
        Some(addr) => {
            let sa: std::net::SocketAddr = addr.parse().map_err(|_| {
                eprintln!("error: invalid --admin-listen address '{addr}'");
                2
            })?;
            if sa.port() != 0 && (sa == parsed_listen || parsed_http_listen == Some(sa)) {
                eprintln!(
                    "error: --admin-listen '{addr}' must not collide with --listen/--http-listen"
                );
                return Err(2);
            }
            Some(sa)
        }
        None => None,
    };
    if let Some(addr) = &traefik_api_listen {
        let sa: std::net::SocketAddr = addr.parse().map_err(|_| {
            eprintln!("error: invalid --traefik-api-listen address '{addr}'");
            2
        })?;
        if sa.port() != 0
            && (sa == parsed_listen
                || parsed_http_listen == Some(sa)
                || parsed_admin_listen == Some(sa))
        {
            eprintln!(
                "error: --traefik-api-listen '{addr}' must not collide with --listen/--http-listen/--admin-listen"
            );
            return Err(2);
        }
    }
    if static_cert.is_some() != static_key.is_some() {
        eprintln!("error: --static-cert and --static-key must be provided together");
        return Err(2);
    }
    if proxy_protocol && trusted_proxies.is_empty() && proxy_protocol_trusted_proxies.is_empty() {
        eprintln!(
            "error: --proxy-protocol requires --trusted-proxies or --proxy-protocol-trusted-proxies"
        );
        return Err(2);
    }
    for cidr in trusted_proxies
        .iter()
        .chain(proxy_protocol_trusted_proxies.iter())
    {
        if cidr.parse::<ipnet::IpNet>().is_err() && cidr.parse::<std::net::IpAddr>().is_err() {
            eprintln!("error: invalid proxy CIDR/IP '{cidr}'");
            return Err(2);
        }
    }
    if !no_tls && !acme_disable && http_listen.is_none() {
        if acme_challenge == axle::acme::client::AcmeChallengeType::Http01 {
            eprintln!(
                "error: --acme-challenge=http01 cannot be used with --http-listen=none (use tlsalpn01, dns01, or auto)"
            );
            return Err(2);
        }
        if let Some((res_name, _)) = acme_resolvers
            .iter()
            .find(|(_, &ch)| ch == axle::acme::client::AcmeChallengeType::Http01)
        {
            eprintln!(
                "error: --acme-resolver={res_name}=http01 cannot be used with --http-listen=none (use tlsalpn01 or dns01)"
            );
            return Err(2);
        }
    }
    if let (Some(ref imp), Some(ref exp)) = (&import_traefik_acme, &acme_export_traefik_json) {
        if axle::acme::manager::paths_equivalent(imp, exp) {
            eprintln!(
                "error: --import-traefik-acme and --acme-export-traefik-json must not point to the same path"
            );
            return Err(2);
        }
    }
    let acme_eab = match (acme_eab_kid, acme_eab_hmac) {
        (None, None) => None,
        (Some(kid), Some(hmac)) => {
            match axle::acme::crypto::AcmeEabConfig::from_base64url(kid, &hmac) {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    eprintln!("error: {e}");
                    return Err(2);
                }
            }
        }
        _ => {
            eprintln!(
                "error: --acme-eab-kid (ACME_EAB_KID) and --acme-eab-hmac (ACME_EAB_HMAC) must both be provided together"
            );
            return Err(2);
        }
    };
    if let Some(ref wh_url) = acme_dns_webhook_url {
        let valid_uri = wh_url.parse::<http::Uri>().ok().is_some_and(|u| {
            matches!(u.scheme_str(), Some("http") | Some("https")) && u.authority().is_some()
        });
        if !valid_uri {
            eprintln!(
                "error: invalid --acme-dns-webhook-url (expected http:// or https:// URL with host)"
            );
            return Err(2);
        }
    }
    let acme_dns_provider = resolve_dns_provider(
        acme_dns_provider_name.as_deref(),
        acme_cf_api_token,
        acme_cf_cli_explicit,
        acme_dns_webhook_url,
        acme_dns_webhook_token,
        acme_dns_hook,
    )
    .map_err(|e| {
        eprintln!("error: {e}");
        2
    })?;
    for cidr in &trust_ips {
        let valid =
            cidr.parse::<ipnet::IpNet>().is_ok() || cidr.parse::<std::net::IpAddr>().is_ok();
        if !valid {
            eprintln!("error: invalid IP/CIDR '{cidr}' in --trust-ips");
            return Err(2);
        }
    }
    if !matches!(
        log_level.to_ascii_lowercase().as_str(),
        "trace" | "debug" | "info" | "warn" | "error"
    ) {
        eprintln!(
            "error: invalid --log-level '{log_level}' (expected trace, debug, info, warn, or error)"
        );
        return Err(2);
    }
    if !matches!(log_format.to_ascii_lowercase().as_str(), "json" | "pretty") {
        eprintln!("error: invalid --log-format '{log_format}' (expected 'json' or 'pretty')");
        return Err(2);
    }
    validate_cli_tracing(&mut tracing)?;

    Ok(PangolinCliArgs {
        endpoint,
        poll_interval,
        config_token,
        api_base_url,
        dynamic_config,
        dashboard_domain,
        dashboard_next_url,
        dashboard_api_url,
        listen,
        http_listen,
        no_tls,
        http3,
        http3_advertised_port,
        admin_listen,
        proxy_protocol,
        trusted_proxies,
        proxy_protocol_trusted_proxies,
        ping_on_web,
        traefik_api,
        traefik_api_listen,
        traefik_metrics,
        http_entrypoint,
        https_entrypoint,
        web_middlewares,
        websecure_middlewares,
        allow_encoded_slash,
        access_log_file,
        acme_email,
        acme_storage,
        acme_directory,
        acme_disable,
        acme_challenge,
        acme_resolvers,
        acme_eab,
        acme_dns_provider,
        acme_dns_propagation_delay,
        import_traefik_acme,
        acme_export_traefik_json,
        static_cert,
        static_key,
        insecure_skip_verify,
        trust_ips,
        disable_default_cf_ips,
        allow_raw_resources,
        l4_bind_ip,
        tcp_entrypoints,
        udp_entrypoints,
        default_timeout,
        connect_timeout,
        max_body_bytes,
        idle_timeout,
        write_timeout,
        tracing,
        log_level,
        log_format,
    })
}

#[cfg(feature = "pangolin")]
fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(feature = "pangolin")]
fn resolve_dns_provider(
    explicit_provider: Option<&str>,
    cf_token: Option<String>,
    cf_cli_explicit: bool,
    webhook_url: Option<String>,
    webhook_token: Option<String>,
    hook_cmd: Option<PathBuf>,
) -> Result<Option<axle::acme::dns::Dns01Provider>, String> {
    use axle::acme::dns::Dns01Provider;

    let do_token = non_empty_env("DO_AUTH_TOKEN");
    let pb_key = non_empty_env("PORKBUN_API_KEY");
    let pb_secret = non_empty_env("PORKBUN_SECRET_API_KEY");
    let hetzner_key = non_empty_env("HETZNER_API_KEY");
    let duckdns_token = non_empty_env("DUCKDNS_TOKEN");
    let desec_token = non_empty_env("DESEC_TOKEN");
    let aws_key = non_empty_env("AWS_ACCESS_KEY_ID");
    let aws_secret = non_empty_env("AWS_SECRET_ACCESS_KEY");
    let aws_session = non_empty_env("AWS_SESSION_TOKEN");

    if let Some(raw_name) = explicit_provider {
        let name = raw_name.trim().to_ascii_lowercase();
        return match name.as_str() {
            "cloudflare" | "cf" => {
                let api_token = cf_token.ok_or_else(|| {
                    "--acme-dns-provider=cloudflare requires --acme-cf-api-token or CF_DNS_API_TOKEN"
                        .to_string()
                })?;
                Ok(Some(Dns01Provider::Cloudflare {
                    api_token,
                    api_base: None,
                }))
            }
            "digitalocean" | "do" => {
                let api_token = do_token.ok_or_else(|| {
                    "--acme-dns-provider=digitalocean requires DO_AUTH_TOKEN".to_string()
                })?;
                Ok(Some(Dns01Provider::DigitalOcean {
                    api_token,
                    api_base: None,
                }))
            }
            "porkbun" => match (pb_key, pb_secret) {
                (Some(api_key), Some(secret_api_key)) => Ok(Some(Dns01Provider::Porkbun {
                    api_key,
                    secret_api_key,
                    api_base: None,
                })),
                _ => Err(
                    "--acme-dns-provider=porkbun requires PORKBUN_API_KEY and PORKBUN_SECRET_API_KEY"
                        .to_string(),
                ),
            },
            "hetzner" => {
                let api_key = hetzner_key.ok_or_else(|| {
                    "--acme-dns-provider=hetzner requires HETZNER_API_KEY".to_string()
                })?;
                Ok(Some(Dns01Provider::Hetzner {
                    api_key,
                    api_base: None,
                }))
            }
            "duckdns" => {
                let token = duckdns_token.ok_or_else(|| {
                    "--acme-dns-provider=duckdns requires DUCKDNS_TOKEN".to_string()
                })?;
                Ok(Some(Dns01Provider::DuckDns {
                    token,
                    api_base: None,
                }))
            }
            "desec" => {
                let token = desec_token
                    .ok_or_else(|| "--acme-dns-provider=desec requires DESEC_TOKEN".to_string())?;
                Ok(Some(Dns01Provider::DeSec {
                    token,
                    api_base: None,
                }))
            }
            "route53" => match (aws_key, aws_secret) {
                (Some(access_key_id), Some(secret_access_key)) => Ok(Some(Dns01Provider::Route53 {
                    access_key_id,
                    secret_access_key,
                    session_token: aws_session,
                    api_base: None,
                })),
                _ => Err(
                    "--acme-dns-provider=route53 requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"
                        .to_string(),
                ),
            },
            "webhook" => {
                let url = webhook_url.ok_or_else(|| {
                    "--acme-dns-provider=webhook requires --acme-dns-webhook-url".to_string()
                })?;
                Ok(Some(Dns01Provider::Webhook {
                    url,
                    token: webhook_token,
                }))
            }
            "hook" => {
                let command = hook_cmd.ok_or_else(|| {
                    "--acme-dns-provider=hook requires --acme-dns-hook <PATH>".to_string()
                })?;
                Ok(Some(Dns01Provider::Hook { command }))
            }
            other => Err(format!(
                "unrecognized --acme-dns-provider '{other}' (expected cloudflare, digitalocean, porkbun, hetzner, duckdns, desec, route53, webhook, or hook)"
            )),
        };
    }

    // Auto-detect: explicit CLI flags first, then provider env vars
    if cf_cli_explicit {
        if let Some(api_token) = cf_token {
            return Ok(Some(Dns01Provider::Cloudflare {
                api_token,
                api_base: None,
            }));
        }
    }
    if let Some(url) = webhook_url {
        return Ok(Some(Dns01Provider::Webhook {
            url,
            token: webhook_token,
        }));
    }
    if let Some(command) = hook_cmd {
        return Ok(Some(Dns01Provider::Hook { command }));
    }
    if let Some(api_token) = cf_token {
        return Ok(Some(Dns01Provider::Cloudflare {
            api_token,
            api_base: None,
        }));
    }
    if let Some(api_token) = do_token {
        return Ok(Some(Dns01Provider::DigitalOcean {
            api_token,
            api_base: None,
        }));
    }
    if let (Some(api_key), Some(secret_api_key)) = (pb_key, pb_secret) {
        return Ok(Some(Dns01Provider::Porkbun {
            api_key,
            secret_api_key,
            api_base: None,
        }));
    }
    if let Some(api_key) = hetzner_key {
        return Ok(Some(Dns01Provider::Hetzner {
            api_key,
            api_base: None,
        }));
    }
    if let Some(token) = duckdns_token {
        return Ok(Some(Dns01Provider::DuckDns {
            token,
            api_base: None,
        }));
    }
    if let Some(token) = desec_token {
        return Ok(Some(Dns01Provider::DeSec {
            token,
            api_base: None,
        }));
    }
    if let (Some(access_key_id), Some(secret_access_key)) = (aws_key, aws_secret) {
        return Ok(Some(Dns01Provider::Route53 {
            access_key_id,
            secret_access_key,
            session_token: aws_session,
            api_base: None,
        }));
    }
    Ok(None)
}

fn parse_cli_from(mut args: impl Iterator<Item = OsString>) -> Result<Commands, i32> {
    let Some(first) = args.next() else {
        eprintln!("{}", top_usage());
        return Err(2);
    };
    if first == "-h" || first == "--help" {
        println!("{}", top_usage());
        return Err(0);
    }
    if first == "-V" || first == "--version" {
        println!("axle {VERSION}");
        return Err(0);
    }
    if first == "help" {
        match args.next() {
            None => {
                println!("{}", top_usage());
                return Err(0);
            }
            Some(sub) if sub == "run" => {
                println!("{}", subcommand_usage("run"));
                return Err(0);
            }
            Some(sub) if sub == "check" => {
                println!("{}", subcommand_usage("check"));
                return Err(0);
            }
            #[cfg(feature = "k8s")]
            Some(sub) if sub == "kube" => {
                println!("{KUBE_USAGE}");
                return Err(0);
            }
            #[cfg(feature = "pangolin")]
            Some(sub) if sub == "pangolin" => {
                println!("{PANGOLIN_USAGE}");
                return Err(0);
            }
            Some(other) => {
                eprintln!(
                    "error: unrecognized subcommand '{}'\n\nFor more information, try '--help'.",
                    other.to_string_lossy()
                );
                return Err(2);
            }
        }
    }
    if first == "run" {
        return parse_config_flag("run", args).map(|config| Commands::Run { config });
    }
    if first == "check" {
        return parse_config_flag("check", args).map(|config| Commands::Check { config });
    }
    #[cfg(feature = "k8s")]
    if first == "kube" {
        return parse_kube_flags(args).map(|k| Commands::Kube(Box::new(k)));
    }
    #[cfg(feature = "pangolin")]
    if first == "pangolin" {
        return parse_pangolin_flags(args).map(|p| Commands::Pangolin(Box::new(p)));
    }
    eprintln!(
        "error: unrecognized subcommand '{}'\n\nFor more information, try '--help'.",
        first.to_string_lossy()
    );
    Err(2)
}

fn parse_cli() -> Result<Commands, i32> {
    parse_cli_from(std::env::args_os().skip(1))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                error!(error = %err, "failed to install SIGTERM handler; falling back to Ctrl+C only");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(unix)]
fn spawn_sighup_reloader(
    holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
    config_path: PathBuf,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(mut sighup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };

        while sighup.recv().await.is_some() {
            info!(config = %config_path.display(), "SIGHUP received, reloading configuration...");
            let holder_bg = Arc::clone(&holder);
            let tls_bg = Arc::clone(&tls_holder);
            let path_bg = config_path.clone();
            let reload_res = tokio::task::spawn_blocking(move || {
                reload_state_from_file_with_tls(&holder_bg, Some(&tls_bg), &path_bg)
            })
            .await;
            match reload_res {
                Ok(Ok(_)) => {
                    let loaded = holder.load();
                    info!(
                        endpoints = loaded.config.endpoints.len(),
                        "configuration reloaded successfully (zero downtime)"
                    );
                }
                Ok(Err(err)) => {
                    error!(
                        error = %err,
                        "configuration reload failed; keeping previous active configuration"
                    );
                }
                Err(err) => {
                    error!(
                        error = %err,
                        "configuration reload worker panicked; keeping previous active configuration"
                    );
                }
            }
        }
    })
}

/// Emit a post-init fatal error through structured `tracing::error!` and fall back to stderr
/// when the `fmt` log layer suppresses `axle` `ERROR` events (e.g. `logging.level: "off"` or
/// narrow `RUST_LOG`, even when OpenTelemetry tracing is enabled) so fatal CLI exits are never silent.
fn log_fatal_error(
    telemetry_guard: &axle::telemetry::TelemetryGuard,
    context: &str,
    err: &dyn std::fmt::Display,
) {
    error!(error = %err, "{context}");
    if !telemetry_guard.fmt_error_enabled() {
        eprintln!("ERROR ({context}): {err}");
    }
}

#[cfg_attr(target_os = "linux", tokio::main(worker_threads = 1))]
#[cfg_attr(not(target_os = "linux"), tokio::main)]
async fn main() -> ExitCode {
    let command = match parse_cli() {
        Ok(cmd) => cmd,
        Err(0) => return ExitCode::SUCCESS,
        Err(code) => return ExitCode::from(code as u8),
    };

    match command {
        Commands::Check { config } => match GatewayConfig::from_file(&config) {
            Ok(cfg) => match GatewayState::from_config_for_check(&cfg) {
                Ok(_) => {
                    if let Some(tls_cfg) = &cfg.server.tls {
                        if let Err(e) = build_tls_acceptor(tls_cfg) {
                            eprintln!("TLS ERROR: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                    println!(
                        "OK: '{}' is valid ({} endpoints, listen={})",
                        config.display(),
                        cfg.endpoints.len(),
                        cfg.server.listen
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Run { config } => {
            let cfg = match GatewayConfig::from_file(&config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return ExitCode::FAILURE;
                }
            };

            let telemetry_guard =
                match init_logging_and_tracing(&cfg.logging, &cfg.tracing, &cfg.name) {
                    Ok(g) => g,
                    Err(e) => {
                        eprintln!("TRACING ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };

            // Build `TlsAcceptor` BEFORE `GatewayState` so the exact mTLS CA/CRL policy hash
            // parsed by the acceptor is passed directly into `GatewayState` (eliminates startup
            // duplicate-read TOCTOU races that could permanently return 421 until SIGHUP).
            let tls_acceptor = match &cfg.server.tls {
                Some(tls_cfg) => match build_tls_acceptor(tls_cfg) {
                    Ok(a) => Some(a),
                    Err(e) => {
                        log_fatal_error(&telemetry_guard, "TLS configuration error", &e);
                        let _ =
                            tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let startup_mtls_hash = tls_acceptor
                .as_ref()
                .map(|a| axle::tls::listener_mtls_policy_hash_for_config(a.config()));

            let state = match GatewayState::from_config_with_listener_policy_hash(
                &cfg,
                startup_mtls_hash,
            ) {
                Ok(s) => s,
                Err(e) => {
                    log_fatal_error(&telemetry_guard, "gateway state initialization failed", &e);
                    let _ = tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;
                    return ExitCode::FAILURE;
                }
            };

            let holder = Arc::new(ArcSwap::from_pointee(state));
            let tls_holder = Arc::new(ArcSwap::from_pointee(tls_acceptor));

            #[cfg(unix)]
            let sighup_handle =
                spawn_sighup_reloader(Arc::clone(&holder), Arc::clone(&tls_holder), config);

            let run_res = run_server_thread_per_core(holder, tls_holder, shutdown_signal()).await;
            #[cfg(unix)]
            sighup_handle.abort();
            if let Err(ref e) = run_res {
                log_fatal_error(&telemetry_guard, "gateway server exited with error", e);
            }
            let _ = tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;

            if run_res.is_err() {
                return ExitCode::FAILURE;
            }

            ExitCode::SUCCESS
        }
        #[cfg(feature = "k8s")]
        Commands::Kube(cli) => {
            let log_cfg = axle::config::LoggingConfig {
                level: cli.log_level,
                format: if cli.log_format.eq_ignore_ascii_case("pretty") {
                    axle::config::LogFormat::Pretty
                } else {
                    axle::config::LogFormat::Json
                },
            };
            let tracing_cfg = cli.tracing;
            let telemetry_guard =
                match init_logging_and_tracing(&log_cfg, &tracing_cfg, "axle-kube") {
                    Ok(g) => g,
                    Err(e) => {
                        eprintln!("LOGGING ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };

            let mut ctrl_cfg = axle::k8s::KubeControllerConfig {
                mode: cli.mode,
                controller_name: cli.controller_name,
                ingress_class: cli.ingress_class,
                namespace: cli.namespace,
                kubeconfig: cli.kubeconfig.clone(),
                publish_address: cli.publish_address,
                tracing: tracing_cfg,
                tls_enabled: cli.tls,
                leader_election: cli.leader_election,
                allow_loopback_endpoints: cli.allow_loopback_endpoints,
                ..Default::default()
            };
            if let Some(ns) = cli.lease_namespace {
                ctrl_cfg.lease_namespace = ns;
            }
            if let Some(name) = cli.lease_name {
                ctrl_cfg.lease_name = name;
            }
            ctrl_cfg.server.listen = cli.listen;
            ctrl_cfg.server.http3 = cli.http3;
            ctrl_cfg.server.http3_advertised_port = cli.http3_advertised_port;
            ctrl_cfg.server.http_listen = cli.http_listen;
            ctrl_cfg.server.admin_listen = cli.admin_listen;
            ctrl_cfg.server.proxy_protocol = cli.proxy_protocol;
            ctrl_cfg.server.trusted_proxies = cli.trusted_proxies;
            ctrl_cfg.server.proxy_protocol_trusted_proxies = cli.proxy_protocol_trusted_proxies;
            if let Some(d) = cli.default_timeout {
                ctrl_cfg.server.timeout = d;
            }
            if let Some(d) = cli.connect_timeout {
                ctrl_cfg.server.connect_timeout = Some(d);
            }
            if let Some(sz) = cli.max_body_bytes {
                ctrl_cfg.server.max_body_bytes = sz;
            }
            if let Some(d) = cli.idle_timeout {
                ctrl_cfg.server.idle_timeout = d;
            }
            if let Some(d) = cli.write_timeout {
                ctrl_cfg.server.write_timeout = d;
            }
            if cli.https_redirect {
                ctrl_cfg.enable_https_redirect(cli.https_redirect_port);
            }

            let kube_client =
                match axle::k8s::client::KubeClient::discover(ctrl_cfg.kubeconfig.as_deref()) {
                    Ok(c) => c,
                    Err(e) => {
                        log_fatal_error(&telemetry_guard, "Kubernetes client discovery failed", &e);
                        let _ =
                            tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;
                        return ExitCode::FAILURE;
                    }
                };

            info!(
                api_server = %kube_client.base_url(),
                mode = ?ctrl_cfg.mode,
                listen = %ctrl_cfg.server.listen,
                http_listen = ?ctrl_cfg.server.http_listen,
                default_timeout = ?ctrl_cfg.server.timeout,
                connect_timeout = ?ctrl_cfg.server.connect_timeout,
                max_body_bytes = ctrl_cfg.server.max_body_bytes,
                idle_timeout = ?ctrl_cfg.server.idle_timeout,
                write_timeout = ?ctrl_cfg.server.write_timeout,
                controller_name = %ctrl_cfg.controller_name,
                ingress_class = %ctrl_cfg.ingress_class,
                "starting Axle Kubernetes controller"
            );

            let res = axle::k8s::controller::run_kube_controller(
                kube_client,
                ctrl_cfg,
                shutdown_signal(),
            )
            .await;
            if let Err(ref e) = res {
                log_fatal_error(
                    &telemetry_guard,
                    "Kubernetes controller exited with error",
                    e,
                );
            }
            let _ = tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;

            if res.is_err() {
                return ExitCode::FAILURE;
            }

            ExitCode::SUCCESS
        }
        #[cfg(feature = "pangolin")]
        Commands::Pangolin(cli) => {
            let log_cfg = axle::config::LoggingConfig {
                level: cli.log_level,
                format: if cli.log_format.eq_ignore_ascii_case("pretty") {
                    axle::config::LogFormat::Pretty
                } else {
                    axle::config::LogFormat::Json
                },
            };
            let tracing_cfg = cli.tracing;
            let telemetry_guard =
                match init_logging_and_tracing(&log_cfg, &tracing_cfg, "axle-pangolin") {
                    Ok(g) => g,
                    Err(e) => {
                        eprintln!("LOGGING ERROR: {e}");
                        return ExitCode::FAILURE;
                    }
                };

            let dns_provider = cli.acme_dns_provider;

            let api_base_url = cli
                .api_base_url
                .unwrap_or_else(|| axle::pangolin::controller::derive_api_base_url(&cli.endpoint));

            let http_listen = if cli.no_tls { None } else { cli.http_listen };
            let http_listener_enabled = http_listen.is_some();
            let server = axle::config::ServerConfig {
                listen: cli.listen,
                http_listen,
                admin_listen: cli.admin_listen,
                timeout: cli.default_timeout,
                connect_timeout: Some(cli.connect_timeout),
                max_body_bytes: cli.max_body_bytes,
                idle_timeout: cli.idle_timeout,
                write_timeout: cli.write_timeout,
                http3: cli.http3 && !cli.no_tls,
                http3_advertised_port: cli.http3_advertised_port,
                proxy_protocol: cli.proxy_protocol,
                trusted_proxies: cli.trusted_proxies,
                proxy_protocol_trusted_proxies: cli.proxy_protocol_trusted_proxies,
                ..Default::default()
            };

            let ctrl_cfg = axle::pangolin::controller::PangolinControllerConfig {
                endpoint: cli.endpoint,
                poll_interval: cli.poll_interval,
                config_token: cli.config_token,
                api_base_url,
                dynamic_config_path: cli.dynamic_config,
                dashboard_domain: cli.dashboard_domain,
                dashboard_next_url: cli.dashboard_next_url,
                dashboard_api_url: cli.dashboard_api_url,
                http_entrypoint: cli.http_entrypoint,
                https_entrypoint: cli.https_entrypoint,
                web_middlewares: cli.web_middlewares,
                websecure_middlewares: cli.websecure_middlewares,
                allow_encoded_slash: cli.allow_encoded_slash,
                access_log_file: cli.access_log_file,
                ping_on_web: cli.ping_on_web,
                traefik_api: cli.traefik_api,
                traefik_api_listen: cli.traefik_api_listen,
                traefik_metrics: cli.traefik_metrics,
                insecure_skip_verify: cli.insecure_skip_verify,
                trust_ips: cli.trust_ips,
                disable_default_cf_ips: cli.disable_default_cf_ips,
                allow_raw_resources: cli.allow_raw_resources,
                l4_bind_ip: cli.l4_bind_ip,
                tcp_entrypoints: cli.tcp_entrypoints,
                udp_entrypoints: cli.udp_entrypoints,
                server,
                tracing: tracing_cfg,
                tls_enabled: !cli.no_tls,
                acme: axle::acme::manager::AcmeManagerConfig {
                    enabled: !cli.no_tls && !cli.acme_disable,
                    tls_enabled: !cli.no_tls,
                    email: cli.acme_email,
                    directory_url: cli.acme_directory,
                    storage_dir: cli.acme_storage,
                    dns_provider,
                    static_cert_path: cli.static_cert,
                    static_key_path: cli.static_key,
                    import_traefik_acme: cli.import_traefik_acme,
                    export_traefik_acme: cli.acme_export_traefik_json,
                    default_challenge: cli.acme_challenge,
                    resolver_challenges: cli.acme_resolvers,
                    http_listener_enabled,
                    dns_propagation_delay: cli.acme_dns_propagation_delay,
                    eab: cli.acme_eab,
                },
            };

            if ctrl_cfg.insecure_skip_verify {
                tracing::warn!(
                    "Pangolin upstream HTTPS certificate verification is DISABLED (--insecure-skip-verify); disable this flag in production"
                );
            }
            info!(
                endpoint = %axle::config::redact_url_userinfo(&ctrl_cfg.endpoint),
                listen = %ctrl_cfg.server.listen,
                http_listen = ?ctrl_cfg.server.http_listen,
                tls = ctrl_cfg.tls_enabled,
                acme = ctrl_cfg.acme.enabled,
                proxy_protocol = ctrl_cfg.server.proxy_protocol,
                raw_resources = ctrl_cfg.allow_raw_resources,
                "starting Axle Pangolin DMZ edge proxy"
            );

            let res =
                axle::pangolin::controller::run_pangolin_controller(ctrl_cfg, shutdown_signal())
                    .await;
            if let Err(ref e) = res {
                log_fatal_error(&telemetry_guard, "Pangolin controller exited with error", e);
            }
            let _ = tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;

            if res.is_err() {
                return ExitCode::FAILURE;
            }

            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os<'a>(args: &'a [&'a str]) -> impl Iterator<Item = OsString> + 'a {
        args.iter().map(OsString::from)
    }

    #[test]
    fn cli_parses_all_config_flag_forms() {
        assert_eq!(
            parse_cli_from(os(&["run"])),
            Ok(Commands::Run {
                config: PathBuf::from("axle.yaml")
            })
        );
        assert_eq!(
            parse_cli_from(os(&["check", "-c", "/etc/axle.yaml"])),
            Ok(Commands::Check {
                config: PathBuf::from("/etc/axle.yaml")
            })
        );
        assert_eq!(
            parse_cli_from(os(&["run", "--config=/tmp/a.yaml"])),
            Ok(Commands::Run {
                config: PathBuf::from("/tmp/a.yaml")
            })
        );
        assert_eq!(
            parse_cli_from(os(&["run", "-c=/tmp/b.yaml"])),
            Ok(Commands::Run {
                config: PathBuf::from("/tmp/b.yaml")
            })
        );
        assert_eq!(
            parse_cli_from(os(&["check", "-c/tmp/c.yaml", "--"])),
            Ok(Commands::Check {
                config: PathBuf::from("/tmp/c.yaml")
            })
        );
        assert_eq!(parse_cli_from(os(&["help", "check"])), Err(0));
        assert_eq!(parse_cli_from(os(&["--version"])), Err(0));
        assert_eq!(parse_cli_from(os(&[])), Err(2));
        assert_eq!(parse_cli_from(os(&["unknown"])), Err(2));
    }

    #[cfg(feature = "k8s")]
    #[test]
    fn cli_parses_kube_subcommand_flags() {
        let parsed = parse_cli_from(os(&[
            "kube",
            "--mode=gateway",
            "--listen=0.0.0.0:8443",
            "--http-listen=0.0.0.0:8080",
            "--admin-listen=127.0.0.1:9090",
            "--https-redirect",
            "--https-redirect-port=8443",
            "--proxy-protocol",
            "--proxy-protocol-trusted-proxies=10.0.0.0/8",
            "--default-timeout=60s",
            "--connect-timeout=5s",
            "--max-body-bytes=50Mi",
            "--idle-timeout=1h",
            "--write-timeout=120s",
            "--controller-name=axle.io/custom",
            "--namespace=prod",
            "--publish-address=203.0.113.10",
            "--no-leader-election",
        ]))
        .expect("valid kube CLI flags");
        match parsed {
            Commands::Kube(k) => {
                assert_eq!(k.mode, axle::k8s::KubeMode::Gateway);
                assert_eq!(k.listen, "0.0.0.0:8443");
                assert_eq!(k.http_listen.as_deref(), Some("0.0.0.0:8080"));
                assert_eq!(k.admin_listen.as_deref(), Some("127.0.0.1:9090"));
                assert!(k.https_redirect);
                assert_eq!(k.https_redirect_port, Some(8443));
                assert!(k.proxy_protocol);
                assert_eq!(k.proxy_protocol_trusted_proxies, vec!["10.0.0.0/8"]);
                assert_eq!(k.default_timeout, Some(std::time::Duration::from_secs(60)));
                assert_eq!(k.connect_timeout, Some(std::time::Duration::from_secs(5)));
                assert_eq!(k.max_body_bytes, Some(50 * 1024 * 1024));
                assert_eq!(k.idle_timeout, Some(std::time::Duration::from_secs(3600)));
                assert_eq!(k.write_timeout, Some(std::time::Duration::from_secs(120)));
                assert_eq!(k.controller_name, "axle.io/custom");
                assert_eq!(k.namespace.as_deref(), Some("prod"));
                assert_eq!(k.publish_address.as_deref(), Some("203.0.113.10"));
                assert!(!k.leader_election);
            }
            other => panic!("expected Kube, got {other:?}"),
        }
        // Space-separated form & human-readable suffixes for timeouts and body limits
        match parse_cli_from(os(&[
            "kube",
            "--default-timeout",
            "5m",
            "--connect-timeout",
            "10s",
            "--max-body-bytes",
            "2g",
            "--idle-timeout",
            "30m",
            "--write-timeout",
            "90s",
        ]))
        .expect("valid space-separated flags")
        {
            Commands::Kube(k) => {
                assert_eq!(k.default_timeout, Some(std::time::Duration::from_secs(300)));
                assert_eq!(k.connect_timeout, Some(std::time::Duration::from_secs(10)));
                assert_eq!(k.max_body_bytes, Some(2 * 1024 * 1024 * 1024));
                assert_eq!(k.idle_timeout, Some(std::time::Duration::from_secs(1800)));
                assert_eq!(k.write_timeout, Some(std::time::Duration::from_secs(90)));
            }
            other => panic!("expected Kube, got {other:?}"),
        }
        #[cfg(target_pointer_width = "64")]
        assert!(matches!(
            parse_cli_from(os(&["kube", "--max-body-bytes=10g"])),
            Ok(Commands::Kube(k)) if k.max_body_bytes == Some(10 * 1024 * 1024 * 1024)
        ));
        // Zero, invalid, and oversized timeout / byte-size flags must fail
        for bad_args in [
            &["kube", "--default-timeout=0s"][..],
            &["kube", "--default-timeout=abc"][..],
            &["kube", "--default-timeout=400d"][..],
            &["kube", "--default-timeout=999999999999y"][..],
            &["kube", "--connect-timeout=0s"][..],
            &["kube", "--connect-timeout=400d"][..],
            &["kube", "--max-body-bytes=0"][..],
            &["kube", "--max-body-bytes=0m"][..],
            &["kube", "--max-body-bytes=-10m"][..],
            &["kube", "--max-body-bytes=10x"][..],
            &["kube", "--idle-timeout=0s"][..],
            &["kube", "--idle-timeout=400d"][..],
            &["kube", "--idle-timeout=bad"][..],
            &["kube", "--write-timeout=0s"][..],
            &["kube", "--write-timeout=400d"][..],
            &["kube", "--write-timeout=5"][..],
        ] {
            assert_eq!(
                parse_cli_from(os(bad_args)),
                Err(2),
                "expected failure for {bad_args:?}"
            );
        }
        // --https-redirect without --http-listen must fail
        assert_eq!(parse_cli_from(os(&["kube", "--https-redirect"])), Err(2));
        // --https-redirect-port without --https-redirect must fail
        assert_eq!(
            parse_cli_from(os(&["kube", "--https-redirect-port", "8443"])),
            Err(2)
        );
        // --proxy-protocol without trusted proxies must fail
        assert_eq!(parse_cli_from(os(&["kube", "--proxy-protocol"])), Err(2));
        // --tls standalone is accepted
        assert!(matches!(
            parse_cli_from(os(&["kube", "--tls"])),
            Ok(Commands::Kube(k)) if k.tls
        ));
        // invalid DNS-1123 namespace / CIDR / duplicate addresses must fail
        assert_eq!(
            parse_cli_from(os(&["kube", "--namespace", "Bad_NS"])),
            Err(2)
        );
        assert_eq!(
            parse_cli_from(os(&["kube", "--trusted-proxies", "not-a-cidr"])),
            Err(2)
        );
        assert_eq!(
            parse_cli_from(os(&[
                "kube",
                "--listen",
                "127.0.0.1:8080",
                "--admin-listen",
                "127.0.0.1:8080"
            ])),
            Err(2)
        );
        assert_eq!(parse_cli_from(os(&["help", "kube"])), Err(0));
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn cli_parses_and_validates_pangolin_flags() {
        let parsed = parse_cli_from(os(&[
            "pangolin",
            "--endpoint=http://127.0.0.1:3001/api/v1/traefik-config",
            "--listen=127.0.0.1:8443",
            "--http-listen=127.0.0.1:8080",
            "--admin-listen=127.0.0.1:9090",
            "--ping-on-web",
            "--traefik-api",
            "--traefik-api-listen=127.0.0.1:8081",
            "--traefik-metrics",
            "--trust-ips=10.0.0.0/8,192.168.1.1",
            "--proxy-protocol",
            "--trusted-proxies=10.10.0.0/16",
            "--proxy-protocol-trusted-proxies=127.0.0.1,172.16.0.0/12",
            "--log-format=pretty",
        ]))
        .expect("valid pangolin CLI flags");
        match parsed {
            Commands::Pangolin(p) => {
                assert_eq!(p.listen, "127.0.0.1:8443");
                assert_eq!(p.http_listen.as_deref(), Some("127.0.0.1:8080"));
                assert_eq!(p.admin_listen.as_deref(), Some("127.0.0.1:9090"));
                assert!(p.ping_on_web);
                assert!(p.traefik_api);
                assert_eq!(p.traefik_api_listen.as_deref(), Some("127.0.0.1:8081"));
                assert!(p.traefik_metrics);
                assert_eq!(p.trust_ips, vec!["10.0.0.0/8", "192.168.1.1"]);
                assert!(p.proxy_protocol);
                assert_eq!(p.trusted_proxies, vec!["10.10.0.0/16"]);
                assert_eq!(
                    p.proxy_protocol_trusted_proxies,
                    vec!["127.0.0.1", "172.16.0.0/12"]
                );
                assert_eq!(p.log_format, "pretty");
            }
            other => panic!("expected Pangolin, got {other:?}"),
        }

        // --proxy-protocol works with only --trusted-proxies OR only --proxy-protocol-trusted-proxies
        assert!(parse_cli_from(os(&[
            "pangolin",
            "--proxy-protocol",
            "--trusted-proxies=10.0.0.0/8",
        ]))
        .is_ok());
        assert!(parse_cli_from(os(&[
            "pangolin",
            "--proxy-protocol",
            "--proxy-protocol-trusted-proxies=10.0.0.1",
        ]))
        .is_ok());

        // Defaults must keep opt-in Traefik ecosystem flags disabled
        match parse_cli_from(os(&["pangolin"])).expect("default pangolin flags") {
            Commands::Pangolin(p) => {
                assert!(!p.ping_on_web);
                assert!(!p.traefik_api);
                assert!(p.traefik_api_listen.is_none());
                assert!(!p.traefik_metrics);
            }
            other => panic!("expected Pangolin, got {other:?}"),
        }

        for bad in [
            &["pangolin", "--listen=not-an-addr"][..],
            &["pangolin", "--traefik-api-listen=not-an-addr"][..],
            &[
                "pangolin",
                "--listen=127.0.0.1:8080",
                "--http-listen=127.0.0.1:8080",
            ][..],
            &[
                "pangolin",
                "--listen=127.0.0.1:8080",
                "--admin-listen=127.0.0.1:8080",
            ][..],
            &[
                "pangolin",
                "--listen=127.0.0.1:8080",
                "--traefik-api-listen=127.0.0.1:8080",
            ][..],
            &[
                "pangolin",
                "--http-listen=127.0.0.1:8080",
                "--traefik-api-listen=127.0.0.1:8080",
            ][..],
            &[
                "pangolin",
                "--admin-listen=127.0.0.1:9090",
                "--traefik-api-listen=127.0.0.1:9090",
            ][..],
            &["pangolin", "--static-cert=/tmp/a.crt"][..],
            &["pangolin", "--static-key=/tmp/a.key"][..],
            &["pangolin", "--trust-ips=bad-cidr"][..],
            &["pangolin", "--proxy-protocol"][..],
            &["pangolin", "--trusted-proxies=not-a-cidr"][..],
            &[
                "pangolin",
                "--proxy-protocol",
                "--proxy-protocol-trusted-proxies=999.999.999.999",
            ][..],
            &["pangolin", "--max-body-bytes=0"][..],
            &["pangolin", "--log-level=verbose"][..],
            &["pangolin", "--log-format=text"][..],
            &["pangolin", "--log-format=xml"][..],
            &["pangolin", "--tcp-entrypoint=badformat"][..],
            &["pangolin", "--tcp-entrypoint==2222"][..],
            &["pangolin", "--tcp-entrypoint=ssh=0"][..],
            &["pangolin", "--udp-entrypoint=wg=99999"][..],
        ] {
            assert_eq!(
                parse_cli_from(os(bad)),
                Err(2),
                "expected failure for {bad:?}"
            );
        }
        // Repeatable --tcp-entrypoint and --udp-entrypoint mappings
        match parse_cli_from(os(&[
            "pangolin",
            "--tcp-entrypoint",
            "ssh=2222",
            "--tcp-entrypoint=postgres=5432",
            "--udp-entrypoint",
            "wg=51820",
            "--udp-entrypoint=dns=5353",
        ]))
        .expect("valid custom L4 entrypoints")
        {
            Commands::Pangolin(p) => {
                assert_eq!(p.tcp_entrypoints.get("ssh"), Some(&2222));
                assert_eq!(p.tcp_entrypoints.get("postgres"), Some(&5432));
                assert_eq!(p.udp_entrypoints.get("wg"), Some(&51820));
                assert_eq!(p.udp_entrypoints.get("dns"), Some(&5353));
            }
            other => panic!("expected Pangolin, got {other:?}"),
        }
        // Ephemeral port 0 listeners must not falsely collide
        assert!(parse_cli_from(os(&[
            "pangolin",
            "--listen=127.0.0.1:0",
            "--http-listen=127.0.0.1:0",
            "--admin-listen=127.0.0.1:0",
            "--traefik-api-listen=127.0.0.1:0",
        ]))
        .is_ok());

        // Phase 4 ACME flags: challenge, multi-resolver, EAB, DNS webhook, propagation delay, export
        let phase4 = parse_cli_from(os(&[
            "pangolin",
            "--acme-challenge=tlsalpn01",
            "--acme-resolver=letsencrypt=http01",
            "--acme-resolver=letsencrypt-dns=dns01,letsencrypt-alpn=tlsalpn01",
            "--acme-eab-kid=my-eab-kid",
            "--acme-eab-hmac=c3VwZXItc2VjcmV0LWtleQ",
            "--acme-dns-webhook-url=https://dns.internal/hook",
            "--acme-dns-webhook-token=wh-tok-secret",
            "--acme-dns-propagation-delay=15s",
            "--acme-export-traefik-json=/tmp/acme.json",
        ]))
        .expect("valid Phase 4 pangolin flags");
        match phase4 {
            Commands::Pangolin(p) => {
                assert_eq!(
                    p.acme_challenge,
                    axle::acme::client::AcmeChallengeType::TlsAlpn01
                );
                assert_eq!(
                    p.acme_resolvers.get("letsencrypt"),
                    Some(&axle::acme::client::AcmeChallengeType::Http01)
                );
                assert_eq!(
                    p.acme_resolvers.get("letsencrypt-dns"),
                    Some(&axle::acme::client::AcmeChallengeType::Dns01)
                );
                assert_eq!(
                    p.acme_resolvers.get("letsencrypt-alpn"),
                    Some(&axle::acme::client::AcmeChallengeType::TlsAlpn01)
                );
                assert_eq!(
                    p.acme_eab.as_ref().map(|e| e.kid.as_str()),
                    Some("my-eab-kid")
                );
                assert_eq!(
                    p.acme_dns_propagation_delay,
                    std::time::Duration::from_secs(15)
                );
                assert_eq!(
                    p.acme_export_traefik_json.as_deref(),
                    Some(std::path::Path::new("/tmp/acme.json"))
                );
                let dbg = format!("{p:?}");
                assert!(!dbg.contains("c3VwZXItc2VjcmV0LWtleQ"));
                assert!(!dbg.contains("wh-tok-secret"));
            }
            other => panic!("expected Pangolin, got {other:?}"),
        }

        // Invalid Phase 4 ACME flags must fail cleanly with exit code 2
        for bad_acme in [
            &["pangolin", "--acme-challenge=bogus"][..],
            &["pangolin", "--acme-resolver=missing-equals"][..],
            &["pangolin", "--acme-resolver==http01"][..],
            &["pangolin", "--acme-resolver=le=bogus"][..],
            &["pangolin", "--acme-eab-kid=only-kid"][..],
            &["pangolin", "--acme-eab-hmac=c3VwZXI"][..],
            &[
                "pangolin",
                "--acme-eab-kid=k",
                "--acme-eab-hmac=not+valid/b64url",
            ][..],
            &["pangolin", "--acme-dns-provider=unknown"][..],
            &["pangolin", "--acme-dns-provider=webhook"][..],
            &["pangolin", "--acme-dns-webhook-url=ftp://bad/url"][..],
            &["pangolin", "--acme-dns-propagation-delay=500ms"][..],
            &["pangolin", "--acme-dns-propagation-delay=10m"][..],
            // Explicit http01 with --http-listen=none must fail fast
            &["pangolin", "--http-listen=none", "--acme-challenge=http01"][..],
            &[
                "pangolin",
                "--http-listen=none",
                "--acme-resolver=le=http01",
            ][..],
            // Colliding --import-traefik-acme and --acme-export-traefik-json must be rejected
            &[
                "pangolin",
                "--import-traefik-acme=/tmp/acme.json",
                "--acme-export-traefik-json=/tmp/./acme.json",
            ][..],
        ] {
            assert_eq!(
                parse_cli_from(os(bad_acme)),
                Err(2),
                "expected failure for {bad_acme:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn cli_preserves_non_utf8_config_path() {
        use std::os::unix::ffi::OsStrExt;
        let raw = OsStr::from_bytes(b"--config=/tmp/\xff.yaml");
        let args = vec![OsString::from("check"), raw.to_os_string()];
        assert_eq!(
            parse_cli_from(args.into_iter()),
            Ok(Commands::Check {
                config: PathBuf::from(OsStr::from_bytes(b"/tmp/\xff.yaml"))
            })
        );
    }

    #[cfg(feature = "k8s")]
    #[test]
    fn cli_parses_and_validates_kube_tracing_flags() {
        match parse_cli_from(os(&[
            "kube",
            "--tracing-enabled",
            "--tracing-endpoint=  http://otel-collector:4317  ",
            "--tracing-protocol=grpc",
            "--tracing-service-name=  axle-kube-prod  ",
            "--tracing-sample-ratio=0.25",
            "--tracing-trust-incoming",
        ]))
        .expect("valid kube tracing flags")
        {
            Commands::Kube(k) => {
                assert!(k.tracing.enabled);
                assert_eq!(
                    k.tracing.otlp_endpoint.as_deref(),
                    Some("http://otel-collector:4317")
                );
                assert_eq!(k.tracing.protocol, Some(axle::config::OtlpProtocol::Grpc));
                assert_eq!(k.tracing.service_name.as_deref(), Some("axle-kube-prod"));
                assert_eq!(k.tracing.sample_ratio, 0.25);
                assert!(k.tracing.trust_incoming_trace);
            }
            other => panic!("expected Kube, got {other:?}"),
        }

        for bad in [
            &["kube", "--tracing-protocol=invalid"][..],
            &["kube", "--tracing-sample-ratio=1.5"][..],
            &["kube", "--tracing-sample-ratio=-0.1"][..],
            &["kube", "--tracing-sample-ratio=nan"][..],
            &["kube", "--tracing-endpoint=ftp://otel:4317"][..],
            &["kube", "--tracing-service-name="][..],
            &["kube", "--tracing-service-name=   "][..],
        ] {
            assert_eq!(parse_cli_from(os(bad)), Err(2), "expected fail for {bad:?}");
        }
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn cli_parses_and_validates_pangolin_tracing_flags() {
        match parse_cli_from(os(&[
            "pangolin",
            "--tracing-enabled",
            "--tracing-endpoint=https://otel.internal/v1/traces",
            "--tracing-protocol=http",
            "--tracing-service-name=axle-edge",
            "--tracing-sample-ratio=0.5",
            "--tracing-trust-incoming",
        ]))
        .expect("valid pangolin tracing flags")
        {
            Commands::Pangolin(p) => {
                assert!(p.tracing.enabled);
                assert_eq!(
                    p.tracing.otlp_endpoint.as_deref(),
                    Some("https://otel.internal/v1/traces")
                );
                assert_eq!(p.tracing.protocol, Some(axle::config::OtlpProtocol::Http));
                assert_eq!(p.tracing.service_name.as_deref(), Some("axle-edge"));
                assert_eq!(p.tracing.sample_ratio, 0.5);
                assert!(p.tracing.trust_incoming_trace);
            }
            other => panic!("expected Pangolin, got {other:?}"),
        }

        for bad in [
            &["pangolin", "--tracing-protocol=udp"][..],
            &["pangolin", "--tracing-sample-ratio=2.0"][..],
            &["pangolin", "--tracing-endpoint=not-a-url"][..],
            &["pangolin", "--tracing-service-name="][..],
            &["pangolin", "--tracing-service-name=   "][..],
        ] {
            assert_eq!(parse_cli_from(os(bad)), Err(2), "expected fail for {bad:?}");
        }
    }
}
