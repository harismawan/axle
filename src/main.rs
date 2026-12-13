use arc_swap::ArcSwap;
use axle::config::GatewayConfig;
use axle::proxy::GatewayState;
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

const TOP_USAGE: &str = "\
High-performance stateless YAML-configured API Gateway & Kubernetes Ingress/Gateway Controller

Usage: axle <COMMAND>

Commands:
  run    Start the API gateway server (supports SIGHUP zero-downtime config reload)
  check  Validate configuration syntax, routes, and backend definitions (dry run)
  kube   Run as an embedded Kubernetes Ingress & Gateway API controller
  help   Print this message or the help of the given subcommand

Options:
  -h, --help     Print help
  -V, --version  Print version";

#[cfg(feature = "k8s")]
const KUBE_USAGE: &str = "\
Run Axle as an embedded Kubernetes Ingress & Gateway API controller

Usage: axle kube [OPTIONS]

Options:
  --mode <auto|ingress|gateway>         Control-plane watch mode [default: auto]
  --listen <IP:PORT>                    Primary listener (HTTPS when --tls or --http-listen is set) [default: 0.0.0.0:8080]
  --tls                                 Enable TLS SNI termination on --listen (implied when --http-listen is set)
  --http-listen <IP:PORT>               Optional plain-HTTP listener alongside TLS --listen
  --admin-listen <IP:PORT>              Optional dedicated listener for /__health, /__ready, /__metrics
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
  --lease-namespace <NS>                Namespace for leader election Lease [default: $POD_NAMESPACE or default]
  --lease-name <NAME>                   Name for leader election Lease [default: axle-controller-leader]
  --log-level <LEVEL>                   Log level (trace|debug|info|warn|error) [default: info]
  --log-format <pretty|json>            Log format [default: json]
  -h, --help                            Print help";

#[derive(Debug, PartialEq, Eq)]
enum Commands {
    Run {
        config: PathBuf,
    },
    Check {
        config: PathBuf,
    },
    #[cfg(feature = "k8s")]
    Kube(Box<KubeCliArgs>),
}

#[cfg(feature = "k8s")]
#[derive(Debug, PartialEq, Eq)]
struct KubeCliArgs {
    mode: axle::k8s::KubeMode,
    listen: String,
    tls: bool,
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
    lease_namespace: Option<String>,
    lease_name: Option<String>,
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

#[cfg(feature = "k8s")]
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

#[cfg(feature = "k8s")]
fn parse_kube_flags(mut args: impl Iterator<Item = OsString>) -> Result<KubeCliArgs, i32> {
    let mut mode = axle::k8s::KubeMode::Auto;
    let mut listen = "0.0.0.0:8080".to_string();
    let mut tls = false;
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
    let mut lease_namespace = None;
    let mut lease_name = None;
    let mut log_level = "info".to_string();
    let mut log_format = "json".to_string();

    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            println!("{KUBE_USAGE}");
            return Err(0);
        }
        if arg == "--tls" {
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

    Ok(KubeCliArgs {
        mode,
        listen,
        tls,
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
        lease_namespace,
        lease_name,
        log_level,
        log_format,
    })
}

fn parse_cli_from(mut args: impl Iterator<Item = OsString>) -> Result<Commands, i32> {
    let Some(first) = args.next() else {
        eprintln!("{TOP_USAGE}");
        return Err(2);
    };
    if first == "-h" || first == "--help" {
        println!("{TOP_USAGE}");
        return Err(0);
    }
    if first == "-V" || first == "--version" {
        println!("axle {VERSION}");
        return Err(0);
    }
    if first == "help" {
        match args.next() {
            None => {
                println!("{TOP_USAGE}");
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
) {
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
    });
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

            let state = match GatewayState::from_config(&cfg) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    let _ = tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;
                    return ExitCode::FAILURE;
                }
            };

            let tls_acceptor = match &cfg.server.tls {
                Some(tls_cfg) => match build_tls_acceptor(tls_cfg) {
                    Ok(a) => Some(a),
                    Err(e) => {
                        eprintln!("TLS ERROR: {e}");
                        let _ =
                            tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };

            let holder = Arc::new(ArcSwap::from_pointee(state));
            let tls_holder = Arc::new(ArcSwap::from_pointee(tls_acceptor));

            #[cfg(unix)]
            spawn_sighup_reloader(Arc::clone(&holder), Arc::clone(&tls_holder), config);

            let run_res = run_server_thread_per_core(holder, tls_holder, shutdown_signal()).await;
            let _ = tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;

            if let Err(e) = run_res {
                eprintln!("SERVER ERROR: {e}");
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
            let tracing_cfg = axle::config::TracingConfig::default();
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
                tls_enabled: cli.tls,
                leader_election: cli.leader_election,
                ..Default::default()
            };
            if let Some(ns) = cli.lease_namespace {
                ctrl_cfg.lease_namespace = ns;
            }
            if let Some(name) = cli.lease_name {
                ctrl_cfg.lease_name = name;
            }
            ctrl_cfg.server.listen = cli.listen;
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
                        eprintln!("K8S CONFIG ERROR: {e}");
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
            let _ = tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;

            if let Err(e) = res {
                eprintln!("K8S CONTROLLER ERROR: {e}");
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
}
