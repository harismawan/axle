#![forbid(unsafe_code)]

mod cli;

use arc_swap::ArcSwap;
use axle::config::GatewayConfig;
use axle::proxy::l7::GatewayState;
use axle::server::{
    build_tls_acceptor, run_server_thread_per_core, wait_for_storage,
    wait_for_storage_before_logging,
};
#[cfg(unix)]
use axle::server::{reload_state_from_file_with_tls, TlsAcceptorHolder};
use axle::telemetry::init_logging_and_tracing;
use cli::{parse_cli, Commands};
use mimalloc::MiMalloc;
#[cfg(unix)]
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tracing::error;
#[cfg(any(unix, feature = "k8s", feature = "pangolin"))]
use tracing::info;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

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
            let cfg = match wait_for_storage_before_logging(|| GatewayConfig::from_file(&config)) {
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
                Some(tls_cfg) => match wait_for_storage(|| build_tls_acceptor(tls_cfg)) {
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

            let state = match wait_for_storage(|| {
                GatewayState::from_config_with_listener_policy_hash(&cfg, startup_mtls_hash)
            }) {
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
                gateway_namespaces: cli.gateway_namespaces,
                tls_secret_namespaces: cli.tls_secret_namespaces,
                gateway_http_ports: cli.gateway_http_ports,
                gateway_https_ports: cli.gateway_https_ports,
                allow_ingress_on_gateway_hosts: cli.allow_ingress_on_gateway_hosts,
                default_backend_ingress: cli.default_backend_ingress,
                ..Default::default()
            };
            if let Some(connections) = cli.max_connections {
                ctrl_cfg.server.max_connections = connections;
            }
            if let Some(bytes) = cli.max_namespace_bytes {
                ctrl_cfg.max_namespace_bytes = bytes;
            }
            if let Some(routes) = cli.max_namespace_routes {
                ctrl_cfg.max_namespace_routes = routes;
            }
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

            let kube_client = match wait_for_storage(|| {
                axle::k8s::client::KubeClient::discover(ctrl_cfg.kubeconfig.as_deref())
            }) {
                Ok(c) => c,
                Err(e) => {
                    log_fatal_error(&telemetry_guard, "Kubernetes client discovery failed", &e);
                    let _ = tokio::task::spawn_blocking(move || telemetry_guard.shutdown()).await;
                    return ExitCode::FAILURE;
                }
            };

            let safe_api_server = axle::config::redact_configured_url(kube_client.base_url());
            info!(
                api_server = %safe_api_server,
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
                https_redirect: cli.https_redirect,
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
                default_rule_syntax: cli.default_rule_syntax,
                access_log_options: cli.access_log_options,
                metrics_export: cli.metrics_export,
            };

            if ctrl_cfg.insecure_skip_verify {
                tracing::warn!(
                    "Pangolin upstream HTTPS certificate verification is DISABLED (--insecure-skip-verify); disable this flag in production"
                );
            }
            info!(
                endpoint = %axle::config::redact_configured_url(&ctrl_cfg.endpoint),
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
    use super::cli::*;
    use std::ffi::OsString;
    use std::path::PathBuf;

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

    #[cfg(feature = "k8s")]
    #[test]
    fn cli_parses_kube_isolation_and_limit_flags() {
        use axle::k8s::types::ResourceKey;
        let parse = |args: &[&str]| {
            let args: Vec<&str> = ["kube"].iter().chain(args).copied().collect();
            match parse_cli_from(os(&args))? {
                Commands::Kube(k) => Ok(k),
                other => panic!("expected Kube, got {other:?}"),
            }
        };
        let k = parse(&[]).unwrap();
        assert!(k.gateway_http_ports.is_empty() && k.gateway_https_ports.is_empty());
        assert_eq!(k.gateway_namespaces, None);
        assert!(!k.allow_ingress_on_gateway_hosts);
        assert_eq!(k.default_backend_ingress, None);
        assert_eq!(
            (k.max_namespace_bytes, k.max_namespace_routes),
            (None, None)
        );

        let k = parse(&[
            "--gateway-namespaces=infra, edge",
            "--gateway-http-ports=80, 8888",
            "--gateway-https-ports",
            "8443",
            "--allow-ingress-on-gateway-hosts",
            "--default-backend-ingress=infra/fallback",
            "--max-namespace-bytes=64Mi",
            "--max-namespace-routes=100",
            "--max-connections=4000",
        ])
        .unwrap();
        let namespaces = k.gateway_namespaces.as_deref();
        assert_eq!(namespaces, Some(&["infra".into(), "edge".into()][..]));
        assert_eq!(k.gateway_http_ports, [80, 8888]);
        assert_eq!(k.gateway_https_ports, [8443]);
        assert!(k.allow_ingress_on_gateway_hosts);
        assert_eq!(
            k.default_backend_ingress,
            Some(ResourceKey::new("infra", "fallback"))
        );
        assert_eq!(k.max_namespace_bytes, Some(64 * 1024 * 1024));
        assert_eq!(k.max_namespace_routes, Some(100));
        assert_eq!(k.max_connections, Some(4000));

        for bad in [
            "--gateway-namespaces=",
            "--gateway-namespaces=infra,",
            "--gateway-http-ports=0",
            "--gateway-https-ports=443,",
            "--default-backend-ingress=fallback",
            "--default-backend-ingress=a/b/c",
            "--max-namespace-bytes=0",
            "--max-namespace-routes=0",
            "--max-connections=0",
            "--max-connections=many",
            "--tls-secret-namespaces=",
            "--tls-secret-namespaces=a,B",
        ] {
            assert_eq!(parse(&[bad]).err(), Some(2), "{bad}");
        }

        assert_eq!(k.tls_secret_namespaces, None);
        let k = parse(&["--tls-secret-namespaces=b, a,b"]).unwrap();
        let namespaces = k.tls_secret_namespaces.as_deref();
        assert_eq!(namespaces, Some(&["a".into(), "b".into()][..]));
        let both = ["--tls-secret-namespaces=a", "--namespace=a"];
        assert_eq!(parse(&both).err(), Some(2));
        let many = |count: usize| {
            let names: Vec<String> = (0..count).map(|i| format!("n{i}")).collect();
            parse(&[&format!("--tls-secret-namespaces={}", names.join(","))])
        };
        assert!(many(64).is_ok());
        assert_eq!(many(65).err(), Some(2));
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
        match parse_cli_from(os(&[
            "pangolin",
            "--access-log-format=common",
            "--access-log-status-codes=404,500-599",
            "--access-log-min-duration=100ms",
            "--access-log-retry-attempts",
            "--access-log-fields-default=drop",
            "--access-log-field=ClientHost=keep",
            "--access-log-header=X-Real-Ip=redact",
            "--metrics-statsd-address=127.0.0.1:8125",
            "--metrics-influxdb2-address=http://influx:8086",
            "--metrics-influxdb2-token=hunter2",
            "--metrics-influxdb2-org=acme",
            "--metrics-influxdb2-bucket=edge",
            "--metrics-otlp-endpoint=http://otel:4318",
            "--metrics-otlp-header=X-Api-Key=hunter2",
            "--metrics-push-interval=30s",
        ]))
        .expect("valid observability flags")
        {
            Commands::Pangolin(p) => {
                use axle::pangolin::access_log_options::FieldMode;
                let log = &p.access_log_options;
                assert_eq!(log.status_ranges, vec![(404, 404), (500, 599)]);
                assert!(log.only_retries);
                assert_eq!(log.fields_default, Some(FieldMode::Drop));
                assert_eq!(
                    log.headers.get(&http::HeaderName::from_static("x-real-ip")),
                    Some(&FieldMode::Redact)
                );
                let m = &p.metrics_export;
                assert_eq!(m.statsd.as_ref().unwrap().prefix, "traefik");
                assert_eq!(
                    m.otlp.as_ref().unwrap().endpoint,
                    "http://otel:4318/v1/metrics"
                );
                assert_eq!(m.push_interval, std::time::Duration::from_secs(30));
                assert!(!format!("{m:?}").contains("hunter2"));
            }
            other => panic!("expected Pangolin, got {other:?}"),
        }
        for bad in [
            "--access-log-format=xml",
            "--access-log-status-codes=700",
            "--access-log-field=ClientHost",
            "--access-log-fields-default=redact",
            "--metrics-statsd-address=nohost",
            "--metrics-otlp-endpoint=otel:4318",
            "--metrics-influxdb2-address=http://influx:8086",
        ] {
            assert_eq!(
                parse_cli_from(os(&["pangolin", bad])),
                Err(2),
                "expected failure for {bad}"
            );
        }
        // --traefik-config supplies defaults that explicit flags override
        let static_cfg =
            std::env::temp_dir().join(format!("axle_traefik_static_{}.yml", std::process::id()));
        std::fs::write(
            &static_cfg,
            r#"
entryPoints:
  web:
    address: ":80"
    http: {redirections: {entryPoint: {to: websecure}}}
  websecure:
    address: ":8443"
    http3: {}
    forwardedHeaders: {trustedIPs: [10.0.0.0/8]}
  ssh: {address: ":2222"}
providers: {http: {endpoint: "http://pangolin:3001/x", pollInterval: 7}}
certificatesResolvers: {le: {acme: {email: a@example.com, storage: /le/acme.json, httpChallenge: {}}}}
accessLog: {filePath: /tmp/a.log, format: json, fields: {headers: {names: {User-Agent: keep}}}}
log: {level: DEBUG}
"#,
        )
        .unwrap();
        let import_flag = format!("--traefik-config={}", static_cfg.display());
        match parse_cli_from(os(&["pangolin", "--log-level=warn", &import_flag]))
            .expect("valid Traefik static config")
        {
            Commands::Pangolin(p) => {
                assert_eq!(p.listen, "0.0.0.0:8443");
                assert_eq!(p.endpoint, "http://pangolin:3001/x");
                assert_eq!(p.poll_interval, std::time::Duration::from_secs(7));
                assert_eq!(p.trusted_proxies, vec!["10.0.0.0/8"]);
                assert_eq!(p.tcp_entrypoints.get("ssh"), Some(&2222));
                assert_eq!(p.log_level, "warn", "explicit flags win in any position");
                assert!(p.http3);
                let redirect = p.https_redirect.unwrap();
                assert_eq!((redirect.status_code, redirect.port), (308, Some(8443)));
                assert_eq!(p.acme_storage, std::path::Path::new("/le"));
            }
            other => panic!("expected Pangolin, got {other:?}"),
        }
        assert!(
            parse_cli_from(os(&["pangolin", "--no-tls", &import_flag])).is_ok(),
            "--no-tls cancels the imported HTTPS redirect"
        );
        let _ = std::fs::remove_file(&static_cfg);
        for bad in [
            &["pangolin", "--traefik-config=/nonexistent.yml"][..],
            &["pangolin", "--traefik-config"][..],
            &["pangolin", "--https-redirect", "--no-tls"][..],
            &["pangolin", "--https-redirect-port=8443"][..],
        ] {
            assert_eq!(
                parse_cli_from(os(bad)),
                Err(2),
                "expected failure for {bad:?}"
            );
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

        // ACME flags: challenge, multi-resolver, EAB, DNS webhook, propagation delay, export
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
        .expect("valid ACME pangolin flags");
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

        // Invalid ACME flags must fail cleanly with exit code 2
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
        use std::ffi::OsStr;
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

    #[cfg(feature = "pangolin")]
    #[test]
    fn cli_pangolin_no_tls_flag_order_independent() {
        let first = parse_cli_from(os(&[
            "pangolin",
            "--no-tls",
            "--http-listen",
            "127.0.0.1:8080",
        ]))
        .expect("--no-tls before --http-listen");
        let second = parse_cli_from(os(&[
            "pangolin",
            "--http-listen",
            "127.0.0.1:8080",
            "--no-tls",
        ]))
        .expect("--http-listen before --no-tls");

        for parsed in [first, second] {
            match parsed {
                Commands::Pangolin(p) => {
                    assert!(p.no_tls);
                    assert!(p.acme_disable);
                    assert_eq!(p.http_listen, None);
                }
                other => panic!("expected Pangolin, got {other:?}"),
            }
        }
    }
}
