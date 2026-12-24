//! Live Pangolin control-plane poller & reconciler (`axle pangolin`).
//!
//! Polls Pangolin's HTTP provider (`GET /api/v1/traefik-config`), keeps static
//! `dynamic_config.yml` (`@file`) isolated from polled JSON (`@http`), drives built-in ACME v2
//! Auto-TLS and L4 raw TCP/UDP listeners, and atomically hot-swaps Axle's live `GatewayState`.

use crate::acme::challenge::AcmeChallengeStore;
use crate::acme::manager::{AcmeManager, AcmeManagerConfig};
use crate::config::{ServerConfig, TracingConfig};
use crate::core::storage;
use crate::net::client_auth::ClientConnections;
use crate::pangolin::access_log::format_rfc3339_utc_nanos;
use crate::pangolin::traefik_api::{TraefikApiRuntimeMeta, TraefikApiSnapshot};
use crate::pangolin::traefik_types::TraefikDynamicConfig;
use crate::pangolin::translator::{
    synthesize_dashboard_config, translate_pangolin_configs_with_state, KeptState,
    TranslatorOptions,
};
use crate::proxy::l4::tcp::{same_tcp_routes, L4RuntimeContext};
use crate::proxy::l4::L4Manager;
use crate::proxy::l7::aggregate::read_limited_body;
use crate::proxy::l7::client::{build_upstream_client, UpstreamBody, UpstreamClient};
use crate::proxy::l7::GatewayState;
use crate::server::{
    run_server_thread_per_core, serve_traefik_api_with_listener, TlsAcceptorHolder,
};
use crate::tls::PerHostTlsConfig;
use crate::tls::{build_tls_acceptor_with_resolver, SniCertResolver};
use crate::util::{LogThrottle, ZeroizingBytes};
use arc_swap::ArcSwap;
use http::header::{HeaderValue, AUTHORIZATION};
use http::{Method, Request};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{watch, Notify};
use tracing::{error, info, warn};

const MAX_CONFIG_RESPONSE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const POLL_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DYNAMIC_DIR_DEPTH: usize = 8;
const MAX_DYNAMIC_DIR_FILES: usize = 256;
const MAX_DYNAMIC_FILE_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB per file
const MAX_DYNAMIC_TOTAL_BYTES: usize = 32 * 1024 * 1024; // 32 MiB total across directory

#[derive(Clone)]
pub struct PangolinControllerConfig {
    pub endpoint: String,
    pub poll_interval: Duration,
    pub config_token: Option<String>,
    pub api_base_url: String,
    pub dynamic_config_path: Option<PathBuf>,
    pub dashboard_domain: Option<String>,
    pub dashboard_next_url: String,
    pub dashboard_api_url: String,
    pub http_entrypoint: String,
    pub https_entrypoint: String,
    pub web_middlewares: Vec<String>,
    pub websecure_middlewares: Vec<String>,
    pub allow_encoded_slash: bool,
    pub access_log_file: Option<PathBuf>,
    pub ping_on_web: bool,
    pub traefik_api: bool,
    pub traefik_api_listen: Option<String>,
    pub traefik_metrics: bool,
    pub insecure_skip_verify: bool,
    pub trust_ips: Vec<String>,
    pub disable_default_cf_ips: bool,
    pub allow_raw_resources: bool,
    pub l4_bind_ip: IpAddr,
    pub tcp_entrypoints: std::collections::BTreeMap<String, u16>,
    pub udp_entrypoints: std::collections::BTreeMap<String, u16>,
    pub server: ServerConfig,
    pub tracing: TracingConfig,
    pub tls_enabled: bool,
    pub acme: AcmeManagerConfig,
    pub default_rule_syntax: crate::pangolin::rule::RuleSyntax,
    pub access_log_options: crate::pangolin::access_log_options::AccessLogOptions,
    pub metrics_export: crate::pangolin::metrics_export::MetricsExportConfig,
}

impl std::fmt::Debug for PangolinControllerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PangolinControllerConfig")
            .field(
                "endpoint",
                &crate::config::redact_configured_url(&self.endpoint),
            )
            .field("poll_interval", &self.poll_interval)
            .field(
                "config_token",
                &self.config_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "api_base_url",
                &crate::config::redact_configured_url(&self.api_base_url),
            )
            .field("dynamic_config_path", &self.dynamic_config_path)
            .field("dashboard_domain", &self.dashboard_domain)
            .field("http_entrypoint", &self.http_entrypoint)
            .field("https_entrypoint", &self.https_entrypoint)
            .field("ping_on_web", &self.ping_on_web)
            .field("traefik_api", &self.traefik_api)
            .field("traefik_api_listen", &self.traefik_api_listen)
            .field("traefik_metrics", &self.traefik_metrics)
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field("tracing", &self.tracing)
            .field("tls_enabled", &self.tls_enabled)
            .field("acme", &self.acme)
            .finish()
    }
}

/// Live handles exposed by `spawn_pangolin_reconciler` (also used directly in integration tests).
pub struct PangolinControllerHandles {
    pub state_holder: Arc<ArcSwap<GatewayState>>,
    pub tls_holder: TlsAcceptorHolder,
    pub challenge_store: Arc<AcmeChallengeStore>,
    pub reconciled: Arc<Notify>,
    pub l4_manager: Arc<L4Manager>,
    pub acme_manager: Arc<AcmeManager>,
    pub traefik_api_snapshot: Arc<ArcSwap<TraefikApiSnapshot>>,
}

struct ShutdownOnDrop(watch::Sender<bool>);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// Derive Pangolin's base API URL (`http://pangolin:3001/api/v1`) from the Traefik config endpoint
/// (`http://pangolin:3001/api/v1/traefik-config`).
pub fn derive_api_base_url(endpoint: &str) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if let Some(base) = trimmed.strip_suffix("/traefik-config") {
        base.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Start the Pangolin poller, ACME v2 manager, L4 TCP/UDP manager, AND Axle's live data-plane
/// server until `shutdown` resolves.
pub async fn run_pangolin_controller(
    cfg: PangolinControllerConfig,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    if cfg.traefik_api && cfg.server.admin_listen.is_none() && cfg.traefik_api_listen.is_none() {
        warn!(
            "--traefik-api is enabled without --admin-listen or --traefik-api-listen; /api/* is never served on public listeners"
        );
    }

    let traefik_api_listener = match &cfg.traefik_api_listen {
        Some(addr_str) => {
            let addr: SocketAddr = addr_str.parse().map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid --traefik-api-listen '{addr_str}': {e}"),
                )
            })?;
            if !addr.ip().is_loopback() {
                warn!(
                    traefik_api_listen = %addr,
                    "--traefik-api-listen is bound to a non-loopback address without authentication (Traefik insecure API); bind 127.0.0.1 or firewall access"
                );
            }
            let listener = tokio::net::TcpListener::bind(addr).await?;
            let bound = listener.local_addr().unwrap_or(addr);
            info!(
                traefik_api_listen = %bound,
                "axle Traefik v3 read-only API listener bound for /api/* and /ping"
            );
            Some(listener)
        }
        None => None,
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let _stop_guard = ShutdownOnDrop(stop_tx.clone());
    let (api_stop_tx, mut api_stop_rx) = watch::channel(false);
    let _api_stop_guard = ShutdownOnDrop(api_stop_tx);

    let handles = spawn_pangolin_reconciler(cfg, stop_rx)?;

    // Keep the dedicated Traefik API listener up through public graceful-shutdown drain so
    // external healthchecks polling `/ping` observe `503 Service Unavailable` before exit.
    let traefik_api_task = traefik_api_listener.map(|listener| {
        let api_holder = Arc::clone(&handles.state_holder);
        tokio::spawn(async move {
            serve_traefik_api_with_listener(listener, api_holder, async move {
                if !*api_stop_rx.borrow() {
                    let _ = api_stop_rx.changed().await;
                }
            })
            .await
        })
    });

    let l4_for_shutdown = Arc::clone(&handles.l4_manager);
    let res = run_server_thread_per_core(
        Arc::clone(&handles.state_holder),
        Arc::clone(&handles.tls_holder),
        async move {
            shutdown.await;
            let _ = stop_tx.send(true);
            l4_for_shutdown.shutdown_all_async().await;
        },
    )
    .await;

    drop(_stop_guard);
    drop(_api_stop_guard);
    if let Some(task) = traefik_api_task {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => error!(error = %e, "Traefik API listener exited with error"),
            Err(e) => error!(error = %e, "Traefik API listener task failed"),
        }
    }

    handles.l4_manager.shutdown_all_async().await;
    if let Some(pg_log) = handles.state_holder.load().pangolin_access_log.clone() {
        let _ = tokio::task::spawn_blocking(move || pg_log.flush_and_shutdown()).await;
    }
    res
}

/// Spawn the Pangolin HTTP+file config reconciler and ACME background worker, returning live
/// `ArcSwap<GatewayState>` + `TlsAcceptorHolder` handles.
pub fn spawn_pangolin_reconciler(
    mut cfg: PangolinControllerConfig,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<PangolinControllerHandles> {
    if cfg.server.proxy_protocol
        && cfg.server.trusted_proxies.is_empty()
        && cfg.server.proxy_protocol_trusted_proxies.is_empty()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "server.proxy_protocol requires non-empty trusted_proxies or proxy_protocol_trusted_proxies",
        ));
    }

    let tls_mode = cfg.tls_enabled || cfg.server.http_listen.is_some() || cfg.server.tls.is_some();
    cfg.acme.tls_enabled = tls_mode;
    cfg.acme.http_listener_enabled = cfg.server.http_listen.is_some();

    let challenge_store = Arc::new(AcmeChallengeStore::new());
    let initial_acceptor = if tls_mode {
        let resolver = Arc::new(SniCertResolver::empty());
        Some(build_tls_acceptor_with_resolver(resolver, None)?)
    } else {
        None
    };
    let tls_holder: TlsAcceptorHolder = Arc::new(ArcSwap::from_pointee(initial_acceptor));
    let acme_manager = AcmeManager::new(
        cfg.acme.clone(),
        Arc::clone(&challenge_store),
        Arc::clone(&tls_holder),
    )?;

    if cfg.allow_encoded_slash {
        warn!(
            "--allow-encoded-slash is enabled: Traefik rules match %2F-decoded paths; ensure upstream backends do not perform conflicting double-decoding"
        );
    }

    let pangolin_access_log = match &cfg.access_log_file {
        Some(path) => {
            let log = crate::pangolin::access_log::PangolinAccessLog::spawn_with_options(
                path.clone(),
                cfg.http_entrypoint.clone(),
                cfg.https_entrypoint.clone(),
                cfg.access_log_options.clone(),
            )?;
            info!(path = %path.display(), "enabled Traefik-format JSON access log writer");
            Some(log)
        }
        None => None,
    };

    let translator_opts = TranslatorOptions {
        server: cfg.server.clone(),
        http_entrypoint: cfg.http_entrypoint.clone(),
        https_entrypoint: cfg.https_entrypoint.clone(),
        web_middlewares: cfg.web_middlewares.clone(),
        websecure_middlewares: cfg.websecure_middlewares.clone(),
        api_base_url: cfg.api_base_url.clone(),
        insecure_skip_verify: cfg.insecure_skip_verify,
        trust_ips: cfg.trust_ips.clone(),
        disable_default_cf_ips: cfg.disable_default_cf_ips,
        allow_raw_resources: cfg.allow_raw_resources,
        tcp_entrypoints: cfg.tcp_entrypoints.clone(),
        udp_entrypoints: cfg.udp_entrypoints.clone(),
        default_rule_syntax: cfg.default_rule_syntax,
    };

    let per_host_tls_holder = Arc::new(ArcSwap::from_pointee(None));
    let per_host_cb = Arc::clone(&per_host_tls_holder);
    let client_connections = Arc::<ClientConnections>::default();
    let connections = Arc::clone(&client_connections);
    acme_manager.set_per_host_tls_callback(move |new_per_host: Option<Arc<PerHostTlsConfig>>| {
        let per_host = new_per_host.clone();
        // First, so that handshakes with the new configuration always find the policies for it.
        connections.set_policies(move |host| {
            let per_host = per_host.as_ref();
            per_host.map_or_else(Default::default, |tls| tls.client_auth_policy(host))
        });
        per_host_cb.store(Arc::new(new_per_host));
    });

    // Build initial state from static dynamic_config.yml / directory / dashboard routes immediately
    // so the Pangolin dashboard is reachable even before the first HTTP poll succeeds.
    let initial_files = cfg
        .dynamic_config_path
        .as_ref()
        .and_then(|p| match storage::pass(|| read_dynamic_config_source(p)) {
            Ok(files) => Some(files),
            Err(e) => {
                warn!(path = %p.display(), error = %e, "initial static dynamic_config read failed; starting with synthesized defaults only");
                None
            }
        });
    let mut initial_file = match (&cfg.dynamic_config_path, &initial_files) {
        (Some(_), None) => None,
        _ => Some(FileConfig::describe(
            initial_files.as_deref().unwrap_or_default(),
        )),
    };
    let initial_file_cfg = match build_file_provider_config(&cfg, initial_files.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            initial_file = None;
            warn!(error = %e, "initial static dynamic_config invalid; starting with synthesized defaults only");
            build_file_provider_config(&cfg, None).unwrap_or_default()
        }
    };
    let empty_http_cfg = TraefikDynamicConfig::default();
    let kept_state = Arc::<KeptState>::default();
    let mut initial_translated = storage::pass(|| {
        translate_pangolin_configs_with_state(
            &initial_file_cfg,
            &empty_http_cfg,
            &translator_opts,
            None,
            None,
            &kept_state,
        )
    });
    initial_translated.gateway_config.tracing = cfg.tracing.clone();

    let api_runtime_meta = TraefikApiRuntimeMeta {
        start_date: format_rfc3339_utc_nanos(SystemTime::now()),
        tls_enabled: tls_mode,
        l4_bind_ip: cfg.l4_bind_ip,
        metrics_enabled: cfg.server.metrics_enabled,
        access_log_enabled: pangolin_access_log.is_some() || cfg.server.access_log,
        tracing_name: if cfg.tracing.enabled {
            cfg.tracing
                .service_name
                .clone()
                .unwrap_or_else(|| "otlp".to_string())
        } else {
            String::new()
        },
    };
    initial_translated.api_snapshot.apply_runtime_meta(
        &translator_opts,
        &initial_translated.l4_state,
        &api_runtime_meta,
    );
    let traefik_api_snapshot = Arc::new(ArcSwap::from_pointee(initial_translated.api_snapshot));

    if tls_mode {
        let has_initial_tls_changes = !initial_translated.host_tls_entries.is_empty()
            || !initial_translated.file_tls_certs.is_empty()
            || initial_translated.default_tls_options != crate::tls::TlsServerOptions::default();
        acme_manager.update_desired_full(
            initial_translated.cert_orders.clone(),
            initial_translated.host_tls_entries.clone(),
            Some(initial_translated.default_tls_options.clone()),
            initial_translated.file_tls_certs.clone(),
            initial_translated.client_ca_files.clone(),
        );
        // `update_desired_full` already rebuilds when TLS state changed; avoid duplicate rebuild.
        if !has_initial_tls_changes {
            acme_manager.rebuild_tls_acceptor();
        }
    }

    let initial_l4_state = initial_translated.l4_state;
    let initial_crowdsecs = initial_translated.compiled_crowdsecs;
    let initial_geoblocks = initial_translated.compiled_geoblocks;

    let mut initial_state = storage::pass(|| {
        GatewayState::from_pangolin(
            &initial_translated.gateway_config,
            initial_translated.pangolin_extras,
            initial_translated.route_specs,
            None,
            Some(Arc::clone(&challenge_store)),
            Some(Arc::clone(&per_host_tls_holder)),
        )
    })
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    initial_state.client_connections = client_connections;
    initial_state.config.startup_tls_enabled = tls_mode;
    initial_state.config.allow_encoded_slash = cfg.allow_encoded_slash;
    if cfg.traefik_metrics || cfg.metrics_export.is_enabled() {
        initial_state
            .metrics
            .enable_traefik_metrics(cfg.http_entrypoint.clone(), cfg.https_entrypoint.clone());
    }
    if let Some(ref pg_log) = pangolin_access_log {
        initial_state
            .metrics
            .set_access_log_dropped_counter(pg_log.dropped_counter());
    }
    let l4_runtime = L4RuntimeContext {
        tcp_cert_resolver: if tls_mode {
            Some(acme_manager.sni_resolver_holder())
        } else {
            None
        },
        tls_generation: if tls_mode {
            Some(acme_manager.tls_generation())
        } else {
            None
        },
        access_log: pangolin_access_log.clone(),
        metrics: Some(Arc::clone(&initial_state.metrics)),
        tcp_drain_timeout_ms: None,
        client_connections: Default::default(),
    };
    let l4_manager = Arc::new(L4Manager::new_with_context(cfg.l4_bind_ip, l4_runtime));
    // Start any static L4 TCP/UDP listeners defined in `dynamic_config.yml` immediately on boot.
    l4_manager.reconcile(&initial_l4_state);

    initial_state.pangolin_access_log = pangolin_access_log;
    initial_state.https_tcp_passthrough = Arc::new(initial_translated.https_tcp_passthrough);
    initial_state.ping_on_web = cfg.ping_on_web;
    initial_state.traefik_api_enabled = cfg.traefik_api;
    initial_state.traefik_api_snapshot = Some(Arc::clone(&traefik_api_snapshot));
    initial_state.acme_manager = Some(Arc::clone(&acme_manager));
    initial_state.metrics.set_ready(false);
    initial_state.metrics.set_controller_kind("pangolin");

    let state_holder = Arc::new(ArcSwap::from_pointee(initial_state));
    let reconciled = Arc::new(Notify::new());

    let poll_client = build_upstream_client(&cfg.server);

    // Spawn ACME background issuance & renewal worker
    let acme_worker = Arc::clone(&acme_manager);
    let acme_http = poll_client.clone();
    let acme_shutdown = shutdown.clone();
    tokio::spawn(async move {
        acme_worker.run_loop(acme_http, acme_shutdown).await;
    });

    if cfg.metrics_export.is_enabled() {
        let exporter = crate::pangolin::metrics_export::MetricsExporter::new(
            cfg.metrics_export.clone(),
            Arc::clone(&state_holder.load().metrics),
            Arc::clone(&acme_manager),
            poll_client.clone(),
        );
        tokio::spawn(exporter.run(shutdown.clone()));
    }

    let poll_interval = cfg.poll_interval.max(Duration::from_millis(200));

    // Separate from the poller, so that revoking a client CA does not wait for a Pangolin server that
    // is slow, failing, or sending configuration that cannot be applied. Separate from each other, so
    // that it does not wait for a file system with certificates that does not answer either.
    if tls_mode {
        let refreshes: [fn(&AcmeManager, &L4Manager); 2] = [
            |manager, l4| {
                manager.refresh_client_cas();
                l4.check_client_certificates();
            },
            |manager, _| manager.refresh_certificates(),
        ];
        for refresh in refreshes {
            let manager = Arc::clone(&acme_manager);
            let l4 = Arc::clone(&l4_manager);
            let mut stop = shutdown.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(poll_interval);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        _ = interval.tick() => {}
                    }
                    let (manager, l4) = (Arc::clone(&manager), Arc::clone(&l4));
                    let _ = tokio::task::spawn_blocking(move || refresh(&manager, &l4)).await;
                }
            });
        }
    }

    // Spawn Pangolin polling & reconciliation worker
    let worker_state = Arc::clone(&state_holder);
    let worker_acme = Arc::clone(&acme_manager);
    let worker_l4 = Arc::clone(&l4_manager);
    let worker_challenges = Arc::clone(&challenge_store);
    let worker_reconciled = Arc::clone(&reconciled);
    let worker_api_snapshot = Arc::clone(&traefik_api_snapshot);
    let mut worker_shutdown = shutdown;

    tokio::spawn(async move {
        // `None` if it could not be read or is invalid, and the defaults are in use.
        let mut last_file = initial_file.map(|file| {
            Arc::new(FileConfig {
                cfg: initial_file_cfg,
                ..file
            })
        });
        let mut last: Option<Fingerprint> = None;
        let mut last_l4_state = initial_l4_state;
        let mut last_crowdsecs = initial_crowdsecs;
        let mut last_geoblocks = initial_geoblocks;
        // Files that were there, but could not be read when they were loaded.
        let mut last_failed = BTreeMap::new();
        // A configuration that needs files whose storage does not answer, with these files.
        let mut held: Option<(Fingerprint, Vec<PathBuf>)> = None;
        let mut interval = tokio::time::interval(poll_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        info!(
            endpoint = %crate::config::redact_configured_url(&cfg.endpoint),
            poll_interval_ms = cfg.poll_interval.as_millis() as u64,
            allow_raw_resources = cfg.allow_raw_resources,
            tls_enabled = tls_mode,
            acme_enabled = tls_mode && cfg.acme.enabled,
            "started Pangolin dynamic config poller"
        );

        loop {
            tokio::select! {
                _ = worker_shutdown.changed() => {
                    info!("Pangolin config poller shutting down");
                    break;
                }
                _ = interval.tick() => {}
            }

            let polled_bytes = match fetch_pangolin_config(
                &poll_client,
                &cfg.endpoint,
                cfg.config_token.as_deref(),
            )
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    worker_state
                        .load()
                        .metrics
                        .record_controller_reconcile("pangolin", false);
                    warn!(
                        endpoint = %crate::config::redact_configured_url(&cfg.endpoint),
                        error = %e,
                        "failed to poll Pangolin traefik-config"
                    );
                    // Still allow dead L4 listener tasks to recover on tick even if Pangolin API is unreachable.
                    worker_l4.reconcile(&last_l4_state);
                    continue;
                }
            };

            let keep_running = |error: &str| {
                worker_state
                    .load()
                    .metrics
                    .record_controller_reconcile("pangolin", false);
                if !error.is_empty() {
                    warn!(error, "keeping the running Pangolin configuration");
                }
                // Keep dead L4 listener recovery active.
                worker_l4.reconcile(&last_l4_state);
            };
            let file = match load_file_config(&cfg, last_file.as_ref()).await {
                Ok(Some(file)) => file,
                Ok(None) => {
                    keep_running("");
                    continue;
                }
                Err(e) => {
                    keep_running(&e);
                    continue;
                }
            };
            let polled_bytes = Arc::new(polled_bytes);
            let config: [u8; 32] = Sha256::new()
                .chain_update(file.digest)
                .chain_update(&*polled_bytes)
                .finalize()
                .into();
            let mut http_cfg = None;
            let last_config = last.as_ref().map(|last| last.config);
            let mut watched = last
                .as_ref()
                .map_or_else(Default::default, |last| last.files.clone());
            if last_config != Some(config) {
                match parse_polled_config(&polled_bytes).await {
                    Ok(polled) => {
                        let known = std::mem::take(&mut watched);
                        let files = collect_watched_local_files(&file.cfg, &polled).into_iter();
                        let with_digest = |file: WatchedLocalFile| {
                            let digest = known.get(&file).copied().flatten();
                            (file, digest)
                        };
                        watched = files.map(with_digest).collect();
                        http_cfg = Some(polled);
                    }
                    Err(e) => {
                        keep_running(&e);
                        continue;
                    }
                }
            }
            // The files the configuration refers to are part of it, so that replacing them reloads it.
            let mut failed = std::mem::take(&mut last_failed);
            let digest_all = move || {
                for (file, digest) in &mut watched {
                    let (current, reads) = storage::observe(|| file.digest());
                    // A file that is not answered counts as unchanged.
                    if reads.blocked.is_empty() {
                        *digest = current;
                    }
                }
                let recovered = recovered_databases(&mut failed, &watched);
                (watched, failed, recovered)
            };
            let digests = tokio::task::spawn_blocking(|| storage::pass(digest_all));
            let files = match digests.await {
                Ok((watched, failed, recovered)) => {
                    last_failed = failed;
                    // Load them again, although they are the same as before.
                    for file in recovered {
                        if let Some(last) = &mut last {
                            last.files.insert(file, None);
                        }
                    }
                    watched
                }
                Err(e) => {
                    keep_running(&format!("reading local files failed: {e}"));
                    continue;
                }
            };
            let mut current = Fingerprint { config, files };
            if last.as_ref() == Some(&current) {
                worker_state
                    .load()
                    .metrics
                    .record_controller_reconcile("pangolin", true);
                // Keep dead L4 listener recovery active even when nothing has changed.
                worker_l4.reconcile(&last_l4_state);
                continue;
            }
            if let Some((held, waits_for)) = &held {
                if *held == current && storage::are_blocked(waits_for) {
                    keep_running("");
                    continue;
                }
            }
            let http_cfg = match http_cfg {
                Some(http_cfg) => Ok(http_cfg),
                None => parse_polled_config(&polled_bytes).await,
            };
            let http_cfg = match http_cfg {
                Ok(http_cfg) => http_cfg,
                Err(e) => {
                    keep_running(&e);
                    continue;
                }
            };
            let prev_cs_clone = last_crowdsecs.clone();
            let prev_gb_clone = last_geoblocks.clone();
            let opts_clone = translator_opts.clone();
            let kept = Arc::clone(&kept_state);
            let translated_file = Arc::clone(&file);
            let translate = move || {
                storage::observe(|| {
                    translate_pangolin_configs_with_state(
                        &translated_file.cfg,
                        &http_cfg,
                        &opts_clone,
                        Some(&prev_cs_clone),
                        Some(&prev_gb_clone),
                        &kept,
                    )
                })
            };
            let (translated, mut reads) = match tokio::task::spawn_blocking(translate).await {
                Ok(translated) => translated,
                Err(e) => {
                    keep_running(&format!("translating it failed: {e}"));
                    continue;
                }
            };
            let route_count = translated.route_specs.len();
            let tcp_count = translated.l4_state.tcp_ports.len();
            let udp_count = translated.l4_state.udp_ports.len();

            // Compile L7 GatewayState off the Tokio worker via `spawn_blocking` BEFORE mutating
            // ACME/mTLS/L4 so synchronous TLS/file I/O never blocks the single Linux control-plane
            // worker and no `arc_swap::Guard` is ever held across `.await`.
            let prev = worker_state.load_full();
            let prev_https_passthrough = Arc::clone(&prev.https_tcp_passthrough);
            let mut gateway_config = translated.gateway_config;
            gateway_config.tracing = cfg.tracing.clone();
            let pangolin_extras = translated.pangolin_extras;
            let route_specs = translated.route_specs;
            let challenges_bg = Arc::clone(&worker_challenges);
            let per_host_bg = Arc::clone(&per_host_tls_holder);
            let compile = move || {
                storage::observe(|| {
                    GatewayState::from_pangolin(
                        &gateway_config,
                        pangolin_extras,
                        route_specs,
                        Some(&prev),
                        Some(challenges_bg),
                        Some(per_host_bg),
                    )
                })
            };
            let (compile_res, compile_reads) = match tokio::task::spawn_blocking(compile).await {
                Ok(compiled) => compiled,
                Err(join_err) => {
                    error!(error = %join_err, "Pangolin GatewayState compilation task panicked");
                    keep_running("compiling it failed");
                    continue;
                }
            };
            reads.add(&compile_reads);
            if !reads.blocked.is_empty() {
                // Routers that need these files would fail. Files that no router uses are not read
                // here, and neither are server certificates and client CAs.
                if held.as_ref().is_none_or(|(held, _)| *held != current) {
                    warn!(
                        files = ?reads.blocked,
                        "keeping the running Pangolin configuration until the storage of these files answers"
                    );
                }
                held = Some((current, reads.blocked));
                keep_running("");
                continue;
            }
            match compile_res {
                Ok(mut next_state) => {
                    next_state.config.startup_tls_enabled = tls_mode;
                    next_state.config.allow_encoded_slash = cfg.allow_encoded_slash;
                    next_state.https_tcp_passthrough = if same_tcp_routes(
                        &prev_https_passthrough,
                        &translated.https_tcp_passthrough,
                        &mut Default::default(),
                    ) {
                        prev_https_passthrough
                    } else {
                        Arc::new(translated.https_tcp_passthrough)
                    };
                    let https_passthrough_count = next_state.https_tcp_passthrough.len();
                    let metrics_ref = Arc::clone(&next_state.metrics);
                    // Commit TLS/mTLS (offloaded off async worker since CA file I/O + TLS build
                    // may block) & L4 listeners, publish live state, THEN mark /__ready
                    if tls_mode {
                        let acme_bg = Arc::clone(&worker_acme);
                        let cert_orders = translated.cert_orders;
                        let host_tls_entries = translated.host_tls_entries;
                        let default_tls_options = translated.default_tls_options;
                        let file_tls_certs = translated.file_tls_certs;
                        let client_ca_files = translated.client_ca_files;
                        let _ = tokio::task::spawn_blocking(move || {
                            acme_bg.update_desired_full(
                                cert_orders,
                                host_tls_entries,
                                Some(default_tls_options),
                                file_tls_certs,
                                client_ca_files,
                            );
                        })
                        .await;
                    }
                    worker_l4.reconcile(&translated.l4_state);
                    worker_l4.check_client_certificates();
                    let mut next_api_snapshot = translated.api_snapshot;
                    next_api_snapshot.apply_runtime_meta(
                        &translator_opts,
                        &translated.l4_state,
                        &api_runtime_meta,
                    );
                    let (active_routers, active_services) = next_api_snapshot.active_http_names();
                    last_l4_state = translated.l4_state;
                    last_crowdsecs = translated.compiled_crowdsecs;
                    last_geoblocks = translated.compiled_geoblocks;
                    kept_state.retain_for(&file.cfg);
                    last_file = Some(file);
                    held = None;
                    worker_state.store(Arc::new(next_state));
                    worker_api_snapshot.store(Arc::new(next_api_snapshot));
                    if metrics_ref.has_traefik_metrics() {
                        metrics_ref.prune_traefik_unused(&active_routers, &active_services);
                        metrics_ref.record_traefik_config_reload();
                    }
                    metrics_ref.record_controller_reconcile("pangolin", true);
                    metrics_ref.set_ready(true);
                    let mut failed = BTreeMap::new();
                    for (file, digest) in &mut current.files {
                        match (file.contents_read(&reads), *digest) {
                            (Some(Some(read)), _) => *digest = Some(read),
                            (Some(None), Some(found)) => {
                                // Perhaps only while it was replaced, so it is loaded again at the next
                                // poll, but only once as long as it stays the same.
                                let failure = (file.clone(), found);
                                let known = last_failed.get(&failure).copied();
                                if known.is_none() {
                                    *digest = None;
                                }
                                let first = (Instant::now() + FIRST_RETRY, FIRST_RETRY);
                                failed.insert(failure, known.unwrap_or(first));
                            }
                            _ => {}
                        }
                    }
                    last_failed = failed;
                    last = Some(current);
                    worker_reconciled.notify_waiters();
                    info!(
                        http_routes = route_count,
                        tcp_ports = tcp_count,
                        udp_ports = udp_count,
                        https_passthrough_routes = https_passthrough_count,
                        "reconciled Pangolin dynamic configuration"
                    );
                }
                Err(e) => keep_running(&format!("compiling it failed: {e}")),
            }
        }
    });

    Ok(PangolinControllerHandles {
        state_holder,
        tls_holder,
        challenge_store,
        reconciled,
        l4_manager,
        acme_manager,
        traefik_api_snapshot,
    })
}

/// The `@file` configuration with what identifies the files it was read from.
#[derive(Default)]
struct FileConfig {
    cfg: TraefikDynamicConfig,
    digest: [u8; 32],
    /// Files that were not empty.
    filled: HashSet<String>,
}

impl FileConfig {
    /// Without the parsed configuration.
    fn describe(files: &[(String, ZeroizingBytes)]) -> Self {
        let mut hasher = Sha256::new();
        for (rel_path, contents) in files {
            hasher.update((rel_path.len() as u64).to_be_bytes());
            hasher.update(rel_path.as_bytes());
            hasher.update((contents.len() as u64).to_be_bytes());
            hasher.update(&**contents);
        }
        let filled = files.iter().filter(|(_, contents)| !is_blank(contents));
        Self {
            cfg: TraefikDynamicConfig::default(),
            digest: hasher.finalize().into(),
            filled: filled.map(|(name, _)| name.clone()).collect(),
        }
    }
}

fn is_blank(contents: &[u8]) -> bool {
    contents.iter().all(u8::is_ascii_whitespace)
}

/// Read the `@file` configuration, or return the `running` one if that has not changed, its storage does
/// not answer, or its files are just being written. `None` if there is nothing to go on with until the
/// storage answers.
async fn load_file_config(
    cfg: &PangolinControllerConfig,
    running: Option<&Arc<FileConfig>>,
) -> Result<Option<Arc<FileConfig>>, String> {
    let Some(path) = cfg.dynamic_config_path.clone() else {
        if let Some(running) = running {
            return Ok(Some(Arc::clone(running)));
        }
        let cfg = build_file_provider_config(cfg, None)?;
        return Ok(Some(Arc::new(FileConfig {
            cfg,
            ..FileConfig::describe(&[])
        })));
    };
    let read = move || storage::observe(|| read_dynamic_config_source(&path));
    let files = match tokio::task::spawn_blocking(read).await {
        Ok((Err(_), reads)) if !reads.blocked.is_empty() => return Ok(running.cloned()),
        Ok((files, _)) => files?,
        Err(e) => return Err(format!("reading the dynamic configuration failed: {e}")),
    };
    let read = FileConfig::describe(&files);
    if let Some(running) = running {
        if running.digest == read.digest {
            return Ok(Some(Arc::clone(running)));
        }
        // Editors and `cp` empty a file before they write it.
        let emptied = files
            .iter()
            .find(|(name, contents)| is_blank(contents) && running.filled.contains(name));
        if let Some((name, _)) = emptied {
            static WARN_THROTTLE: LogThrottle = LogThrottle::new(60);
            if let Some(suppressed) = WARN_THROTTLE.should_log() {
                warn!(
                    file = %name,
                    suppressed,
                    "dynamic config file is empty now; keeping the running @file configuration. Write '{{}}' to it if that is intended"
                );
            }
            return Ok(Some(Arc::clone(running)));
        }
    }
    let cfg = build_file_provider_config(cfg, Some(&files))
        .map_err(|e| format!("failed to parse static dynamic_config: {e}"))?;
    Ok(Some(Arc::new(FileConfig { cfg, ..read })))
}

async fn parse_polled_config(polled: &Arc<Vec<u8>>) -> Result<TraefikDynamicConfig, String> {
    if polled.is_empty() {
        return Ok(TraefikDynamicConfig::default());
    }
    let polled = Arc::clone(polled);
    let parse = move || crate::pangolin::remote_config::parse_remote_config(&polled);
    let parsed = tokio::task::spawn_blocking(parse).await;
    parsed
        .unwrap_or_else(|e| Err(e.to_string()))
        .map_err(|e| format!("failed to parse Pangolin traefik-config JSON: {e}"))
}

/// Read `--dynamic-config` whether it points to a single YAML file or a directory of
/// `.yml`/`.yaml` files (recursively bounded by depth, file count, and byte size, sorted
/// deterministically by normalized relative path). The contents are cleared when dropped.
pub fn read_dynamic_config_source(
    path: &std::path::Path,
) -> Result<Vec<(String, ZeroizingBytes)>, String> {
    let owned_path = path.to_path_buf();
    let list = move |progress: &storage::Progress| {
        let path = &*owned_path;
        let meta = std::fs::metadata(path)
            .map_err(|e| described(e, "failed to stat dynamic config", path))?;
        if !meta.is_dir() {
            return Ok(None);
        }
        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        collect_yaml_files_recursive(path, "", 0, &mut entries, progress)?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Some(entries))
    };
    if let Some(entries) = storage::with_timeout(path, list).map_err(|e| e.to_string())? {
        let mut total_bytes = 0usize;
        let mut out = Vec::with_capacity(entries.len());
        for (rel_path, full_path) in entries {
            let bytes = crate::middleware::traefik_http::read_bounded_regular_file(
                &full_path,
                &format!("dynamic config file '{rel_path}'"),
                MAX_DYNAMIC_FILE_BYTES,
            )?;
            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > MAX_DYNAMIC_TOTAL_BYTES {
                return Err(format!(
                    "dynamic config directory '{}' exceeds total size limit ({MAX_DYNAMIC_TOTAL_BYTES} bytes)",
                    path.display()
                ));
            }
            out.push((rel_path, bytes));
        }
        Ok(out)
    } else {
        let bytes = crate::middleware::traefik_http::read_bounded_regular_file(
            path,
            "dynamic config file",
            MAX_CONFIG_RESPONSE_BYTES as u64,
        )?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("dynamic_config.yml")
            .to_string();
        Ok(vec![(name, bytes)])
    }
}

fn is_yaml_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".yml") || lower.ends_with(".yaml")
}

/// The same kind of error with a better message.
fn described(e: std::io::Error, what: &str, path: &std::path::Path) -> std::io::Error {
    std::io::Error::new(e.kind(), format!("{what} '{}': {e}", path.display()))
}

fn collect_yaml_files_recursive(
    dir: &std::path::Path,
    rel_prefix: &str,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
    progress: &storage::Progress,
) -> std::io::Result<()> {
    let too_much = |message: String| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
    if depth > MAX_DYNAMIC_DIR_DEPTH {
        return Err(too_much(format!(
            "dynamic config directory exceeds maximum recursion depth ({MAX_DYNAMIC_DIR_DEPTH})"
        )));
    }
    let read_dir =
        std::fs::read_dir(dir).map_err(|e| described(e, "failed to read directory", dir))?;
    let mut children: Vec<std::fs::DirEntry> = Vec::new();
    for entry_res in read_dir {
        let entry =
            entry_res.map_err(|e| described(e, "failed to read directory entry in", dir))?;
        children.push(entry);
        progress.step();
    }
    children.sort_by_key(|e| e.file_name());

    for entry in children {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        // Skip hidden dotfiles/directories (e.g. Kubernetes ConfigMap `..data` internal dirs).
        if name.starts_with('.') {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let ft = entry
            .file_type()
            .map_err(|e| described(e, "failed to inspect entry", &entry.path()))?;
        if ft.is_dir() {
            // Only recurse into real directories (not symlink directories) to avoid symlink cycles.
            collect_yaml_files_recursive(&entry.path(), &rel, depth + 1, out, progress)?;
        } else if is_yaml_filename(name) {
            if out.len() >= MAX_DYNAMIC_DIR_FILES {
                return Err(too_much(format!(
                    "dynamic config directory exceeds maximum file count ({MAX_DYNAMIC_DIR_FILES})"
                )));
            }
            out.push((rel, entry.path()));
        }
    }
    Ok(())
}

fn build_file_provider_config(
    cfg: &PangolinControllerConfig,
    files: Option<&[(String, ZeroizingBytes)]>,
) -> Result<TraefikDynamicConfig, String> {
    let mut base = TraefikDynamicConfig::default();

    if let Some(domain) = cfg
        .dashboard_domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        base.merge(synthesize_dashboard_config(
            domain,
            &cfg.dashboard_next_url,
            &cfg.dashboard_api_url,
            &cfg.http_entrypoint,
            &cfg.https_entrypoint,
        ));
    }

    if let Some(files) = files {
        for (rel_path, bytes) in files {
            let content = std::str::from_utf8(bytes)
                .map_err(|_| format!("static dynamic config '{rel_path}' is not valid UTF-8"))?;
            if content.trim().is_empty() {
                continue;
            }
            // Never embed surrounding YAML lines in parse errors (may contain CrowdSec keys or headers).
            let file_cfg = serde_saphyr::from_str_with_options::<TraefikDynamicConfig>(
                content,
                crate::util::safe_yaml_options(),
            )
            .map_err(|e| format!("invalid YAML in static dynamic config '{rel_path}': {e}"))?;
            base.merge(file_cfg);
        }
    }

    Ok(base)
}

async fn fetch_pangolin_config(
    client: &UpstreamClient,
    endpoint: &str,
    token: Option<&str>,
) -> Result<Vec<u8>, String> {
    if let Ok(uri) = endpoint.parse::<http::Uri>() {
        if uri.scheme_str() == Some("http")
            && token.is_some_and(|t| !t.trim().is_empty())
            && !uri.host().is_some_and(crate::util::is_loopback_host)
        {
            warn!(
                endpoint = %crate::config::redact_configured_url(endpoint),
                "sending Pangolin config_token over cleartext non-loopback HTTP"
            );
        }
    }
    let mut builder = Request::builder().method(Method::GET).uri(endpoint);
    if let Some(tok) = token.filter(|t| !t.trim().is_empty()) {
        let hv = HeaderValue::from_str(&format!("Bearer {}", tok.trim()))
            .map_err(|e| format!("invalid config_token header: {e}"))?;
        builder = builder.header(AUTHORIZATION, hv);
    }
    let req = builder
        .body(UpstreamBody::empty())
        .map_err(|e| format!("failed to build poll request: {e}"))?;

    let deadline = tokio::time::Instant::now() + POLL_HTTP_TIMEOUT;
    let resp = tokio::time::timeout_at(deadline, client.request(req))
        .await
        .map_err(|_| "Pangolin config poll timed out".to_string())?
        .map_err(|e| format!("Pangolin config poll transport error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Pangolin traefik-config returned HTTP {}",
            resp.status()
        ));
    }

    let body = tokio::time::timeout_at(
        deadline,
        read_limited_body(resp.into_body(), MAX_CONFIG_RESPONSE_BYTES),
    )
    .await
    .map_err(|_| "Pangolin config body read timed out".to_string())?
    .map_err(|e| format!("Pangolin config body read error: {e:?}"))?;

    Ok(body.to_vec())
}

/// Local files that the configuration refers to, with a digest of what is in use of each, or `None`
/// if that could not be read.
type WatchedFiles = BTreeMap<WatchedLocalFile, Option<[u8; 32]>>;

/// Files with the digest they had when they could not be loaded, when to try to read them again, and the
/// interval of that.
type FailedFiles = BTreeMap<(WatchedLocalFile, [u8; 32]), (Instant, Duration)>;

const FIRST_RETRY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });
const LAST_RETRY: Duration = Duration::from_secs(60 * 60);

/// Of the databases that could not be read, those that can be now. The others look the same at every
/// poll, since that does not read them. They are tried by themselves, at growing intervals, because
/// loading the configuration again would reset the state of middlewares.
fn recovered_databases(failed: &mut FailedFiles, current: &WatchedFiles) -> Vec<WatchedLocalFile> {
    let mut recovered = Vec::new();
    for ((file, digest), (retry_at, interval)) in failed {
        let WatchedLocalFile::MetadataStamp(path) = file else {
            continue;
        };
        if current.get(file) != Some(&Some(*digest)) || Instant::now() < *retry_at {
            continue;
        }
        let limit = crate::middleware::geoblock::MAX_MMDB_FILE_BYTES;
        match crate::util::read_bounded_regular_file(path, "databaseFilePath", limit, true) {
            Ok(_) => recovered.push(file.clone()),
            // Blocked, so nothing has been tried that would have to wait for the next interval.
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(_) => {}
        }
        *interval = (*interval * 2).min(LAST_RETRY);
        *retry_at = Instant::now() + *interval;
    }
    recovered
}

/// Shows whether a configuration is another one than before.
#[derive(PartialEq, Eq)]
struct Fingerprint {
    /// Digest of the `@file` and the polled configuration.
    config: [u8; 32],
    files: WatchedFiles,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum WatchedLocalFile {
    BoundedContent(PathBuf, u64),
    MetadataStamp(PathBuf),
}

impl WatchedLocalFile {
    /// Digest of the current contents, `None` if the file cannot be read. The files may hold private
    /// keys, so the contents are cleared here and never leave this function.
    fn digest(&self) -> Option<[u8; 32]> {
        let (path, max_bytes) = match self {
            Self::BoundedContent(path, max_bytes) => (path, *max_bytes),
            Self::MetadataStamp(path) => {
                let stamp = crate::middleware::geoblock::current_file_stamp(path)?;
                return Some(Sha256::digest(format!("{stamp:?}")).into());
            }
        };
        let label = "watched local file";
        let contents = crate::util::read_bounded_regular_file(path, label, max_bytes, true);
        let contents = contents.map(ZeroizingBytes::new).ok()?;
        Some(Sha256::digest(&*contents).into())
    }

    /// The digest of the contents that were loaded, if this file is among `reads`. They may be others
    /// than those found just before, and the next check has to notice that.
    fn contents_read(&self, reads: &storage::Reads) -> Option<Option<[u8; 32]>> {
        match self {
            Self::BoundedContent(path, _) => reads.contents.get(path).copied(),
            // Only a failure is comparable.
            Self::MetadataStamp(path) => reads.contents.get(path).copied().filter(Option::is_none),
        }
    }
}

fn collect_watched_local_files(
    file_cfg: &TraefikDynamicConfig,
    _http_cfg: &TraefikDynamicConfig,
) -> Vec<WatchedLocalFile> {
    // Only watch local file paths from trusted local `@file` config — never from remotely polled
    // `@http` config (prevents remote arbitrary local file reads).
    let mut set = std::collections::BTreeSet::new();
    if let Some(http) = &file_cfg.http {
        for mw in http.middlewares.values() {
            if let Some(plugin) = mw.plugin.as_ref() {
                if let Some(Ok(cs)) = plugin.extract_crowdsec() {
                    let key_p = cs.crowdsec_lapi_key_file.trim();
                    if !key_p.is_empty() {
                        set.insert(WatchedLocalFile::BoundedContent(
                            PathBuf::from(key_p),
                            crate::middleware::crowdsec::MAX_KEY_FILE_BYTES,
                        ));
                    }
                    let ban_p = cs.ban_html_file_path.trim();
                    if !ban_p.is_empty() {
                        set.insert(WatchedLocalFile::BoundedContent(
                            PathBuf::from(ban_p),
                            crate::middleware::crowdsec::MAX_TEMPLATE_FILE_BYTES,
                        ));
                    }
                    let cap_p = cs.captcha_html_file_path.trim();
                    if !cap_p.is_empty() {
                        set.insert(WatchedLocalFile::BoundedContent(
                            PathBuf::from(cap_p),
                            crate::middleware::crowdsec::MAX_TEMPLATE_FILE_BYTES,
                        ));
                    }
                    let ca_p = cs.crowdsec_lapi_tls_certificate_authority_file.trim();
                    if !ca_p.is_empty() {
                        set.insert(WatchedLocalFile::BoundedContent(
                            PathBuf::from(ca_p),
                            crate::middleware::crowdsec::MAX_CA_FILE_BYTES,
                        ));
                    }
                }
                if let Some(Ok(gb)) = plugin.extract_geoblock() {
                    let db_p = gb.database_file_path.trim();
                    if !db_p.is_empty() {
                        set.insert(WatchedLocalFile::MetadataStamp(PathBuf::from(db_p)));
                    }
                }
            }
            if let Some(ba) = &mw.basic_auth {
                if let Some(p) = ba
                    .users_file
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    set.insert(WatchedLocalFile::BoundedContent(
                        PathBuf::from(p),
                        crate::middleware::traefik_http::MAX_USERS_FILE_BYTES,
                    ));
                }
            }
            if let Some(da) = &mw.digest_auth {
                if let Some(p) = da
                    .users_file
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    set.insert(WatchedLocalFile::BoundedContent(
                        PathBuf::from(p),
                        crate::middleware::traefik_http::MAX_USERS_FILE_BYTES,
                    ));
                }
            }
        }
    }
    if let Some(tls) = &file_cfg.tls {
        let mut push_tls = |cf: &str, kf: &str| {
            let cf = cf.trim();
            let kf = kf.trim();
            if !cf.is_empty() {
                set.insert(WatchedLocalFile::BoundedContent(
                    PathBuf::from(cf),
                    crate::tls::MAX_TLS_FILE_BYTES as u64,
                ));
            }
            if !kf.is_empty() {
                set.insert(WatchedLocalFile::BoundedContent(
                    PathBuf::from(kf),
                    crate::tls::MAX_TLS_FILE_BYTES as u64,
                ));
            }
        };
        for cert in &tls.certificates {
            push_tls(&cert.cert_file, &cert.key_file);
        }
        for store in tls.stores.values() {
            if let Some(def_cert) = &store.default_certificate {
                push_tls(&def_cert.cert_file, &def_cert.key_file);
            }
        }
        for opt in tls.options.values() {
            if let Some(ca) = &opt.client_auth {
                for entry in &ca.ca_files {
                    let trimmed = entry.trim();
                    if !trimmed.is_empty() && !trimmed.contains("-----BEGIN ") {
                        set.insert(WatchedLocalFile::BoundedContent(
                            PathBuf::from(trimmed),
                            crate::tls::MAX_TLS_FILE_BYTES as u64,
                        ));
                    }
                }
            }
        }
    }
    let http_transports = file_cfg
        .http
        .iter()
        .flat_map(|h| h.servers_transports.values())
        .map(|t| (&t.root_cas, &t.certificates));
    let tcp_transports = file_cfg
        .tcp
        .iter()
        .flat_map(|t| t.servers_transports.values())
        .filter_map(|t| t.tls.as_ref())
        .map(|tls| (&tls.root_cas, &tls.certificates));
    for (root_cas, certificates) in http_transports.chain(tcp_transports) {
        let cert_files = certificates
            .iter()
            .flat_map(|c| [&c.cert_file, &c.key_file]);
        for entry in root_cas.iter().chain(cert_files) {
            let path = entry.trim();
            if !path.is_empty() && !path.contains("-----BEGIN ") {
                set.insert(WatchedLocalFile::BoundedContent(
                    PathBuf::from(path),
                    crate::tls::MAX_TLS_FILE_BYTES as u64,
                ));
            }
        }
    }
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::hold;
    use parking_lot::Mutex;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// Answers every request with the current body and counts them.
    async fn pangolin_mock(body: Arc<Mutex<String>>, polls: Arc<AtomicUsize>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    if conn.read_buf(&mut request).await.unwrap_or(0) == 0 {
                        break;
                    }
                }
                polls.fetch_add(1, Ordering::SeqCst);
                let body = body.lock().clone();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all((head + &body).as_bytes()).await;
            }
        });
        addr
    }

    async fn eventually(what: &str, mut is_true: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !is_true() {
            assert!(tokio::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn free_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn new_ca() -> String {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    /// Files of a gateway, each in a directory of its own if its name does not say otherwise.
    struct Files(PathBuf);

    impl Files {
        fn new(test: &str) -> Self {
            let name = format!("axle_reconciler_{test}_{}", std::process::id());
            Self(std::env::temp_dir().join(name))
        }

        fn path(&self, name: &str) -> PathBuf {
            match name.contains('/') {
                true => self.0.join(name),
                false => self.0.join(name.replace('.', "-")).join(name),
            }
        }

        fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
            let path = self.path(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            // At once, so that nothing is read half.
            let new = path.with_extension("new");
            std::fs::write(&new, contents).unwrap();
            std::fs::rename(new, path).unwrap();
        }

        fn hold(&self, name: &str) -> hold::Held {
            hold::hold(&self.path(name))
        }

        fn blocked_threads(&self) -> usize {
            hold::blocked_threads(&self.0)
        }
    }

    struct Gateway {
        files: Files,
        polled: Arc<Mutex<String>>,
        polls: Arc<AtomicUsize>,
        handles: PangolinControllerHandles,
        _stop: ShutdownOnDrop,
    }

    impl Drop for Gateway {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.files.0);
        }
    }

    fn services() -> serde_json::Value {
        json!({ "s": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:9" }] } } })
    }

    fn polled_config(router: &str) -> String {
        let router_config = json!({
            "rule": format!("Host(`{router}.example.com`)"), "service": "s",
            "entryPoints": ["websecure"]
        });
        json!({ "http": { "routers": { router: router_config }, "services": services() } })
            .to_string()
    }

    fn config(files: &Files, addr: SocketAddr) -> PangolinControllerConfig {
        PangolinControllerConfig {
            endpoint: format!("http://{addr}/config"),
            poll_interval: Duration::from_millis(200),
            config_token: None,
            api_base_url: format!("http://{addr}"),
            dynamic_config_path: Some(files.path("dynamic.yml")),
            dashboard_domain: None,
            dashboard_next_url: "http://127.0.0.1:3002".into(),
            dashboard_api_url: "http://127.0.0.1:3000".into(),
            http_entrypoint: "web".into(),
            https_entrypoint: "websecure".into(),
            web_middlewares: Vec::new(),
            websecure_middlewares: Vec::new(),
            allow_encoded_slash: false,
            access_log_file: None,
            ping_on_web: false,
            traefik_api: false,
            traefik_api_listen: None,
            traefik_metrics: false,
            insecure_skip_verify: false,
            trust_ips: Vec::new(),
            disable_default_cf_ips: false,
            allow_raw_resources: true,
            l4_bind_ip: "127.0.0.1".parse().unwrap(),
            tcp_entrypoints: Default::default(),
            udp_entrypoints: Default::default(),
            server: ServerConfig::default(),
            tracing: Default::default(),
            tls_enabled: true,
            acme: AcmeManagerConfig {
                storage_dir: files.0.join("acme"),
                ..Default::default()
            },
            default_rule_syntax: Default::default(),
            access_log_options: Default::default(),
            metrics_export: Default::default(),
        }
    }

    impl Gateway {
        /// Uses `dynamic.yml`, and polls the router `p1` at first.
        async fn start(files: Files) -> Self {
            let polled = Arc::new(Mutex::new(polled_config("p1")));
            let polls = Arc::<AtomicUsize>::default();
            let addr = pangolin_mock(Arc::clone(&polled), Arc::clone(&polls)).await;
            let (stop, shutdown) = watch::channel(false);
            let cfg = config(&files, addr);
            Self {
                files,
                polled,
                polls,
                handles: spawn_pangolin_reconciler(cfg, shutdown).unwrap(),
                _stop: ShutdownOnDrop(stop),
            }
        }

        fn poll(&self, router: &str) {
            *self.polled.lock() = polled_config(router);
        }

        fn has_router(&self, name: &str) -> bool {
            let snapshot = self.handles.traefik_api_snapshot.load();
            snapshot.active_http_names().0.contains(name)
        }

        async fn gets_router(&self, name: &str) {
            eventually(name, || self.has_router(name)).await;
        }

        /// Until changes made before have been noticed, and there was time to do so again.
        async fn polls_again(&self) {
            let seen = self.polls.load(Ordering::SeqCst);
            let has_polled = || self.polls.load(Ordering::SeqCst) >= seen + 4;
            eventually("the poller goes on", has_polled).await;
        }

        fn client_auth_policy(&self, host: &str) -> u64 {
            let state = self.handles.state_holder.load();
            let per_host = state.per_host_tls.as_ref().unwrap().load_full();
            let per_host = (*per_host).as_ref().unwrap();
            per_host.policy_hash_for_host(Some(host))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn storage_that_does_not_answer_only_holds_back_what_needs_it() {
        let files = Files::new("held");
        for name in ["tls/a.pem", "tls/b.pem"] {
            files.write(name, new_ca());
        }
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["a.example.com".into()]).unwrap();
        files.write("tls/server.crt", params.self_signed(&key).unwrap().pem());
        files.write("tls/server.key", key.serialize_pem());
        let dynamic = |extra: &str| {
            let router = |host: &str, options: &str| {
                json!({
                    "rule": format!("Host(`{host}`)"), "service": "s",
                    "entryPoints": ["websecure"], "tls": { "options": options }
                })
            };
            let options = |ca: PathBuf| {
                json!({ "clientAuth": {
                    "clientAuthType": "RequireAndVerifyClientCert", "caFiles": [ca]
                } })
            };
            let (cert, key) = (files.path("tls/server.crt"), files.path("tls/server.key"));
            json!({
                "tls": {
                    "options": {
                        "a": options(files.path("tls/a.pem")), "b": options(files.path("tls/b.pem"))
                    },
                    "certificates": [{ "certFile": cert, "keyFile": key }]
                },
                "http": {
                    "routers": {
                        "a": router("a.example.com", "a"),
                        "b": router("b.example.com", "b"),
                        extra: router("extra.example.com", "a")
                    },
                    "services": services()
                }
            })
            .to_string()
        };
        files.write("dynamic.yml", dynamic("extra1"));
        let extra2 = dynamic("extra2");
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;
        assert!(gw.has_router("extra1@file"));

        // Only the `@file` configuration stays as it is.
        let held = gw.files.hold("dynamic.yml");
        gw.files.write("dynamic.yml", extra2);
        gw.poll("p2");
        gw.gets_router("p2@http").await;
        gw.polls_again().await;
        assert!(gw.has_router("extra1@file") && !gw.has_router("extra2@file"));
        assert_eq!(gw.files.blocked_threads(), 1);
        drop(held);
        gw.gets_router("extra2@file").await;

        // Files that TLS goes on without. Others in the same directory are read as before.
        let held = ["tls/a.pem", "tls/server.crt"].map(|name| gw.files.hold(name));
        gw.poll("p3");
        let policies = || ["a", "b"].map(|h| gw.client_auth_policy(&format!("{h}.example.com")));
        let [a, b] = policies();
        gw.files.write("tls/a.pem", new_ca());
        gw.files.write("tls/b.pem", new_ca());
        eventually("other client CAs are checked", || policies()[1] != b).await;
        gw.gets_router("p3@http").await;
        gw.polls_again().await;
        assert_eq!(policies()[0], a);
        assert!(gw.handles.tls_holder.load().is_some());
        // The poller and a refresh task may each have started a read of the same file.
        assert!((2..=4).contains(&gw.files.blocked_threads()));
        drop(held);
        eventually("the CA is read again", || policies()[0] != a).await;
        eventually("no thread is left", || gw.files.blocked_threads() == 0).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn files_that_do_not_answer_matter_only_while_a_router_uses_them() {
        let files = Files::new("used");
        for name in [
            "users",
            "digest",
            "lapi-key",
            "geo.mmdb",
            "http-ca.pem",
            "tcp-ca.pem",
        ] {
            files.write(name, "x");
        }
        files.write("http-ca.pem", new_ca());
        files.write("tcp-ca.pem", new_ca());
        // Everything is defined, but only `used` is what a router refers to.
        let tcp_port = free_port();
        let dynamic = |used: &str| {
            let mut services = services();
            services["ca"] = json!({ "loadBalancer": {
                "serversTransport": "ca", "servers": [{ "url": "https://127.0.0.1:9" }]
            } });
            let (service, middlewares) = match used {
                "" | "tcp-ca.pem" => ("s", vec![]),
                "http-ca.pem" => ("ca", vec![]),
                middleware => ("s", vec![middleware.replace('.', "-")]),
            };
            let tcp_routers = match used {
                "tcp-ca.pem" => json!({ "r": {
                    "rule": "HostSNI(`*`)", "service": "s",
                    "entryPoints": [format!("tcp-{tcp_port}")]
                } }),
                _ => json!({}),
            };
            json!({
                "http": {
                    "routers": { format!("uses-{used}"): {
                        "rule": "Host(`a.example.com`)", "service": service,
                        "middlewares": middlewares, "entryPoints": ["websecure"]
                    } },
                    "middlewares": {
                        "users": { "basicAuth": { "usersFile": files.path("users") } },
                        "digest": { "digestAuth": { "usersFile": files.path("digest") } },
                        "lapi-key": { "plugin": { "crowdsec": {
                            "enabled": true, "crowdsecLapiHost": "127.0.0.1:9",
                            "crowdsecLapiKeyFile": files.path("lapi-key")
                        } } },
                        "geo-mmdb": { "plugin": { "geoblock": {
                            "enabled": true, "countries": ["DE"],
                            "databaseFilePath": files.path("geo.mmdb")
                        } } }
                    },
                    "serversTransports": { "ca": { "rootCAs": [files.path("http-ca.pem")] } },
                    "services": services
                },
                "tcp": {
                    "routers": tcp_routers,
                    "serversTransports": { "ca": { "tls": {
                        "rootCAs": [files.path("tcp-ca.pem")]
                    } } },
                    "services": { "s": { "loadBalancer": {
                        "serversTransport": "ca",
                        "servers": [{ "address": "127.0.0.1:9", "tls": true }]
                    } } }
                }
            })
            .to_string()
        };
        let kinds = [
            "users",
            "digest",
            "lapi-key",
            "geo.mmdb",
            "http-ca.pem",
            "tcp-ca.pem",
        ];
        let configs = kinds.map(dynamic);
        let unused = dynamic("");
        files.write("dynamic.yml", &unused);
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;

        for (kind, config) in kinds.into_iter().zip(configs) {
            gw.files.write("dynamic.yml", config);
            gw.gets_router(&format!("uses-{kind}@file")).await;

            let held = gw.files.hold(kind);
            let blocked = format!("{kind} is blocked");
            eventually(&blocked, || gw.files.blocked_threads() > 0).await;
            let change = format!("after-{}", kind.replace('.', "-"));
            gw.poll(&change);
            gw.polls_again().await;
            assert!(!gw.has_router(&format!("{change}@http")), "{kind}");
            // Once nothing uses the file any more, it does not matter that it is still blocked.
            gw.files.write("dynamic.yml", &unused);
            gw.gets_router("uses-@file").await;
            assert!(gw.has_router(&format!("{change}@http")), "{kind}");
            // Contents and metadata are read separately.
            assert!((1..=2).contains(&gw.files.blocked_threads()), "{kind}");
            drop(held);
            let blocked = format!("{kind} is free again");
            eventually(&blocked, || gw.files.blocked_threads() == 0).await;
        }
    }

    /// TCP routes use the same CA files as HTTPS hosts, with the same exception for one that does not
    /// answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_routes_go_on_without_a_client_ca_file_that_does_not_answer() {
        let files = Files::new("tcp_ca");
        for name in ["a.pem", "b.pem"] {
            files.write(name, new_ca());
        }
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["a.example.com".into()]).unwrap();
        files.write("server.crt", params.self_signed(&key).unwrap().pem());
        files.write("server.key", key.serialize_pem());
        let tcp_port = free_port();
        let dynamic = |routers: &[&str]| {
            let router = json!({
                "rule": "HostSNI(`*`)", "service": "s",
                "entryPoints": [format!("tcp-{tcp_port}")],
                "tls": { "options": "both" }
            });
            let routers = routers
                .iter()
                .map(|name| (name.to_string(), router.clone()));
            let ca_files = [files.path("a.pem"), files.path("b.pem")];
            json!({
                "tls": {
                    "options": { "both": { "clientAuth": {
                        "clientAuthType": "RequireAndVerifyClientCert", "caFiles": ca_files
                    } } },
                    "certificates": [{
                        "certFile": files.path("server.crt"), "keyFile": files.path("server.key")
                    }]
                },
                "tcp": {
                    "routers": routers.collect::<serde_json::Map<_, _>>(),
                    "services": { "s": { "loadBalancer": {
                        "servers": [{ "address": "127.0.0.1:9" }]
                    } } }
                }
            })
            .to_string()
        };
        let two_routers = dynamic(&["r", "new"]);
        files.write("dynamic.yml", dynamic(&["r"]));
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;
        let policy = |router: &str| gw.handles.l4_manager.client_auth_policy(router);
        let rejects_all = Some(crate::tls::REJECT_ALL_MTLS_POLICY_HASH);
        let before = policy("r@file");
        assert!(before.is_some() && before != rejects_all);

        let held = gw.files.hold("a.pem");
        gw.files.write("b.pem", new_ca());
        eventually("the other file is used", || policy("r@file") != before).await;
        let changed = policy("r@file");
        assert_ne!(changed, rejects_all);
        gw.files.write("dynamic.yml", two_routers);
        eventually("a router is added", || policy("new@file").is_some()).await;
        assert_eq!(
            policy("new@file"),
            changed,
            "it does not need to read the file"
        );

        gw.files.write("a.pem", new_ca());
        gw.polls_again().await;
        assert_eq!(policy("r@file"), changed);
        drop(held);
        eventually("the file is read again", || policy("r@file") != changed).await;

        // Nothing is checked again without a change.
        gw.polls_again().await;
        let connections = &gw.handles.l4_manager.runtime().client_connections;
        let checks = connections.checks.load(Ordering::SeqCst);
        gw.poll("p2");
        gw.gets_router("p2@http").await;
        gw.polls_again().await;
        assert_eq!(connections.checks.load(Ordering::SeqCst), checks);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connections_are_tracked_for_as_long_as_they_are_open() {
        use rustls::pki_types::pem::PemObject as _;
        let files = Files::new("tracked");
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        files.write("ca.pem", params.self_signed(&ca_key).unwrap().pem());
        let issuer = rcgen::Issuer::new(params, ca_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["a.example.com".into()]).unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap().pem();
        files.write("server.crt", &cert);
        files.write("server.key", key.serialize_pem());
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((stream, _)) = backend.accept().await {
                open.push(stream);
            }
        });
        let tcp_port = free_port();
        let dynamic = json!({
            "tls": {
                "options": { "mtls": { "clientAuth": {
                    "clientAuthType": "RequireAndVerifyClientCert",
                    "caFiles": [files.path("ca.pem")]
                } } },
                "certificates": [{
                    "certFile": files.path("server.crt"), "keyFile": files.path("server.key")
                }]
            },
            "http": {
                "routers": { "a": {
                    "rule": "Host(`a.example.com`)", "service": "s",
                    "entryPoints": ["websecure"], "tls": { "options": "mtls" }
                } },
                "services": services()
            },
            "tcp": {
                "routers": { "a": {
                    "rule": "HostSNI(`*`)", "service": "s",
                    "entryPoints": [format!("tcp-{tcp_port}")], "tls": { "options": "mtls" }
                } },
                "services": { "s": { "loadBalancer": {
                    "servers": [{ "address": backend_addr.to_string() }]
                } } }
            }
        });
        files.write("dynamic.yml", dynamic.to_string());
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_port = listener.local_addr().unwrap().port();
        tokio::spawn(crate::server::serve_with_listener_and_tls_holder(
            listener,
            Arc::clone(&gw.handles.state_holder),
            Arc::clone(&gw.handles.tls_holder),
            std::future::pending(),
        ));

        let client = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::tls::NoCertificateVerification))
            .with_client_auth_cert(
                vec![rustls::pki_types::CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                rustls::pki_types::PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes())
                    .unwrap(),
            )
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let state = gw.handles.state_holder.load_full();
        let https = Arc::clone(&state.client_connections);
        let tcp = Arc::clone(&gw.handles.l4_manager.runtime().client_connections);
        for (port, tracked) in [(https_port, https), (tcp_port, tcp)] {
            let mut open = Vec::new();
            for count in 1..=3 {
                let name = rustls::pki_types::ServerName::try_from("a.example.com").unwrap();
                let stream = loop {
                    // The TCP port is bound a moment after the reload.
                    match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                        Ok(stream) => break stream,
                        Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                    }
                };
                open.push(connector.connect(name, stream).await.unwrap());
                eventually("it is tracked", || tracked.len() == count).await;
            }
            open.pop();
            eventually("one has ended", || tracked.len() == 2).await;
            drop(open);
            eventually("all have ended", || tracked.len() == 0).await;
        }
    }

    /// Nothing but loading the configuration reads the contents of the database, or the key while the
    /// certificate cannot be read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_configuration_is_applied_when_attempts_have_ended_with_errors() {
        let files = Files::new("held_errors");
        files.write("geo", "x");
        files.write("cert", new_ca());
        files.write("key", "x");
        let dynamic = |used: &str| {
            let mut services = services();
            services["mtls"] = json!({ "loadBalancer": {
                "serversTransport": "mtls", "servers": [{ "url": "https://127.0.0.1:9" }]
            } });
            let (service, middlewares) = match used {
                "geo" => ("s", vec!["geo"]),
                "key" => ("mtls", vec![]),
                _ => ("s", vec![]),
            };
            json!({ "http": {
                "routers": { format!("uses-{used}"): {
                    "rule": "Host(`a.example.com`)", "service": service,
                    "middlewares": middlewares, "entryPoints": ["websecure"]
                } },
                "middlewares": { "geo": { "plugin": { "geoblock": {
                    "enabled": true, "countries": ["DE"], "databaseFilePath": files.path("geo")
                } } } },
                "serversTransports": { "mtls": { "certificates": [{
                    "certFile": files.path("cert"), "keyFile": files.path("key")
                }] } },
                "services": services
            } })
            .to_string()
        };
        let configs = ["geo", "key"].map(|used| (used, dynamic(used)));
        let unused = dynamic("");
        files.write("dynamic.yml", &unused);
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;
        for (used, config) in configs {
            for is_hanging in [false, true] {
                let failing = hold::unreachable(&gw.files.path(used));
                let held = is_hanging.then(|| gw.files.hold(used));
                gw.files.write("dynamic.yml", &config);
                gw.polls_again().await;
                assert!(!gw.has_router(&format!("uses-{used}@file")), "{used}");
                // The attempts that hang end with an error, and so do others after them.
                drop(held);
                gw.polls_again().await;
                assert!(!gw.has_router(&format!("uses-{used}@file")), "{used}");
                drop(failing);
                gw.gets_router(&format!("uses-{used}@file")).await;
                gw.files.write("dynamic.yml", &unused);
                gw.gets_router("uses-@file").await;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_without_answering_storage_is_made_up_for() {
        let files = Files::new("start");
        files.write("users", "user:x");
        let router = json!({
            "rule": "Host(`a.example.com`)", "service": "s", "middlewares": ["auth"],
            "entryPoints": ["websecure"]
        });
        let dynamic = json!({ "http": {
            "routers": { "f": router },
            "middlewares": { "auth": { "basicAuth": { "usersFile": files.path("users") } } },
            "services": services()
        } });
        files.write("dynamic.yml", dynamic.to_string());
        let held = ["dynamic.yml", "users"].map(|name| files.hold(name));
        let gw = Gateway::start(files).await;
        gw.polls_again().await;
        assert!(!gw.has_router("p1@http"), "it may rely on what is missing");
        let [dynamic, users] = held;
        drop(dynamic);
        eventually("the users are read", || gw.files.blocked_threads() == 1).await;
        gw.polls_again().await;
        assert!(!gw.has_router("p1@http"));
        drop(users);
        gw.gets_router("p1@http").await;
        assert!(gw.has_router("f@file"));
    }

    #[tokio::test]
    async fn a_blocked_dynamic_configuration_is_not_reported_again() {
        let files = Files::new("blocked");
        files.write("dynamic.yml", "{}");
        let cfg = config(&files, "127.0.0.1:9".parse().unwrap());
        let held = files.hold("dynamic.yml");
        let blocked = load_file_config(&cfg, None).await;
        assert!(matches!(blocked, Ok(None)), "storage has warned already");
        let running = Arc::new(FileConfig::default());
        let blocked = load_file_config(&cfg, Some(&running)).await;
        assert!(Arc::ptr_eq(&blocked.unwrap().unwrap(), &running));
        drop(held);
        let path = [files.path("dynamic.yml")];
        eventually("it answers", || !storage::are_blocked(&path)).await;
        assert!(matches!(load_file_config(&cfg, None).await, Ok(Some(_))));
        let _ = std::fs::remove_dir_all(&files.0);
    }

    /// Whatever is wrong with a file, it must not look like a change at every poll.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn files_that_stay_the_same_cause_no_reloads() {
        const FILES: [&str; 14] = [
            "users",
            "digest",
            "key",
            "ban",
            "captcha",
            "lapi-ca",
            "geo",
            "http-ca",
            "http-cert",
            "http-key",
            "tcp-ca",
            "client-ca",
            "server-cert",
            "server-key",
        ];
        type Spoil = fn(&std::path::Path);
        let conditions: [(&str, Spoil); 5] = [
            ("invalid", |path| std::fs::write(path, "x").unwrap()),
            ("empty", |path| std::fs::write(path, "").unwrap()),
            ("missing", |_| {}),
            ("too large", |path| {
                let file = std::fs::File::create(path).unwrap();
                file.set_len(200 * 1024 * 1024).unwrap();
            }),
            // Reading them fails, see below. Permissions would not stop root.
            ("not readable", |path| std::fs::write(path, "x").unwrap()),
        ];
        let check = async |(condition, spoil): (&str, Spoil)| {
            let files = Files::new(&format!("unchanged_{}", condition.replace(" ", "_")));
            let _failing: Vec<_> = match condition {
                "not readable" => FILES.iter().map(|f| hold::fail(&files.path(f))).collect(),
                _ => Vec::new(),
            };
            for name in FILES {
                files.write(name, "");
                std::fs::remove_file(files.path(name)).unwrap();
                spoil(&files.path(name));
            }
            let crowdsec = |field: &str, value: serde_json::Value| {
                let mut crowdsec = json!({
                    "enabled": true, "crowdsecLapiHost": "127.0.0.1:9", "crowdsecLapiKey": "k",
                    "crowdsecLapiScheme": "https", "captchaProvider": "turnstile",
                    "captchaSiteKey": "k", "captchaSecretKey": "k"
                });
                crowdsec[field] = value;
                json!({ "plugin": { "crowdsec": crowdsec } })
            };
            let mut key_file = crowdsec("crowdsecLapiKeyFile", json!(files.path("key")));
            key_file["plugin"]["crowdsec"]["crowdsecLapiKey"] = json!("");
            let middlewares = json!({
                "users": { "basicAuth": { "usersFile": files.path("users") } },
                "digest": { "digestAuth": { "usersFile": files.path("digest") } },
                "key": key_file,
                "ban": crowdsec("banHTMLFilePath", json!(files.path("ban"))),
                "captcha": crowdsec("captchaHTMLFilePath", json!(files.path("captcha"))),
                "lapi-ca": crowdsec(
                    "crowdsecLapiTLSCertificateAuthorityFile", json!(files.path("lapi-ca"))
                ),
                "geo": { "plugin": { "geoblock": {
                    "enabled": true, "countries": ["DE"], "databaseFilePath": files.path("geo")
                } } }
            });
            let mut routers = serde_json::Map::new();
            for middleware in middlewares.as_object().unwrap().keys() {
                routers.insert(
                    middleware.clone(),
                    json!({
                        "rule": format!("Host(`{middleware}.example.com`)"), "service": "s",
                        "middlewares": [middleware], "entryPoints": ["websecure"]
                    }),
                );
            }
            let transports = json!({
                "ca": { "rootCAs": [files.path("http-ca")] },
                "cert": { "certificates": [{
                    "certFile": files.path("http-cert"), "keyFile": files.path("http-key")
                }] }
            });
            let mut services = services();
            for transport in ["ca", "cert"] {
                services[transport] = json!({ "loadBalancer": {
                    "serversTransport": transport, "servers": [{ "url": "https://127.0.0.1:9" }]
                } });
                routers.insert(
                    transport.into(),
                    json!({
                        "rule": format!("Host(`{transport}.example.com`)"), "service": transport,
                        "entryPoints": ["websecure"], "tls": { "options": "mtls" }
                    }),
                );
            }
            let dynamic = json!({
                "tls": {
                    "options": { "mtls": { "clientAuth": {
                        "clientAuthType": "RequireAndVerifyClientCert",
                        "caFiles": [files.path("client-ca")]
                    } } },
                    "certificates": [{
                        "certFile": files.path("server-cert"), "keyFile": files.path("server-key")
                    }]
                },
                "http": {
                    "routers": routers, "middlewares": middlewares, "services": services,
                    "serversTransports": transports
                },
                "tcp": {
                    "routers": { "r": {
                        "rule": "HostSNI(`*`)", "service": "s",
                        "entryPoints": [format!("tcp-{}", free_port())]
                    } },
                    "serversTransports": { "ca": { "tls": {
                        "rootCAs": [files.path("tcp-ca")]
                    } } },
                    "services": { "s": { "loadBalancer": {
                        "serversTransport": "ca",
                        "servers": [{ "address": "127.0.0.1:9", "tls": true }]
                    } } }
                }
            });
            files.write("dynamic.yml", dynamic.to_string());
            let gw = Gateway::start(files).await;
            gw.gets_router("p1@http").await;
            let cfg: TraefikDynamicConfig = serde_json::from_value(dynamic).unwrap();
            let watched = collect_watched_local_files(&cfg, &TraefikDynamicConfig::default());
            assert_eq!(watched.len(), FILES.len());
            gw.polls_again().await;
            let in_use = || {
                let tls = gw.handles.acme_manager.tls_generation();
                let number = tls.load().number;
                (gw.handles.traefik_api_snapshot.load_full(), number)
            };
            let before = in_use();
            gw.polls_again().await;
            // The same while none of them answers.
            let held = FILES.map(|name| gw.files.hold(name));
            let all_blocked = || gw.files.blocked_threads() >= FILES.len();
            eventually("all are blocked", all_blocked).await;
            gw.polls_again().await;
            drop(held);
            let paths = FILES.map(|name| gw.files.path(name));
            eventually("all answer", || !storage::are_blocked(&paths)).await;
            gw.polls_again().await;
            let after = in_use();
            assert!(Arc::ptr_eq(&before.0, &after.0), "{condition}");
            assert_eq!(before.1, after.1, "{condition}");
        };
        futures_util::future::join_all(conditions.map(check)).await;
    }

    /// A database is only looked at from outside, so nothing shows that it can be read again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_database_that_cannot_be_read_for_a_while_is_loaded_later() {
        let files = Files::new("database");
        files.write("geo", "x");
        let dynamic = json!({ "http": {
            "routers": { "geo": {
                "rule": "Host(`a.example.com`)", "service": "s", "middlewares": ["geo"],
                "entryPoints": ["websecure"]
            } },
            "middlewares": { "geo": { "plugin": { "geoblock": {
                "enabled": true, "countries": ["DE"], "databaseFilePath": files.path("geo")
            } } } },
            "services": services()
        } });
        files.write("dynamic.yml", dynamic.to_string());
        let failing = hold::fail(&files.path("geo"));
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;
        let error = || {
            let snapshot = gw.handles.traefik_api_snapshot.load();
            snapshot.http_middlewares["geo@file"].error.join(" ")
        };
        gw.polls_again().await;
        let before = gw.handles.traefik_api_snapshot.load_full();
        // Long enough for more than one attempt.
        tokio::time::sleep(FIRST_RETRY * 3).await;
        let after = gw.handles.traefik_api_snapshot.load_full();
        assert!(Arc::ptr_eq(&before, &after), "it still fails");
        let failure = error();
        assert!(failure.contains("made to fail"), "{failure}");
        drop(failing);
        eventually("it is loaded", || error() != failure).await;
    }

    /// Handshakes use the new configuration as soon as it is there, and their policy is looked up then.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn policies_are_set_before_hosts_and_routes_use_them() {
        let files = Files::new("order");
        for name in ["a.pem", "b.pem"] {
            files.write(name, new_ca());
        }
        let tcp_port = free_port();
        let dynamic = |ca: &str| {
            json!({
                "tls": { "options": { "mtls": { "clientAuth": {
                    "clientAuthType": "RequireAndVerifyClientCert", "caFiles": [files.path(ca)]
                } } } },
                "http": {
                    "routers": { "r": {
                        "rule": "Host(`a.example.com`)", "service": "s",
                        "entryPoints": ["websecure"], "tls": { "options": "mtls" }
                    } },
                    "services": services()
                },
                "tcp": {
                    "routers": { "r": {
                        "rule": "HostSNI(`*`)", "service": "s",
                        "entryPoints": [format!("tcp-{tcp_port}")], "tls": { "options": "mtls" }
                    } },
                    "services": { "s": { "loadBalancer": {
                        "servers": [{ "address": "127.0.0.1:9" }]
                    } } }
                }
            })
            .to_string()
        };
        let next = dynamic("b.pem");
        files.write("dynamic.yml", dynamic("a.pem"));
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;

        // What new connections use at the moment policies are set.
        let seen = Arc::new(Mutex::new([Vec::new(), Vec::new()]));
        let state = gw.handles.state_holder.load_full();
        let hosts = Arc::clone(state.per_host_tls.as_ref().unwrap());
        let host_in_use = move || {
            let hosts = hosts.load_full();
            (*hosts)
                .as_ref()
                .unwrap()
                .policy_hash_for_host(Some("a.example.com"))
        };
        let routes = gw.handles.l4_manager.routes_of_port(tcp_port);
        let route_in_use = move || format!("{:?}", routes.load().routes[0].tls_auth);
        let old = (host_in_use(), route_in_use());
        *state.client_connections.on_set.lock() = Some(Box::new({
            let (seen, host_in_use) = (Arc::clone(&seen), host_in_use.clone());
            move || seen.lock()[0].push(host_in_use().to_string())
        }));
        let tcp = &gw.handles.l4_manager.runtime().client_connections;
        *tcp.on_set.lock() = Some(Box::new({
            let (seen, route_in_use) = (Arc::clone(&seen), route_in_use.clone());
            move || seen.lock()[1].push(route_in_use())
        }));
        gw.files.write("dynamic.yml", next);
        eventually("the change is applied", || route_in_use() != old.1).await;
        assert_ne!(host_in_use(), old.0);
        assert_eq!(*seen.lock(), [[old.0.to_string()], [old.1]]);
    }

    /// The TLS state changes a moment before the routes do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_routes_keep_the_default_options_they_were_made_with() {
        let files = Files::new("default_options");
        for name in ["a.pem", "b.pem"] {
            files.write(name, new_ca());
        }
        let dynamic = json!({
            "tls": { "options": { "default": { "clientAuth": {
                "clientAuthType": "RequireAndVerifyClientCert", "caFiles": [files.path("a.pem")]
            } } } },
            "tcp": {
                "routers": { "r": {
                    "rule": "HostSNI(`*`)", "service": "s",
                    "entryPoints": [format!("tcp-{}", free_port())], "tls": {}
                } },
                "services": { "s": { "loadBalancer": {
                    "servers": [{ "address": "127.0.0.1:9" }]
                } } }
            }
        });
        files.write("dynamic.yml", dynamic.to_string());
        let next = crate::tls::TlsServerOptions {
            default_client_auth: Some((vec![files.path("b.pem").to_str().unwrap().into()], true)),
            ..Default::default()
        };
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;
        let policy = || gw.handles.l4_manager.client_auth_policy("r@file");
        let before = policy();
        assert!(![None, Some(crate::tls::REJECT_ALL_MTLS_POLICY_HASH)].contains(&before));

        let manager = Arc::clone(&gw.handles.acme_manager);
        let generation = manager.tls_generation();
        let number = generation.load().number;
        let update = move || {
            let cas = crate::tls::local_client_ca_files(&next).cloned().collect();
            let orders = Default::default();
            manager.update_desired_full(orders, Vec::new(), Some(next), Vec::new(), cas);
        };
        tokio::task::spawn_blocking(update).await.unwrap();
        assert_ne!(generation.load().number, number);
        assert_eq!(policy(), before);
    }

    /// The contents of a client CA file are only good for as long as it is configured.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_deleted_client_ca_is_not_trusted_when_it_is_configured_again() {
        let files = Files::new("deleted_ca");
        for name in ["a.pem", "b.pem"] {
            files.write(name, new_ca());
        }
        let tcp_port = free_port();
        let dynamic = |ca: Option<&str>| {
            let mut routers = json!({ "other": {
                "rule": "HostSNI(`other.example.com`)", "service": "s",
                "entryPoints": [format!("tcp-{tcp_port}")], "tls": {}
            } });
            if ca.is_some() {
                routers["r"] = json!({
                    "rule": "HostSNI(`*`)", "service": "s",
                    "entryPoints": [format!("tcp-{tcp_port}")], "tls": { "options": "mtls" }
                });
            }
            let ca = files.path(ca.unwrap_or("b.pem"));
            json!({
                "tls": { "options": { "mtls": { "clientAuth": {
                    "clientAuthType": "RequireAndVerifyClientCert", "caFiles": [ca]
                } } } },
                "tcp": {
                    "routers": routers,
                    "services": { "s": { "loadBalancer": {
                        "servers": [{ "address": "127.0.0.1:9" }]
                    } } }
                }
            })
            .to_string()
        };
        let [a, b, none] = [Some("a.pem"), Some("b.pem"), None].map(dynamic);
        files.write("dynamic.yml", &a);
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;
        let policy = || gw.handles.l4_manager.client_auth_policy("r@file");
        let rejects_all = Some(crate::tls::REJECT_ALL_MTLS_POLICY_HASH);
        for without in [b, none] {
            gw.files.write("a.pem", new_ca());
            gw.files.write("dynamic.yml", &a);
            eventually("it is trusted", || ![None, rejects_all].contains(&policy())).await;
            let trusted = policy();
            gw.files.write("dynamic.yml", without);
            eventually("it is not configured", || policy() != trusted).await;
            std::fs::remove_file(gw.files.path("a.pem")).unwrap();
            gw.files.write("dynamic.yml", &a);
            eventually("it is not trusted", || policy() == rejects_all).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_file_that_fails_only_while_it_is_loaded_is_tried_again() {
        let files = Files::new("retry");
        const USER: &str = "user:$2y$05$abcdefghijklmnopqrstuuW3XxQeXtJ8nTL3Y5hBZ2QGq2dVY5m6C";
        files.write("users", USER);
        let dynamic = |name: &str| {
            let router = json!({
                "rule": "Host(`a.example.com`)", "service": "s", "middlewares": ["auth"],
                "entryPoints": ["websecure"]
            });
            let users = files.path("users");
            json!({ "http": {
                "routers": { name: router },
                "middlewares": { "auth": { "basicAuth": { "usersFile": users } } },
                "services": services()
            } })
            .to_string()
        };
        let second = dynamic("second");
        files.write("dynamic.yml", dynamic("first"));
        let gw = Gateway::start(files).await;
        gw.gets_router("p1@http").await;
        let errors = || {
            let snapshot = gw.handles.traefik_api_snapshot.load();
            let router = snapshot.http_routers.get("second@file");
            router.map(|router| router.error.len())
        };

        // The poller reads it to see whether it has changed, and then to use it.
        let path = gw.files.path("users");
        let _hook = hold::on_access(&path.clone(), move |count| match count {
            2 => std::fs::remove_file(&path).unwrap(),
            3 => std::fs::write(&path, USER).unwrap(),
            _ => {}
        });
        gw.files.write("dynamic.yml", second);
        eventually("the failure is noticed", || errors() == Some(1)).await;
        eventually("and made up for", || errors() == Some(0)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_emptied_dynamic_configuration_is_not_used() {
        let router = |name: &str| {
            let router = json!({
                "rule": "Host(`a.example.com`)", "service": "s", "entryPoints": ["websecure"]
            });
            json!({ "http": { "routers": { name: router }, "services": services() } }).to_string()
        };
        for directory in [false, true] {
            let files = Files::new(if directory { "emptied_dir" } else { "emptied" });
            let one = match directory {
                false => files.path("dynamic.yml"),
                true => files.path("dynamic.yml").join("one.yml"),
            };
            std::fs::create_dir_all(one.parent().unwrap()).unwrap();
            std::fs::write(&one, router("f")).unwrap();
            if directory {
                // One that has always been empty does no harm.
                std::fs::write(one.with_file_name("two.yml"), "").unwrap();
            }
            let gw = Gateway::start(files).await;
            gw.gets_router("p1@http").await;
            for (blank, next) in [("", "p2"), (" \n\t\r\n", "p3")] {
                std::fs::write(&one, blank).unwrap();
                gw.poll(next);
                gw.polls_again().await;
                assert!(gw.has_router("f@file"));
                assert!(gw.has_router(&format!("{next}@http")), "only that waits");
                std::fs::write(&one, router("f")).unwrap();
            }
            std::fs::write(&one, "{}").unwrap();
            eventually("it is emptied on purpose", || !gw.has_router("f@file")).await;

            if directory {
                // A directory that does not answer is like a file that does not.
                std::fs::write(&one, router("g")).unwrap();
                gw.gets_router("g@file").await;
                let held = hold::hold(&one);
                std::fs::write(&one, router("h")).unwrap();
                gw.poll("p4");
                gw.gets_router("p4@http").await;
                assert!(gw.has_router("g@file") && !gw.has_router("h@file"));
                drop(held);
                gw.gets_router("h@file").await;
            }
        }
    }

    #[test]
    fn watched_files_are_identified_by_a_digest_of_their_contents() {
        let path = std::env::temp_dir().join(format!("axle_watched_{}.pem", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let content = WatchedLocalFile::BoundedContent(path.clone(), 8);
        let stamp = WatchedLocalFile::MetadataStamp(path.clone());
        assert_eq!(content.digest(), None);
        assert_eq!(stamp.digest(), None);

        std::fs::write(&path, "secret 1").unwrap();
        let first = content.digest();
        assert_eq!(first, Some(Sha256::digest("secret 1").into()));
        assert_eq!(content.digest(), first);
        let first_stamp = stamp.digest();
        assert!(first_stamp.is_some() && first_stamp != first);
        std::fs::write(&path, "secret 2").unwrap();
        assert_ne!(content.digest(), first, "same length, other contents");
        std::fs::write(&path, "").unwrap();
        assert!(content.digest().is_some(), "empty is not missing");
        assert_ne!(stamp.digest(), first_stamp);
        std::fs::write(&path, "too long!").unwrap();
        assert_eq!(content.digest(), None);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(content.digest(), None);
    }

    #[test]
    fn watches_http_and_tcp_transport_certificates() {
        let transport = serde_json::json!({
            "rootCAs": ["/pki/ca.pem", "-----BEGIN CERTIFICATE-----"],
            "certificates": [{"certFile": "/pki/c.pem", "keyFile": "/pki/k.pem"}],
        });
        for cfg in [
            serde_json::json!({"http": {"serversTransports": {"t": transport}}}),
            serde_json::json!({"tcp": {"serversTransports": {"t": {"tls": transport}}}}),
        ] {
            let cfg: TraefikDynamicConfig = serde_json::from_value(cfg).unwrap();
            let watched = collect_watched_local_files(&cfg, &TraefikDynamicConfig::default());
            assert_eq!(watched.len(), 3);
        }
    }

    #[test]
    fn a_blocked_database_does_not_wait_for_another_interval() {
        let files = Files::new("blocked_database");
        files.write("geo", "x");
        let file = WatchedLocalFile::MetadataStamp(files.path("geo"));
        let digest = file.digest().unwrap();
        let current = WatchedFiles::from([(file.clone(), Some(digest))]);
        let due = (Instant::now(), FIRST_RETRY);
        let mut failed = FailedFiles::from([((file.clone(), digest), due)]);
        let held = files.hold("geo");
        for _ in 0..3 {
            assert!(recovered_databases(&mut failed, &current).is_empty());
            assert!(failed.values().all(|retry| *retry == due), "still due");
        }
        drop(held);
        let deadline = Instant::now() + Duration::from_secs(20);
        while recovered_databases(&mut failed, &current).is_empty() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(failed.values().all(|(at, _)| *at > due.0));
        let _ = std::fs::remove_dir_all(&files.0);
    }

    #[test]
    fn errors_of_a_dynamic_configuration_directory_keep_their_kind() {
        let missing = std::env::temp_dir().join(format!("axle_missing_{}", std::process::id()));
        let kind = |depth: usize| {
            let list = {
                let missing = missing.clone();
                move |progress: &storage::Progress| {
                    let mut out = Vec::new();
                    collect_yaml_files_recursive(&missing, "", depth, &mut out, progress)
                }
            };
            storage::with_timeout(&missing, list).unwrap_err().kind()
        };
        assert_eq!(kind(0), std::io::ErrorKind::NotFound);
        let too_deep = kind(MAX_DYNAMIC_DIR_DEPTH + 1);
        assert_eq!(too_deep, std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn reads_directory_recursively_in_deterministic_lexical_order() {
        let tmp = std::env::temp_dir().join(format!(
            "axle_pangolin_dir_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sub = tmp.join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(tmp.join("02-second.yaml"), "http:\n  middlewares: {}\n").unwrap();
        std::fs::write(tmp.join("01-first.yml"), "http:\n  routers: {}\n").unwrap();
        std::fs::write(tmp.join("ignore.txt"), "not yaml").unwrap();
        std::fs::write(tmp.join(".hidden.yml"), "http: {}").unwrap();
        std::fs::write(sub.join("03-nested.yml"), "http:\n  services: {}\n").unwrap();

        let cleared = crate::util::CLEARED_BYTES.get();
        let files = read_dynamic_config_source(&tmp).unwrap();
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["01-first.yml", "02-second.yaml", "nested/03-nested.yml"]
        );
        let size: usize = files.iter().map(|(_, contents)| contents.len()).sum();
        drop(files);
        drop(read_dynamic_config_source(&sub.join("03-nested.yml")).unwrap());
        let single = "http:\n  services: {}\n".len();
        assert_eq!(crate::util::CLEARED_BYTES.get() - cleared, size + single);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
