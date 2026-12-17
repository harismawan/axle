//! Live Pangolin control-plane poller & reconciler (`axle pangolin`).
//!
//! Polls Pangolin's HTTP provider (`GET /api/v1/traefik-config`), keeps static
//! `dynamic_config.yml` (`@file`) isolated from polled JSON (`@http`), drives built-in ACME v2
//! Auto-TLS and L4 raw TCP/UDP listeners, and atomically hot-swaps Axle's live `GatewayState`.

use crate::acme::challenge::AcmeChallengeStore;
use crate::acme::manager::{AcmeManager, AcmeManagerConfig};
use crate::config::ServerConfig;
use crate::pangolin::access_log::format_rfc3339_utc_nanos;
use crate::pangolin::traefik_api::{TraefikApiRuntimeMeta, TraefikApiSnapshot};
use crate::pangolin::traefik_types::TraefikDynamicConfig;
use crate::pangolin::translator::{
    synthesize_dashboard_config, translate_pangolin_configs, translate_pangolin_configs_with_cache,
    TranslatorOptions,
};
use crate::proxy::l4::L4Manager;
use crate::proxy::l7::aggregate::read_limited_body;
use crate::proxy::l7::client::{build_upstream_client, UpstreamBody, UpstreamClient};
use crate::proxy::l7::GatewayState;
use crate::server::{
    run_server_thread_per_core, serve_traefik_api_with_listener, TlsAcceptorHolder,
};
use crate::tls::{build_tls_acceptor_with_resolver, SniCertResolver};
use arc_swap::ArcSwap;
use http::header::{HeaderValue, AUTHORIZATION};
use http::{Method, Request};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::{watch, Notify};
use tracing::{error, info, warn};

const MAX_CONFIG_RESPONSE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const POLL_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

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
    pub server: ServerConfig,
    pub tls_enabled: bool,
    pub acme: AcmeManagerConfig,
}

impl std::fmt::Debug for PangolinControllerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PangolinControllerConfig")
            .field(
                "endpoint",
                &crate::config::redact_url_userinfo(&self.endpoint),
            )
            .field("poll_interval", &self.poll_interval)
            .field(
                "config_token",
                &self.config_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "api_base_url",
                &crate::config::redact_url_userinfo(&self.api_base_url),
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
            let _ = tokio::task::spawn_blocking(move || l4_for_shutdown.shutdown_all()).await;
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

    let l4_final = Arc::clone(&handles.l4_manager);
    let _ = tokio::task::spawn_blocking(move || l4_final.shutdown_all()).await;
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
    let tls_mode = cfg.tls_enabled || cfg.server.http_listen.is_some() || cfg.server.tls.is_some();
    cfg.acme.tls_enabled = tls_mode;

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
    let l4_manager = Arc::new(L4Manager::new(cfg.l4_bind_ip));

    if cfg.allow_encoded_slash {
        warn!(
            "--allow-encoded-slash is enabled: Traefik rules match %2F-decoded paths; ensure upstream backends do not perform conflicting double-decoding"
        );
    }

    let pangolin_access_log = match &cfg.access_log_file {
        Some(path) => {
            let log = crate::pangolin::access_log::PangolinAccessLog::spawn(
                path.clone(),
                cfg.http_entrypoint.clone(),
                cfg.https_entrypoint.clone(),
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
    };

    let per_host_tls_holder = Arc::new(ArcSwap::from_pointee(None));
    let per_host_cb = Arc::clone(&per_host_tls_holder);
    acme_manager.set_per_host_tls_callback(move |new_per_host| {
        per_host_cb.store(Arc::new(new_per_host));
    });

    // Build initial state from static dynamic_config.yml / dashboard routes immediately so
    // the Pangolin dashboard is reachable even before the first HTTP poll succeeds.
    let initial_file_bytes = cfg
        .dynamic_config_path
        .as_ref()
        .and_then(|p| std::fs::read(p).ok());
    let initial_file_cfg = match build_file_provider_config(&cfg, initial_file_bytes.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "initial static dynamic_config.yml invalid; starting with synthesized defaults only");
            build_file_provider_config(&cfg, None).unwrap_or_default()
        }
    };
    let empty_http_cfg = TraefikDynamicConfig::default();
    let mut initial_translated =
        translate_pangolin_configs(&initial_file_cfg, &empty_http_cfg, &translator_opts);

    let api_runtime_meta = TraefikApiRuntimeMeta {
        start_date: format_rfc3339_utc_nanos(SystemTime::now()),
        tls_enabled: tls_mode,
        l4_bind_ip: cfg.l4_bind_ip,
        metrics_enabled: cfg.server.metrics_enabled,
        access_log_enabled: pangolin_access_log.is_some() || cfg.server.access_log,
        tracing_name: String::new(),
    };
    initial_translated.api_snapshot.apply_runtime_meta(
        &translator_opts,
        &initial_translated.l4_state,
        &api_runtime_meta,
    );
    let traefik_api_snapshot = Arc::new(ArcSwap::from_pointee(initial_translated.api_snapshot));

    if tls_mode {
        let has_initial_tls_changes = !initial_translated.mtls_hosts.is_empty()
            || initial_translated.default_tls_options != crate::tls::TlsServerOptions::default();
        acme_manager.update_desired_with_options(
            initial_translated.cert_orders.clone(),
            initial_translated.mtls_hosts.clone(),
            Some(initial_translated.default_tls_options.clone()),
        );
        // `update_desired_with_options` already rebuilds when mTLS or TLS options changed; avoid duplicate rebuild.
        if !has_initial_tls_changes {
            acme_manager.rebuild_tls_acceptor();
        }
    }

    // Start any static L4 TCP/UDP listeners defined in `dynamic_config.yml` immediately on boot.
    l4_manager.reconcile(&initial_translated.l4_state);
    let initial_l4_state = initial_translated.l4_state;
    let initial_crowdsecs = initial_translated.compiled_crowdsecs;
    let initial_key_files = collect_crowdsec_key_files(&initial_file_cfg, &empty_http_cfg);

    let mut initial_state = GatewayState::from_pangolin(
        &initial_translated.gateway_config,
        initial_translated.pangolin_extras,
        initial_translated.route_specs,
        None,
        Some(Arc::clone(&challenge_store)),
        Some(Arc::clone(&per_host_tls_holder)),
    )
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    initial_state.config.startup_tls_enabled = tls_mode;
    initial_state.config.allow_encoded_slash = cfg.allow_encoded_slash;
    if cfg.traefik_metrics {
        initial_state
            .metrics
            .enable_traefik_metrics(cfg.http_entrypoint.clone(), cfg.https_entrypoint.clone());
    }
    if let Some(ref pg_log) = pangolin_access_log {
        initial_state
            .metrics
            .set_access_log_dropped_counter(pg_log.dropped_counter());
    }
    initial_state.pangolin_access_log = pangolin_access_log;
    initial_state.ping_on_web = cfg.ping_on_web;
    initial_state.traefik_api_enabled = cfg.traefik_api;
    initial_state.traefik_api_snapshot = Some(Arc::clone(&traefik_api_snapshot));
    initial_state.acme_manager = Some(Arc::clone(&acme_manager));
    initial_state.metrics.set_ready(false);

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

    // Spawn Pangolin polling & reconciliation worker
    let worker_state = Arc::clone(&state_holder);
    let worker_acme = Arc::clone(&acme_manager);
    let worker_l4 = Arc::clone(&l4_manager);
    let worker_challenges = Arc::clone(&challenge_store);
    let worker_reconciled = Arc::clone(&reconciled);
    let worker_api_snapshot = Arc::clone(&traefik_api_snapshot);
    let mut worker_shutdown = shutdown;

    tokio::spawn(async move {
        let mut last_hash: Option<[u8; 32]> = None;
        let mut last_l4_state = initial_l4_state;
        let mut last_crowdsecs = initial_crowdsecs;
        let mut last_key_files = initial_key_files;
        let mut interval = tokio::time::interval(cfg.poll_interval.max(Duration::from_millis(200)));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        info!(
            endpoint = %crate::config::redact_url_userinfo(&cfg.endpoint),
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
                    warn!(
                        endpoint = %crate::config::redact_url_userinfo(&cfg.endpoint),
                        error = %e,
                        "failed to poll Pangolin traefik-config"
                    );
                    // Still allow dead L4 listener tasks to recover on tick even if Pangolin API is unreachable.
                    worker_l4.reconcile(&last_l4_state);
                    continue;
                }
            };

            // Read dynamic_config.yml once asynchronously off the event loop (no TOCTOU double-read).
            // On transient read errors (e.g. non-atomic editor save), keep the previous live snapshot
            // instead of wiping all `@file` dashboard/mTLS/L4 state.
            let static_bytes: Option<Vec<u8>> = match &cfg.dynamic_config_path {
                Some(path) => {
                    let p = path.clone();
                    match tokio::task::spawn_blocking(move || std::fs::read(&p)).await {
                        Ok(Ok(bytes)) => Some(bytes),
                        Ok(Err(e)) => {
                            warn!(
                                path = %path.display(),
                                error = %e,
                                "failed to read static dynamic_config.yml; keeping previous snapshot"
                            );
                            worker_l4.reconcile(&last_l4_state);
                            continue;
                        }
                        Err(e) => {
                            warn!(
                                path = %path.display(),
                                error = %e,
                                "blocking read of static dynamic_config.yml failed; keeping previous snapshot"
                            );
                            worker_l4.reconcile(&last_l4_state);
                            continue;
                        }
                    }
                }
                None => None,
            };

            // Hash any local `@file`-referenced `crowdsecLapiKeyFile` contents into the config
            // digest using bounded regular-file reads so key rotations trigger reconciliation
            // without risking `/dev/zero` hangs or OOM.
            let key_file_digests: Vec<Option<Vec<u8>>> = if last_key_files.is_empty() {
                Vec::new()
            } else {
                let paths = last_key_files.clone();
                tokio::task::spawn_blocking(move || {
                    paths
                        .into_iter()
                        .map(|p| {
                            crate::middleware::crowdsec::read_bounded_key_file(&p)
                                .ok()
                                .map(String::into_bytes)
                        })
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default()
            };

            let mut hasher = Sha256::new();
            if let Some(ref sb) = static_bytes {
                hasher.update(sb);
            }
            hasher.update(b"\x00");
            hasher.update(&polled_bytes);
            for kf in &key_file_digests {
                hasher.update(b"\x00");
                if let Some(bytes) = kf {
                    hasher.update(bytes);
                }
            }
            let digest: [u8; 32] = hasher.finalize().into();

            if last_hash == Some(digest) {
                // Keep dead L4 listener recovery active even when config digest is unchanged.
                worker_l4.reconcile(&last_l4_state);
                continue;
            }

            let http_cfg: TraefikDynamicConfig = if polled_bytes.is_empty() {
                TraefikDynamicConfig::default()
            } else {
                match serde_json::from_slice(&polled_bytes) {
                    Ok(c) => c,
                    Err(e) => {
                        warn!(error = %e, "failed to parse Pangolin traefik-config JSON");
                        worker_l4.reconcile(&last_l4_state);
                        continue;
                    }
                }
            };

            let file_cfg = match build_file_provider_config(&cfg, static_bytes.as_deref()) {
                Ok(c) => c,
                Err(e) => {
                    warn!(
                        error = %e,
                        "failed to parse static dynamic_config.yml; keeping previous snapshot"
                    );
                    worker_l4.reconcile(&last_l4_state);
                    continue;
                }
            };
            let next_key_files = collect_crowdsec_key_files(&file_cfg, &http_cfg);
            let prev_cs_clone = last_crowdsecs.clone();
            let opts_clone = translator_opts.clone();
            let translated = match tokio::task::spawn_blocking(move || {
                translate_pangolin_configs_with_cache(
                    &file_cfg,
                    &http_cfg,
                    &opts_clone,
                    Some(&prev_cs_clone),
                )
            })
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    warn!(error = %e, "blocking Pangolin config translation failed; keeping previous snapshot");
                    worker_l4.reconcile(&last_l4_state);
                    continue;
                }
            };
            let route_count = translated.route_specs.len();
            let tcp_count = translated.l4_state.tcp_ports.len();
            let udp_count = translated.l4_state.udp_ports.len();

            // Compile L7 GatewayState BEFORE mutating ACME/mTLS/L4 so failed compilation never
            // leaves L4/TLS out of sync with L7.
            let prev = worker_state.load();
            match GatewayState::from_pangolin(
                &translated.gateway_config,
                translated.pangolin_extras,
                translated.route_specs,
                Some(&prev),
                Some(Arc::clone(&worker_challenges)),
                Some(Arc::clone(&per_host_tls_holder)),
            ) {
                Ok(mut next_state) => {
                    next_state.config.startup_tls_enabled = tls_mode;
                    next_state.config.allow_encoded_slash = cfg.allow_encoded_slash;
                    let metrics_ref = Arc::clone(&next_state.metrics);
                    // Commit TLS/mTLS (offloaded off async worker since CA file I/O + TLS build
                    // may block) & L4 listeners, publish live state, THEN mark /__ready
                    if tls_mode {
                        let acme_bg = Arc::clone(&worker_acme);
                        let cert_orders = translated.cert_orders;
                        let mtls_hosts = translated.mtls_hosts;
                        let default_tls_options = translated.default_tls_options;
                        let _ = tokio::task::spawn_blocking(move || {
                            acme_bg.update_desired_with_options(
                                cert_orders,
                                mtls_hosts,
                                Some(default_tls_options),
                            );
                        })
                        .await;
                    }
                    worker_l4.reconcile(&translated.l4_state);
                    let mut next_api_snapshot = translated.api_snapshot;
                    next_api_snapshot.apply_runtime_meta(
                        &translator_opts,
                        &translated.l4_state,
                        &api_runtime_meta,
                    );
                    let (active_routers, active_services) = next_api_snapshot.active_http_names();
                    last_l4_state = translated.l4_state;
                    last_crowdsecs = translated.compiled_crowdsecs;
                    last_key_files = next_key_files;
                    worker_state.store(Arc::new(next_state));
                    worker_api_snapshot.store(Arc::new(next_api_snapshot));
                    if metrics_ref.has_traefik_metrics() {
                        metrics_ref.prune_traefik_unused(&active_routers, &active_services);
                        metrics_ref.record_traefik_config_reload();
                    }
                    metrics_ref.set_ready(true);
                    last_hash = Some(digest);
                    worker_reconciled.notify_waiters();
                    info!(
                        http_routes = route_count,
                        tcp_ports = tcp_count,
                        udp_ports = udp_count,
                        "reconciled Pangolin dynamic configuration"
                    );
                }
                Err(e) => {
                    warn!(error = %e, "failed to compile reconciled Pangolin GatewayState; keeping previous snapshot");
                    worker_l4.reconcile(&last_l4_state);
                }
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

fn build_file_provider_config(
    cfg: &PangolinControllerConfig,
    file_bytes: Option<&[u8]>,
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

    if let Some(bytes) = file_bytes {
        let content = std::str::from_utf8(bytes)
            .map_err(|_| "static dynamic_config.yml is not valid UTF-8".to_string())?;
        let mut opts = serde_saphyr::Options::default();
        // Never embed surrounding YAML lines in parse errors (may contain CrowdSec keys or headers).
        opts.with_snippet = false;
        opts.strict_booleans = true;
        let file_cfg = serde_saphyr::from_str_with_options::<TraefikDynamicConfig>(content, opts)
            .map_err(|e| format!("invalid YAML in static dynamic_config.yml: {e}"))?;
        base.merge(file_cfg);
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
            && !uri
                .host()
                .is_some_and(crate::cluster::store::is_loopback_host)
        {
            warn!(
                endpoint = %crate::config::redact_url_userinfo(endpoint),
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

fn collect_crowdsec_key_files(
    file_cfg: &TraefikDynamicConfig,
    _http_cfg: &TraefikDynamicConfig,
) -> Vec<PathBuf> {
    // Only watch `crowdsecLapiKeyFile` paths from trusted local `@file` config — never from
    // remotely polled `@http` config (prevents remote arbitrary local file reads).
    let mut set = std::collections::BTreeSet::new();
    if let Some(http) = &file_cfg.http {
        for mw in http.middlewares.values() {
            if let Some(cs) = mw.plugin.as_ref().and_then(|p| p.crowdsec.as_ref()) {
                let p = cs.crowdsec_lapi_key_file.trim();
                if !p.is_empty() {
                    set.insert(PathBuf::from(p));
                }
            }
        }
    }
    set.into_iter().collect()
}
