use crate::config::{ConfigError, GatewayConfig};
use crate::k8s::client::{
    percent_encode_component, Availability, Decoded, KubeClient, WatchAction, WatchSink,
};
use crate::k8s::leader::{format_rfc3339_utc, run_leader_election};
use crate::k8s::limits::{content_hash, Admission, Admitted, Footprint, NamespaceBudget};
use crate::k8s::translator::{
    translate_snapshot, Issue, KubeSnapshot, SniCert, StatusPatch, TRANSITION_TIME_PLACEHOLDER,
};
use crate::k8s::types::{
    BackendTlsPolicy, ConfigMap, EndpointSlice, Gateway, GatewayClass, GrpcRoute, HttpRoute,
    Ingress, IngressClass, KubeObject, Namespace, ReferenceGrant, ResourceKey, Secret, Service,
};
use crate::k8s::{KubeControllerConfig, KubeMode};
use crate::metrics::Metrics;
use crate::proxy::l7::{GatewayState, HostTlsTable};
use crate::server::{run_server_thread_per_core, TlsAcceptorHolder};
use crate::tls::{
    build_tls_acceptor_with_resolver, ClientPolicies, DynamicSniCertResolver, PerHostTlsConfig,
    SniCertResolver,
};
use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::hash::{BuildHasher as _, RandomState};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::{watch, Notify};
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

/// Handles exposed for running or testing the embedded Kubernetes controller alongside Axle's data plane.
pub struct KubeControllerHandles {
    pub state_holder: Arc<ArcSwap<GatewayState>>,
    pub tls_holder: TlsAcceptorHolder,
    pub is_leader: Arc<AtomicBool>,
    pub reconciled: Arc<Notify>,
    leader_task: Option<tokio::task::JoinHandle<()>>,
}

/// RAII guard ensuring background watcher/leader/status tasks are always notified on exit,
/// even if `run_server_with_tls_holder` fails early (e.g. `AddrInUse`).
struct ShutdownOnDrop(watch::Sender<bool>);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// Start the Kubernetes control plane watchers + debounced reconciler + optional leader election
/// AND run Axle's live data-plane server until `shutdown` resolves.
pub async fn run_kube_controller(
    client: KubeClient,
    cfg: KubeControllerConfig,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let _stop_guard = ShutdownOnDrop(stop_tx.clone());
    let mut handles = spawn_kube_reconciler(client, cfg, stop_rx)?;

    let res = run_server_thread_per_core(
        Arc::clone(&handles.state_holder),
        Arc::clone(&handles.tls_holder),
        async move {
            shutdown.await;
            let _ = stop_tx.send(true);
        },
    )
    .await;

    // Signal stop BEFORE awaiting `leader_task` so an early server bind error (e.g. AddrInUse)
    // triggers immediate Lease release instead of stalling 3s waiting for `_stop_guard` drop.
    drop(_stop_guard);

    // Await best-effort Lease release so standbys can take over immediately without waiting 15s.
    if let Some(leader_task) = handles.leader_task.take() {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), leader_task).await;
    }

    res
}

/// Spawn Kubernetes API watchers, leader election, debounced hot-swap reconciler, and a dedicated
/// non-blocking status-patching worker returning live `ArcSwap<GatewayState>` + `TlsAcceptorHolder`.
pub fn spawn_kube_reconciler(
    client: KubeClient,
    cfg: KubeControllerConfig,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<KubeControllerHandles> {
    // Dedicated TLS mode when `--tls`, `--http-listen`, or `server.tls` is configured:
    // initialize with an empty SniCertResolver so the HTTPS port never speaks plaintext HTTP.
    let tls_mode = cfg.serves_tls();
    let empty_initial = translate_snapshot(&KubeSnapshot::default(), &cfg);
    let mut initial_state = GatewayState::from_config(&empty_initial.config)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    // Reflect the live dynamic TLS listener in `startup_tls_enabled` so subsequent reconciles
    // (`GatewayState::from_config_reloading`) preserve `--https-redirect` even when `server.tls` is `None`.
    initial_state.config.startup_tls_enabled = tls_mode;
    initial_state.separate_routes();
    // Gate `/__ready` (503) until initial core + primary resource LISTs have synced and reconciled
    initial_state.metrics.set_ready(false);
    initial_state.metrics.set_controller_kind("k8s");
    let state_holder = Arc::new(ArcSwap::from_pointee(initial_state));
    let initial_acceptor = if tls_mode {
        let resolver = Arc::new(SniCertResolver::empty());
        Some(build_tls_acceptor_with_resolver(
            resolver,
            cfg.server.tls.as_ref().and_then(|t| t.client_auth.as_ref()),
        )?)
    } else {
        None
    };
    let tls_holder: TlsAcceptorHolder = Arc::new(ArcSwap::from_pointee(initial_acceptor));

    let snapshot = Arc::new(RwLock::new(KubeSnapshot::default()));
    let changes = Arc::new(Changes::default());
    let reconciled = Arc::new(Notify::new());
    let is_leader = Arc::new(AtomicBool::new(!cfg.leader_election));
    let (leader_tx, leader_rx) = watch::channel(!cfg.leader_election);

    // Track initial LIST completion across required watchers before flipping `/__ready` to 200
    let required_syncs = Arc::new(AtomicUsize::new(3)); // services, endpointslices, secrets

    // Set once all of them are part of the served configuration. Before, a status would tell of missing
    // Gateways and Secrets, so this replica should not become the leader either.
    let (synced_tx, mut synced_rx) = watch::channel(false);

    // Optional Lease leader election (gates `.status` writes)
    let (leader_task, keep_leader_tx) = if cfg.leader_election {
        let le_client = client.clone();
        let le_ns = cfg.lease_namespace.clone();
        let le_name = cfg.lease_name.clone();
        let le_id = cfg.holder_identity.clone();
        let le_flag = Arc::clone(&is_leader);
        let mut le_shutdown = shutdown.clone();
        let handle = tokio::spawn(async move {
            let stopped = async {
                let _ = le_shutdown.wait_for(|stop| *stop).await;
            };
            tokio::select! {
                // Fails if the reconciler ended without it, so that only the end is left to wait for.
                Ok(_) = synced_rx.wait_for(|synced| *synced) => {}
                _ = stopped => return,
            }
            run_leader_election(
                le_client,
                le_ns,
                le_name,
                le_id,
                le_flag,
                leader_tx,
                le_shutdown,
            )
            .await;
        });
        (Some(handle), None)
    } else {
        // Keep sender owned by status worker until shutdown (no `std::mem::forget` leak).
        (None, Some(leader_tx))
    };

    let ns_prefix = match &cfg.namespace {
        Some(ns) => format!("/namespaces/{}", percent_encode_component(ns)),
        None => String::new(),
    };

    let watcher_ctx = WatcherCtx {
        budget: NamespaceBudget::new(cfg.max_namespace_bytes),
        client: client.clone(),
        initial_sync_counter: Some(Arc::clone(&required_syncs)),
        snapshot: Arc::clone(&snapshot),
        changes: Arc::clone(&changes),
        controller_name: cfg.controller_name.as_str().into(),
        metrics: Arc::clone(&state_holder.load().metrics),
        shutdown: shutdown.clone(),
    };

    // Core resources: Service, EndpointSlice, Secret
    spawn_typed_watcher::<Service, _>(
        &watcher_ctx,
        "services",
        vec![format!("/api/v1{ns_prefix}/services")],
        Availability::Required,
        |s| &mut s.services,
    );
    spawn_typed_watcher::<EndpointSlice, _>(
        &watcher_ctx,
        "endpointslices",
        vec![format!(
            "/apis/discovery.k8s.io/v1{ns_prefix}/endpointslices"
        )],
        Availability::Required,
        |s| &mut s.endpoint_slices,
    );
    spawn_typed_watcher::<Secret, _>(
        &watcher_ctx,
        "secrets",
        vec![format!(
            "/api/v1{ns_prefix}/secrets?fieldSelector=type%3Dkubernetes.io%2Ftls"
        )],
        Availability::Required,
        |s| &mut s.secrets,
    );

    // Ingress resources (`networking.k8s.io/v1`)
    if matches!(cfg.mode, KubeMode::Auto | KubeMode::Ingress) {
        required_syncs.fetch_add(2, Ordering::AcqRel);
        spawn_typed_watcher::<IngressClass, _>(
            &watcher_ctx,
            "ingressclasses",
            vec!["/apis/networking.k8s.io/v1/ingressclasses".to_string()],
            Availability::Required,
            |s| &mut s.ingress_classes,
        );
        spawn_typed_watcher::<Ingress, _>(
            &watcher_ctx,
            "ingresses",
            vec![format!("/apis/networking.k8s.io/v1{ns_prefix}/ingresses")],
            Availability::Required,
            |s| &mut s.ingresses,
        );
    }

    // Gateway API resources (`gateway.networking.k8s.io/v1` + `v1`/`v1beta1` ReferenceGrant)
    if matches!(cfg.mode, KubeMode::Auto | KubeMode::Gateway) {
        let optional = match cfg.mode {
            KubeMode::Auto => Availability::MayNotExist,
            _ => Availability::Required,
        };
        // Wait for initial LIST (or confirmed 404 for optional CRDs) across all Gateway API
        // resources including GRPCRoute and ReferenceGrant so cross-namespace refs are never
        // temporarily denied before ReferenceGrant finishes syncing.
        required_syncs.fetch_add(8, Ordering::AcqRel);
        spawn_typed_watcher::<GatewayClass, _>(
            &watcher_ctx,
            "gatewayclasses",
            vec!["/apis/gateway.networking.k8s.io/v1/gatewayclasses".to_string()],
            optional,
            |s| &mut s.gateway_classes,
        );
        spawn_typed_watcher::<Gateway, _>(
            &watcher_ctx,
            "gateways",
            vec![format!(
                "/apis/gateway.networking.k8s.io/v1{ns_prefix}/gateways"
            )],
            optional,
            |s| &mut s.gateways,
        );
        spawn_typed_watcher::<HttpRoute, _>(
            &watcher_ctx,
            "httproutes",
            vec![format!(
                "/apis/gateway.networking.k8s.io/v1{ns_prefix}/httproutes"
            )],
            optional,
            |s| &mut s.http_routes,
        );
        // Optional GRPCRoute CRD (`gateway.networking.k8s.io/v1`) with periodic 404 re-probing
        spawn_typed_watcher::<GrpcRoute, _>(
            &watcher_ctx,
            "grpcroutes",
            vec![format!(
                "/apis/gateway.networking.k8s.io/v1{ns_prefix}/grpcroutes"
            )],
            Availability::MayNotExist,
            |s| &mut s.grpc_routes,
        );
        // For listeners that select namespaces by their labels.
        let namespaces = match &cfg.namespace {
            Some(ns) => {
                let ns = percent_encode_component(ns);
                format!("/api/v1/namespaces?fieldSelector=metadata.name%3D{ns}")
            }
            None => "/api/v1/namespaces".to_string(),
        };
        spawn_typed_watcher::<Namespace, _>(
            &watcher_ctx,
            "namespaces",
            vec![namespaces],
            Availability::MayBeForbidden,
            |s| &mut s.namespaces,
        );
        // Certificate authorities, for clients of Gateways and for backends.
        spawn_typed_watcher::<ConfigMap, _>(
            &watcher_ctx,
            "configmaps",
            vec![format!("/api/v1{ns_prefix}/configmaps")],
            Availability::MayBeForbidden,
            |s| &mut s.config_maps,
        );
        // Without permission it cannot be told which backends need TLS, so this is not optional then.
        spawn_typed_watcher::<BackendTlsPolicy, _>(
            &watcher_ctx,
            "backendtlspolicies",
            vec![
                format!("/apis/gateway.networking.k8s.io/v1{ns_prefix}/backendtlspolicies"),
                format!("/apis/gateway.networking.k8s.io/v1alpha3{ns_prefix}/backendtlspolicies"),
            ],
            Availability::MayNotExist,
            |s| &mut s.backend_tls_policies,
        );
        // Support both Gateway API v1 and v1beta1 ReferenceGrant seamlessly
        spawn_typed_watcher::<ReferenceGrant, _>(
            &watcher_ctx,
            "referencegrants",
            vec![
                format!("/apis/gateway.networking.k8s.io/v1{ns_prefix}/referencegrants"),
                format!("/apis/gateway.networking.k8s.io/v1beta1{ns_prefix}/referencegrants"),
            ],
            Availability::MayNotExist,
            |s| &mut s.reference_grants,
        );
    }

    // Dedicated background status-patch worker (never blocks data-plane EndpointSlice / TLS hot-swaps!)
    let (status_tx, status_rx) = watch::channel::<Arc<Vec<StatusPatch>>>(Arc::new(Vec::new()));
    tokio::spawn(run_status_worker(
        client,
        status_rx,
        leader_rx,
        keep_leader_tx,
        shutdown.clone(),
    ));

    // Rate limiters keep an entry for each client.
    let limited_state = Arc::clone(&state_holder);
    let mut limiter_shutdown = shutdown.clone();
    tokio::spawn(async move {
        const INTERVAL: Duration = Duration::from_secs(10);
        loop {
            tokio::select! {
                _ = limiter_shutdown.changed() => return,
                _ = tokio::time::sleep(INTERVAL) => {}
            }
            let state = limited_state.load_full();
            let _ = tokio::task::spawn_blocking(move || state.clean_rate_limiters()).await;
        }
    });

    // Debounced data-plane reconciler task
    let rec_state = Arc::clone(&state_holder);
    let rec_tls = Arc::clone(&tls_holder);
    let rec_done = Arc::clone(&reconciled);
    let rec_syncs = Arc::clone(&required_syncs);
    let mut rec_shutdown = shutdown;

    tokio::spawn(async move {
        let mut last_cert_fingerprint: Vec<u8> = cert_fingerprint(&[]);
        let mut last_config_fingerprint: Option<Vec<u8>> = None;
        // Hostnames whose clients are verified have TLS configurations that outlive certificates.
        let certificates = Arc::new(ArcSwap::from_pointee(SniCertResolver::empty()));
        let mut client_policies = ClientPolicies::default();
        let mut host_tls: Option<Arc<PerHostTlsConfig>> = None;
        let mut marked_ready = false;
        let mut known_issues = HashSet::new();
        let hasher = RandomState::new();
        let mut pace = ReconcilePace::default();

        loop {
            // Debounce bursty K8s watch events (e.g. rolling Pod deployments), longer if reconciles
            // are expensive.
            let changed = tokio::select! {
                _ = rec_shutdown.changed() => return,
                changed = pace.wait(&changes, cfg.reconcile_debounce) => changed,
            };
            let started = Instant::now();
            // Before the snapshot is read, as a LIST that completes later is not part of it.
            let synced = rec_syncs.load(Ordering::Acquire) == 0;

            // Copying the snapshot, translating it and hashing the results take a while in large
            // clusters, so none of it runs on the control-plane thread.
            let snapshot = Arc::clone(&snapshot);
            let cfg_for_translate = cfg.clone();
            let (translated, cfg_fp, cert_fp) = match tokio::task::spawn_blocking(move || {
                let snapshot = snapshot.read().clone();
                let t = translate_snapshot(&snapshot, &cfg_for_translate);
                let cfg_fp = config_fingerprint(&t.config);
                let cert_fp = cert_fingerprint(&t.tls_certs);
                (t, cfg_fp, cert_fp)
            })
            .await
            {
                Ok(result) => result,
                Err(err) => {
                    rec_state
                        .load()
                        .metrics
                        .record_controller_reconcile("k8s", false);
                    error!(error = %err, "k8s reconciler translate task panicked");
                    continue;
                }
            };

            // Before, objects that were not read yet would be reported as missing.
            if synced {
                log_new_issues(&mut known_issues, &hasher, translated.issues);
            }

            // 1. Update SNI TLS acceptor atomically when certificates changed (offloaded from async worker)
            let mut tls_ok = true;
            if tls_mode && cert_fp != last_cert_fingerprint {
                let tls_certs = translated.tls_certs;
                let client_auth_cfg = cfg.server.tls.as_ref().and_then(|t| t.client_auth.clone());
                let certificates = Arc::clone(&certificates);
                let build_res = tokio::task::spawn_blocking(move || {
                    let resolver = if tls_certs.is_empty() {
                        SniCertResolver::empty()
                    } else {
                        let entries: Vec<_> = tls_certs
                            .iter()
                            .map(|c| (c.hosts.as_slice(), c.default, Arc::clone(&c.cert.key)))
                            .collect();
                        SniCertResolver::from_certified_keys(&entries)?
                    };
                    let resolver = Arc::new(resolver);
                    let acceptor = build_tls_acceptor_with_resolver(
                        Arc::clone(&resolver),
                        client_auth_cfg.as_ref(),
                    )?;
                    certificates.store(resolver);
                    Ok::<_, std::io::Error>(acceptor)
                })
                .await;
                match build_res {
                    Ok(Ok(acceptor)) => {
                        rec_tls.store(Arc::new(Some(acceptor)));
                        last_cert_fingerprint = cert_fp;
                        info!("k8s reconciler updated SNI TLS certificates");
                    }
                    Ok(Err(err)) => {
                        tls_ok = false;
                        error!(
                            error = %err,
                            "k8s reconciler failed to build TLS acceptor; keeping previous certs"
                        );
                    }
                    Err(err) => {
                        tls_ok = false;
                        error!(
                            error = %err,
                            "k8s reconciler TLS builder task panicked; keeping previous certs"
                        );
                    }
                }
            }

            // 2. Compile and atomically swap GatewayState ONLY when translated config changed
            let mut compile_ok = true;
            let new_policies = translated.client_policies;
            let has_new_policies = new_policies != client_policies;
            let should_compile = match (&last_config_fingerprint, &cfg_fp) {
                (Some(prev), Some(curr)) => prev != curr || has_new_policies,
                _ => true,
            };
            if should_compile {
                let current = rec_state.load_full();
                let new_cfg = translated.config;
                let known_host_tls = host_tls.clone().filter(|_| !has_new_policies);
                let resolver = DynamicSniCertResolver(Arc::clone(&certificates));
                let policies = new_policies.clone();
                let compile_res = tokio::task::spawn_blocking(move || {
                    let host_tls = match known_host_tls {
                        None if !policies.is_empty() => {
                            let built =
                                PerHostTlsConfig::for_patterns(Arc::new(resolver), &policies);
                            let failed = |e: std::io::Error| ConfigError::Compile(e.to_string());
                            Some(Arc::new(built.map_err(failed)?))
                        }
                        known => known,
                    };
                    let mut state = GatewayState::from_config_reloading(&new_cfg, &current)?;
                    state.per_host_tls = host_tls.clone().map(HostTlsTable::Own);
                    state.separate_routes();
                    Ok::<_, ConfigError>((state, host_tls))
                })
                .await;
                match compile_res {
                    Ok(Ok((new_state, new_host_tls))) => {
                        if has_new_policies {
                            // First, as handshakes of the new state must find its policies.
                            let connections = Arc::clone(&new_state.client_connections);
                            let policies = new_host_tls.clone();
                            connections.set_policies(move |name| match &policies {
                                Some(policies) => policies.client_auth_policy(name),
                                None => Default::default(),
                            });
                            client_policies = new_policies;
                        }
                        host_tls = new_host_tls;
                        let ep_count = new_state.config.endpoints.len();
                        let has_default = new_state.config.default_backend.is_some();
                        rec_state.store(Arc::new(new_state));
                        last_config_fingerprint = cfg_fp;
                        debug!(
                            endpoints = ep_count,
                            default_backend = has_default,
                            "k8s reconciler swapped live GatewayState"
                        );
                    }
                    Ok(Err(err)) => {
                        compile_ok = false;
                        error!(
                            error = %err,
                            "k8s reconciler failed to compile GatewayState; keeping previous routing table"
                        );
                    }
                    Err(err) => {
                        compile_ok = false;
                        error!(
                            error = %err,
                            "k8s reconciler GatewayState compile task panicked; keeping previous routing table"
                        );
                    }
                }
            }

            rec_state
                .load()
                .metrics
                .record_controller_reconcile("k8s", compile_ok && tls_ok);

            // Mark `/__ready` healthy only once initial LISTs completed, TLS built cleanly, and config compiled.
            let is_applied = compile_ok && tls_ok && synced;
            if !marked_ready && is_applied {
                marked_ready = true;
                let _ = synced_tx.send(true);
                rec_state.load().metrics.set_ready(true);
                info!("k8s initial resource sync complete; /__ready is now healthy");
            }

            // 3. Publish latest status patches non-blockingly only when patches actually changed,
            // so unrelated EndpointSlice/Secret churn does not reset status worker retry backoff. They
            // describe what is served, so not before that is so.
            status_tx.send_if_modified(|cur| {
                if is_applied && **cur != translated.status_patches {
                    *cur = Arc::new(translated.status_patches);
                    true
                } else {
                    false
                }
            });
            pace.finished(started, changed);
            rec_done.notify_waiters();
        }
    });

    Ok(KubeControllerHandles {
        state_holder,
        tls_holder,
        is_leader,
        reconciled,
        leader_task,
    })
}

async fn run_status_worker(
    client: KubeClient,
    mut status_rx: watch::Receiver<Arc<Vec<StatusPatch>>>,
    mut leader_rx: watch::Receiver<bool>,
    _keep_leader_tx: Option<watch::Sender<bool>>,
    mut shutdown: watch::Receiver<bool>,
) {
    // Hashes of what was written, by path, as there can be megabytes of it.
    let mut last_status_cache: HashMap<String, u64> = HashMap::new();
    let mut transition_times: HashMap<String, TransitionTimes> = HashMap::new();
    let hasher = RandomState::new();
    let mut was_leader = *leader_rx.borrow_and_update();
    let mut retry_after: Option<tokio::time::Instant> = None;
    let mut retry_backoff = std::time::Duration::from_secs(2);
    const MAX_STATUS_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_secs(60);

    loop {
        let retry_sleep = async {
            match retry_after {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        };
        let mut leader_event = false;
        tokio::select! {
            _ = shutdown.changed() => return,
            res = status_rx.changed() => {
                if res.is_err() {
                    return;
                }
                retry_backoff = std::time::Duration::from_secs(2);
            }
            res = leader_rx.changed() => {
                if res.is_err() {
                    return;
                }
                leader_event = true;
            }
            _ = retry_sleep => {}
        }

        let leader_changed = match leader_rx.has_changed() {
            Ok(changed) => leader_event || changed,
            Err(_) => return,
        };
        let is_leader = *leader_rx.borrow_and_update();
        if !is_leader {
            if was_leader {
                last_status_cache.clear();
            }
            was_leader = false;
            retry_after = None;
            retry_backoff = std::time::Duration::from_secs(2);
            continue;
        }
        if !was_leader || leader_changed {
            // Freshly acquired leadership (or observed a `true -> false -> true` flap):
            // clear cache so all statuses are re-synchronized cleanly.
            last_status_cache.clear();
            was_leader = true;
            retry_backoff = std::time::Duration::from_secs(2);
        }

        let patches = Arc::clone(&*status_rx.borrow_and_update());
        let active_paths: HashSet<&str> = patches.iter().map(|p| p.status_path.as_str()).collect();
        last_status_cache.retain(|k, _| active_paths.contains(k.as_str()));
        transition_times.retain(|p, _| active_paths.contains(p.as_str()));

        let mut any_failed = false;
        let mut lost_leadership = false;
        for patch in patches.iter() {
            if *shutdown.borrow() {
                return;
            }
            let leader_changed = match leader_rx.has_changed() {
                Ok(changed) => changed,
                Err(_) => return,
            };
            if !*leader_rx.borrow_and_update() {
                lost_leadership = true;
                break;
            }
            if leader_changed {
                last_status_cache.clear();
                retry_backoff = std::time::Duration::from_secs(2);
                any_failed = true;
                break;
            }
            let hash = hasher.hash_one(&patch.body);
            if last_status_cache.get(&patch.status_path) == Some(&hash) {
                continue;
            }
            // Only after comparing, as the times change with nothing but the conditions.
            let mut body = serde_json::from_str(&patch.body).unwrap_or_default();
            let times = transition_times.entry(patch.status_path.clone());
            stamp_transition_times(&mut body, times.or_default(), &hasher);
            let patch_res = tokio::select! {
                _ = shutdown.changed() => return,
                res = leader_rx.changed() => {
                    if res.is_err() {
                        return;
                    }
                    if !*leader_rx.borrow_and_update() {
                        lost_leadership = true;
                    } else {
                        // Observed a `true -> false -> true` leadership flap while `patch_status`
                        // was in flight: clear cached statuses so another leader's writes are reconciled.
                        last_status_cache.clear();
                        retry_backoff = std::time::Duration::from_secs(2);
                        any_failed = true;
                    }
                    break;
                }
                res = client.patch_status(&patch.status_path, &body) => res,
            };
            match patch_res {
                Ok(()) => {
                    last_status_cache.insert(patch.status_path.clone(), hash);
                }
                Err(crate::k8s::client::KubeError::Api { status, message })
                    if status == http::StatusCode::NOT_FOUND
                        || status == http::StatusCode::UNPROCESSABLE_ENTITY =>
                {
                    // Permanent error for the current resource/payload: cache body so we wait
                    // for the next reconcile instead of hammering the API server.
                    last_status_cache.insert(patch.status_path.clone(), hash);
                    warn!(
                        path = %patch.status_path,
                        status = status.as_u16(),
                        message = %message,
                        "permanent error patching Kubernetes resource status; skipping retry until next reconcile"
                    );
                }
                Err(err) => {
                    any_failed = true;
                    warn!(
                        path = %patch.status_path,
                        error = %err,
                        backoff_secs = retry_backoff.as_secs(),
                        "failed to patch Kubernetes resource status; will retry with backoff"
                    );
                }
            }
        }
        if lost_leadership {
            last_status_cache.clear();
            was_leader = false;
            retry_after = None;
            retry_backoff = std::time::Duration::from_secs(2);
        } else if any_failed {
            retry_after = Some(Instant::now() + retry_backoff);
            retry_backoff = (retry_backoff * 2).min(MAX_STATUS_RETRY_BACKOFF);
        } else {
            retry_after = None;
            retry_backoff = std::time::Duration::from_secs(2);
        }
    }
}

/// Since when the conditions of one object have their status, by the hash of what they are about.
type TransitionTimes = HashMap<u64, (ConditionStatus, SystemTime)>;

#[derive(Clone, Copy, PartialEq)]
enum ConditionStatus {
    True,
    False,
    Unknown,
}

fn stamp_transition_times(
    val: &mut serde_json::Value,
    cache: &mut TransitionTimes,
    hasher: &RandomState,
) {
    stamp_transition_times_inner("", val, cache, hasher);
}

fn stamp_transition_times_inner(
    scope: &str,
    val: &mut serde_json::Value,
    cache: &mut TransitionTimes,
    hasher: &RandomState,
) {
    match val {
        serde_json::Value::Object(map) => {
            if let (Some(cond_type), Some(cond_status), Some(lt)) = (
                map.get("type").and_then(|v| v.as_str()),
                map.get("status").and_then(|v| v.as_str()),
                map.get("lastTransitionTime").and_then(|v| v.as_str()),
            ) {
                if lt == TRANSITION_TIME_PLACEHOLDER {
                    let status = match cond_status {
                        "True" => ConditionStatus::True,
                        "False" => ConditionStatus::False,
                        _ => ConditionStatus::Unknown,
                    };
                    let entry = cache.entry(hasher.hash_one((scope, cond_type)));
                    let last = entry.or_insert_with(|| (status, SystemTime::now()));
                    if last.0 != status {
                        *last = (status, SystemTime::now());
                    }
                    map.insert(
                        "lastTransitionTime".to_string(),
                        serde_json::Value::String(format_rfc3339_utc(last.1)),
                    );
                    return;
                }
            }
            let sub_name = map.get("name").and_then(|v| v.as_str()).map(str::to_string);
            for (k, v) in map.iter_mut() {
                let next_scope = match &sub_name {
                    Some(n) => format!("{scope}/{n}/{k}"),
                    None => format!("{scope}/{k}"),
                };
                stamp_transition_times_inner(&next_scope, v, cache, hasher);
            }
        }
        serde_json::Value::Array(arr) => {
            for (idx, item) in arr.iter_mut().enumerate() {
                // Derive stable scope keys from object identity (listener `name` or route `parentRef`
                // + `controllerName`) so reordering/inserting sibling entries does not reset `lastTransitionTime`.
                let elem_id = item
                    .as_object()
                    .and_then(|obj| {
                        if let Some(name) = obj.get("name").and_then(|v| v.as_str()) {
                            return Some(format!("name={name}"));
                        }
                        let parent = obj.get("parentRef").or_else(|| obj.get("ancestorRef"));
                        if let Some(pref) = parent.and_then(|v| v.as_object()) {
                            let ns = pref.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
                            let name = pref.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            let sec = pref
                                .get("sectionName")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let port = pref
                                .get("port")
                                .and_then(|v| v.as_u64())
                                .map(|p| p.to_string())
                                .unwrap_or_default();
                            let ctrl = obj
                                .get("controllerName")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            return Some(format!("parent={ns}/{name}/{sec}:{port}@{ctrl}"));
                        }
                        None
                    })
                    .unwrap_or_else(|| idx.to_string());
                let next_scope = format!("{scope}[{elem_id}]");
                stamp_transition_times_inner(&next_scope, item, cache, hasher);
            }
        }
        _ => {}
    }
}

/// Namespaces with changes that no reconcile has seen yet. That of cluster-scoped objects is empty, and
/// also stands for a new LIST.
#[derive(Default)]
struct Changes {
    pending: Mutex<PendingChanges>,
    notify: Notify,
}

#[derive(Default)]
struct PendingChanges {
    namespaces: HashSet<String>,
    since: Option<Instant>,
}

impl Changes {
    fn add(&self, namespace: &str) {
        let mut pending = self.pending.lock();
        pending.since.get_or_insert_with(Instant::now);
        if pending.namespaces.contains(namespace) {
            return;
        }
        pending.namespaces.insert(namespace.to_string());
        drop(pending);
        self.notify.notify_one();
    }
}

/// Keeps a namespace that changes its objects without pause from occupying the CPU with reconciles.
/// Its changes have to wait longer each time, but not those of others.
struct ReconcilePace {
    max_pause: Duration,
    quiet_time: Duration,
    paused: HashMap<String, Paused>,
    not_before: Instant,
}

struct Paused {
    until: Instant,
    pause: Duration,
}

impl Default for ReconcilePace {
    fn default() -> Self {
        Self {
            max_pause: Duration::from_secs(5),
            quiet_time: Duration::from_secs(10),
            paused: HashMap::new(),
            not_before: Instant::now(),
        }
    }
}

impl ReconcilePace {
    /// Reconciles for one namespace take at most one part in this many of the time.
    const PAUSE_FACTOR: u32 = 4;
    /// The longest pause for a namespace that did not cause the last reconciles. It doubles with each one
    /// that has changes of this namespace, so that a rollout is not taken for a busy namespace at once.
    const FIRST_PAUSE: Duration = Duration::from_millis(250);

    /// Wait until there are changes, and it is time to reconcile them. Returns their namespaces.
    async fn wait(&mut self, changes: &Changes, debounce: Duration) -> HashSet<String> {
        loop {
            let start = {
                let mut pending = changes.pending.lock();
                let start = self.start(&pending, debounce);
                if start.is_some_and(|start| start <= Instant::now()) {
                    return std::mem::take(&mut *pending).namespaces;
                }
                start
            };
            let start = async {
                match start {
                    Some(start) => tokio::time::sleep_until(start).await,
                    None => std::future::pending().await,
                }
            };
            // Another namespace may be allowed to start earlier.
            tokio::select! {
                _ = start => {}
                _ = changes.notify.notified() => {}
            }
        }
    }

    fn start(&self, pending: &PendingChanges, debounce: Duration) -> Option<Instant> {
        let since = pending.since?;
        let namespaces = pending.namespaces.iter();
        let allowed = namespaces.map(|ns| self.paused.get(ns).map_or(since, |paused| paused.until));
        Some(allowed.min()?.max(since + debounce).max(self.not_before))
    }

    fn finished(&mut self, started: Instant, namespaces: HashSet<String>) {
        let now = Instant::now();
        let longest = ((now - started) * Self::PAUSE_FACTOR).min(self.max_pause);
        self.not_before = now + longest.min(Self::FIRST_PAUSE);
        let quiet_time = self.quiet_time;
        self.paused
            .retain(|_, paused| now < paused.until + quiet_time);
        // Nobody but the operator changes cluster-scoped objects.
        for namespace in namespaces.into_iter().filter(|ns| !ns.is_empty()) {
            let last = self.paused.get(&namespace);
            let doubled = last.map_or(Duration::ZERO, |paused| paused.pause * 2);
            let pause = doubled.max(Self::FIRST_PAUSE).min(longest);
            let until = now + pause;
            self.paused.insert(namespace, Paused { until, pause });
        }
    }
}

struct WatcherCtx {
    budget: Arc<NamespaceBudget>,
    client: KubeClient,
    initial_sync_counter: Option<Arc<AtomicUsize>>,
    snapshot: Arc<RwLock<KubeSnapshot>>,
    changes: Arc<Changes>,
    controller_name: Arc<str>,
    metrics: Arc<Metrics>,
    shutdown: watch::Receiver<bool>,
}

fn spawn_typed_watcher<T, FMap>(
    ctx: &WatcherCtx,
    label: &'static str,
    paths: Vec<String>,
    availability: Availability,
    map_selector: FMap,
) where
    T: KubeObject,
    FMap: Fn(&mut KubeSnapshot) -> &mut BTreeMap<ResourceKey, Arc<T>> + Send + 'static,
{
    let client = ctx.client.clone();
    let shutdown = ctx.shutdown.clone();
    let sink = SnapshotSink::new(ctx, label, map_selector);
    // Until it was read for the first time.
    ctx.metrics.set_controller_resource_failing(label, true);
    tokio::spawn(async move {
        client
            .watch_loop::<T, _>(label, paths, availability, sink, shutdown)
            .await;
    });
}

/// Writes one kind of object into the snapshot, as far as the budget of each namespace allows.
struct SnapshotSink<T, F> {
    kind: &'static str,
    snapshot: Arc<RwLock<KubeSnapshot>>,
    changes: Arc<Changes>,
    controller_name: Arc<str>,
    metrics: Arc<Metrics>,
    /// Taken by the first complete LIST.
    initial_sync_counter: Option<Arc<AtomicUsize>>,
    select: F,
    admission: Admission,
    pending: Option<(BTreeMap<ResourceKey, Arc<T>>, Admission)>,
    warned_namespaces: HashSet<String>,
}

impl<T, F> SnapshotSink<T, F>
where
    T: KubeObject,
    F: Fn(&mut KubeSnapshot) -> &mut BTreeMap<ResourceKey, Arc<T>>,
{
    fn new(ctx: &WatcherCtx, kind: &'static str, select: F) -> Self {
        Self {
            kind,
            snapshot: Arc::clone(&ctx.snapshot),
            changes: Arc::clone(&ctx.changes),
            controller_name: Arc::clone(&ctx.controller_name),
            metrics: Arc::clone(&ctx.metrics),
            initial_sync_counter: ctx.initial_sync_counter.clone(),
            select,
            admission: Admission::new(kind, Arc::clone(&ctx.budget)),
            pending: None,
            warned_namespaces: HashSet::new(),
        }
    }

    /// Whether it is not known what all objects of a namespace protect.
    fn is_incomplete(&self, namespace: &str) -> bool {
        T::PROTECTS
            && match T::PROTECTS_WHEN_CLEARED {
                true => self.admission.has_unkept_in(namespace),
                false => self.admission.has_refused_in(namespace),
            }
    }

    /// Tell once that a namespace has objects that do not fit, as long as this lasts.
    fn warn_refused(&mut self, namespace: &str) {
        const MAX_NAMED: usize = 10;
        let names: Vec<&str> = self
            .admission
            .refused_in(namespace)
            .take(MAX_NAMED)
            .collect();
        if names.is_empty() {
            self.warned_namespaces.remove(namespace);
        } else if !self.warned_namespaces.contains(namespace) {
            warn!(
                namespace,
                kind = self.kind,
                first = names.join(", "),
                "namespace exceeds --max-namespace-bytes; ignoring its objects that do not fit"
            );
            self.warned_namespaces.insert(namespace.to_string());
        }
    }
}

/// Leave the writes of this controller to the status out of the hash that recognizes changes. Returns
/// whether there were any.
fn ignore_own_status<T: KubeObject>(decoded: &mut Decoded<T>, controller_name: &str) -> bool {
    let has_own = decoded.item.take_own_status(controller_name);
    if has_own {
        decoded.footprint = Footprint::of(&decoded.item, content_hash(&decoded.item));
        decoded.item.mark_own_status(controller_name);
    }
    has_own
}

/// What is left of an object that does not fit, unless there is too much of it.
fn stub<T: KubeObject>(admission: &mut Admission, key: &ResourceKey, mut item: T) -> Option<T> {
    item.empty(REFUSED);
    let bytes = Footprint::of(&item, 0).bytes;
    admission.keep_stub(key, bytes).then_some(item)
}

const REFUSED: &str = "does not fit into --max-namespace-bytes of its namespace";

impl<T, F> WatchSink<T> for SnapshotSink<T, F>
where
    T: KubeObject,
    F: Fn(&mut KubeSnapshot) -> &mut BTreeMap<ResourceKey, Arc<T>> + Send,
{
    fn start_list(&mut self) {
        self.pending = Some((BTreeMap::new(), self.admission.restarted()));
    }

    fn page(&mut self, items: Vec<Decoded<T>>) {
        let Some((objects, admission)) = &mut self.pending else {
            return;
        };
        for mut decoded in items {
            if !decoded.item.is_needed() {
                continue;
            }
            ignore_own_status(&mut decoded, &self.controller_name);
            let key = ResourceKey::from_meta(decoded.item.meta());
            let item = match admission.admit_listed(&key, decoded.footprint) {
                true => Some(decoded.item),
                false => stub(admission, &key, decoded.item),
            };
            if let Some(item) = item {
                objects.insert(key, Arc::new(item));
            }
        }
    }

    fn finish_list(&mut self) {
        let Some((mut objects, mut admission)) = self.pending.take() else {
            return;
        };
        for key in admission.commit_list(&self.admission) {
            let item = objects.remove(&key).and_then(Arc::into_inner);
            if let Some(item) = item.and_then(|item| stub(&mut admission, &key, item)) {
                objects.insert(key, Arc::new(item));
            }
        }
        self.admission = admission;
        let refused: BTreeSet<String> = self
            .admission
            .refused_namespaces()
            .map(str::to_string)
            .collect();
        let previous = {
            let mut snapshot = self.snapshot.write();
            if T::PROTECTS {
                let namespaces = refused.iter().filter(|ns| self.is_incomplete(ns));
                let namespaces = namespaces.cloned().collect();
                snapshot.incomplete.insert(self.kind, namespaces);
            }
            std::mem::replace((self.select)(&mut snapshot), objects)
        };
        tokio::task::spawn_blocking(move || drop(previous));
        self.warned_namespaces
            .retain(|namespace| refused.contains(namespace));
        for namespace in &refused {
            self.warn_refused(namespace);
        }
        if let Some(counter) = self.initial_sync_counter.take() {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
        self.changes.add("");
    }

    fn event(&mut self, action: WatchAction<T>) {
        let action = match action {
            WatchAction::Apply(decoded) if !decoded.item.is_needed() => {
                WatchAction::Remove(ResourceKey::from_meta(decoded.item.meta()))
            }
            action => action,
        };
        let (key, item) = match action {
            WatchAction::Apply(mut decoded) => {
                let has_own_status = ignore_own_status(&mut decoded, &self.controller_name);
                let key = ResourceKey::from_meta(decoded.item.meta());
                match self.admission.admit_live(&key, decoded.footprint) {
                    Admitted::Unchanged => {
                        // Only to know later that there is a status to clean up.
                        if has_own_status {
                            let mut snapshot = self.snapshot.write();
                            (self.select)(&mut snapshot).insert(key, Arc::new(decoded.item));
                        }
                        return;
                    }
                    Admitted::Yes => (key, Some(Arc::new(decoded.item))),
                    Admitted::No => {
                        let item = stub(&mut self.admission, &key, decoded.item);
                        (key, item.map(Arc::new))
                    }
                }
            }
            WatchAction::Remove(key) => {
                self.admission.remove_live(&key);
                (key, None)
            }
        };
        /// Whether an object is used, and `None` if there is none.
        fn is_used<T: KubeObject>(item: Option<&Arc<T>>) -> Option<bool> {
            item.map(|item| item.meta().over_limit != Some(REFUSED))
        }
        let now = is_used(item.as_ref());
        let namespace = key.namespace.clone();
        let mut was_incomplete = None;
        let is_incomplete = self.is_incomplete(&namespace);
        let before = {
            let mut snapshot = self.snapshot.write();
            if T::PROTECTS {
                let incomplete = snapshot.incomplete.entry(self.kind).or_default();
                was_incomplete = Some(match is_incomplete {
                    true => !incomplete.insert(namespace.clone()),
                    false => incomplete.remove(&namespace),
                });
            }
            let objects = (self.select)(&mut snapshot);
            match item {
                Some(item) => objects.insert(key, item),
                None => objects.remove(&key),
            }
        };
        self.warn_refused(&namespace);
        let changed_others = was_incomplete.is_some_and(|was| was != is_incomplete);
        if now == Some(true) || now != is_used(before.as_ref()) || changed_others {
            self.changes.add(&namespace);
        }
    }

    fn set_failing(&mut self, is_failing: bool) {
        let metrics = &self.metrics;
        metrics.set_controller_resource_failing(self.kind, is_failing);
    }

    fn wants_relist(&self) -> bool {
        self.admission.has_room_for_refused()
    }

    fn set_readable(&mut self, is_readable: bool) {
        let mut snapshot = self.snapshot.write();
        match is_readable {
            true => snapshot.unreadable.remove(self.kind),
            false => snapshot.unreadable.insert(self.kind),
        };
        drop(snapshot);
        self.changes.add("");
    }
}

/// Warn about what the last reconcile left out, once for each problem as long as it lasts. Returns how
/// many are new.
fn log_new_issues(
    known: &mut HashSet<u64>,
    hasher: &RandomState,
    current: BTreeSet<Issue>,
) -> usize {
    const MAX_LOGGED: usize = 100;
    let is_new = |issue: &&Issue| !known.contains(&hasher.hash_one(issue));
    let new: Vec<&Issue> = current.iter().filter(is_new).collect();
    for issue in new.iter().take(MAX_LOGGED) {
        warn!(object = %issue.object, reason = %issue.reason, "Kubernetes object is not fully used");
    }
    if new.len() > MAX_LOGGED {
        let more = new.len() - MAX_LOGGED;
        warn!(more, "further Kubernetes objects are not fully used");
    }
    let new = new.len();
    // Only hashes, as there can be megabytes of reasons.
    *known = current.iter().map(|issue| hasher.hash_one(issue)).collect();
    new
}

pub(crate) fn config_fingerprint(cfg: &GatewayConfig) -> Option<Vec<u8>> {
    use sha2::{Digest, Sha256};
    // Convert via `serde_json::Value` (BTreeMap keys) so HashMap fields serialize deterministically,
    // but one endpoint at a time, as the JSON of all of them is much larger than the config.
    let mut hasher = Sha256::new();
    let GatewayConfig {
        version,
        name,
        server,
        logging,
        metrics,
        tracing,
        cluster,
        cors,
        rate_limit,
        auth,
        input_headers,
        input_query_strings,
        request_headers,
        remove_request_headers,
        response_headers,
        set_response_headers,
        remove_response_headers,
        default_backend,
        endpoints,
        l4,
        default_endpoint,
        host_scopes,
    } = cfg;
    let global = serde_json::json!([
        version,
        name,
        server,
        logging,
        metrics,
        tracing,
        cluster,
        cors,
        rate_limit,
        auth,
        input_headers,
        input_query_strings,
        request_headers,
        remove_request_headers,
        response_headers,
        set_response_headers,
        remove_response_headers,
        default_backend,
        l4,
    ]);
    let global = serde_json::to_vec(&global).ok()?;
    let has_default_endpoint = default_endpoint.is_some();
    let endpoints = || endpoints.iter().chain(default_endpoint.as_deref());
    let not_serialized = format!("{has_default_endpoint} {host_scopes:?}");
    for part in [&global[..], not_serialized.as_bytes()] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    for endpoint in endpoints() {
        let bytes = serde_json::to_vec(&serde_json::to_value(endpoint).ok()?).ok()?;
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
    }
    // Explicitly hash `#[serde(skip)]` fields populated by `k8s/translator.rs` so Gateway API
    // `RequestHeaderModifier.add`, `ResponseHeaderModifier.add`, `URLRewrite.ReplacePrefixMatch`, and
    // the CA certificates of backends always trigger live hot-reload.
    let update_str = |h: &mut Sha256, s: &str| {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    };
    let update_json = |h: &mut Sha256, bytes: &[u8]| {
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    };
    let update_skipped = |h: &mut Sha256, backend: &crate::config::BackendConfig| {
        match &backend.replace_prefix {
            Some((from, to)) => {
                h.update([1u8]);
                update_str(h, from);
                update_str(h, to);
            }
            None => h.update([0u8]),
        }
        match backend.tls.as_ref().and_then(|tls| tls.roots.as_ref()) {
            Some(roots) => {
                h.update([1u8]);
                h.update(roots.digest());
            }
            None => h.update([0u8]),
        }
    };
    let update_backends = |h: &mut Sha256, backends: &[crate::config::BackendConfig]| {
        h.update((backends.len() as u64).to_be_bytes());
        for b in backends {
            update_skipped(h, b);
        }
    };
    hasher.update((endpoints().count() as u64).to_be_bytes());
    let mut shared_digests = HashMap::new();
    let mut split_digests = HashMap::new();
    for ep in endpoints() {
        if let Some(shared) = &ep.shared {
            let digest = shared_digests.entry(Arc::as_ptr(shared));
            hasher.update(digest.or_insert_with(|| shared.digest()));
        }
        if let Some(split) = &ep.split {
            let digest = split_digests.entry(Arc::as_ptr(split));
            hasher.update(digest.or_insert_with(|| split.digest()));
        }
        update_backends(&mut hasher, &ep.backends);
        // `fallback_backends` and `extra_mirrors` are `#[serde(skip)]` on `EndpointConfig`, so
        // hash both their full serialized contents and their `replace_prefix` fields.
        let fb_val = serde_json::to_value(&ep.fallback_backends).ok()?;
        let fb_bytes = serde_json::to_vec(&fb_val).ok()?;
        update_json(&mut hasher, &fb_bytes);
        update_backends(&mut hasher, &ep.fallback_backends);
        match &ep.mirror {
            Some(m) => {
                hasher.update([1u8]);
                update_skipped(&mut hasher, &m.backend);
            }
            None => hasher.update([0u8]),
        }
        let em_val = serde_json::to_value(&ep.extra_mirrors).ok()?;
        let em_bytes = serde_json::to_vec(&em_val).ok()?;
        update_json(&mut hasher, &em_bytes);
        hasher.update((ep.extra_mirrors.len() as u64).to_be_bytes());
        for m in &ep.extra_mirrors {
            update_skipped(&mut hasher, &m.backend);
        }
    }
    if let Some(def) = &cfg.default_backend {
        hasher.update([1u8]);
        update_backends(&mut hasher, std::slice::from_ref(def));
    } else {
        hasher.update([0u8]);
    }
    Some(hasher.finalize().to_vec())
}

fn cert_fingerprint(certs: &[SniCert]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for c in certs {
        hasher.update((c.hosts.len() as u64).to_be_bytes());
        for h in &c.hosts {
            hasher.update(h.as_bytes());
            hasher.update([0u8]);
        }
        hasher.update([u8::from(c.default)]);
        hasher.update(c.cert.fingerprint);
    }
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s::types::Ingress;

    #[test]
    fn config_fingerprint_is_deterministic_across_hashmap_insertion_orders() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/api"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9000"]
"#;
        let mut cfg_a = GatewayConfig::from_yaml_str(yaml).unwrap();
        let mut cfg_b = GatewayConfig::from_yaml_str(yaml).unwrap();
        for i in 0..16 {
            cfg_a.endpoints[0]
                .request_headers
                .insert(format!("X-Req-{i:02}"), format!("val-{i}"));
            cfg_a.endpoints[0]
                .response_headers
                .insert(format!("X-Resp-{i:02}"), format!("val-{i}"));
        }
        for i in (0..16).rev() {
            cfg_b.endpoints[0]
                .request_headers
                .insert(format!("X-Req-{i:02}"), format!("val-{i}"));
            cfg_b.endpoints[0]
                .response_headers
                .insert(format!("X-Resp-{i:02}"), format!("val-{i}"));
        }
        let fp_a = config_fingerprint(&cfg_a).expect("fingerprint A");
        let fp_b = config_fingerprint(&cfg_b).expect("fingerprint B");
        assert_eq!(fp_a, fp_b);
    }

    #[test]
    fn stamp_transition_times_distinguishes_parent_ref_ports() {
        let mut cache = HashMap::new();
        let mut body = serde_json::json!({
            "status": {
                "parents": [
                    {
                        "parentRef": { "namespace": "default", "name": "gw", "port": 80 },
                        "controllerName": "axle.dev/gateway-controller",
                        "conditions": [
                            { "type": "Accepted", "status": "True", "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER }
                        ]
                    },
                    {
                        "parentRef": { "namespace": "default", "name": "gw", "port": 443 },
                        "controllerName": "axle.dev/gateway-controller",
                        "conditions": [
                            { "type": "Accepted", "status": "False", "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER }
                        ]
                    }
                ]
            }
        });
        stamp_transition_times(&mut body, &mut cache, &RandomState::new());
        assert_eq!(
            cache.len(),
            2,
            "distinct parentRef ports must not collide in transition_times cache"
        );
    }

    #[test]
    fn config_fingerprint_detects_serde_skip_fields() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/api"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        let base = GatewayConfig::from_yaml_str(yaml).expect("valid yaml");
        let base_fp = config_fingerprint(&base).expect("base fp");

        let mut with_req_add = base.clone();
        with_req_add.endpoints[0].shared = Some(Arc::new(crate::config::SharedSettings {
            add_request_headers: vec![("X-Added".into(), "v1".into())],
            ..Default::default()
        }));
        assert_ne!(
            config_fingerprint(&with_req_add).expect("req add fp"),
            base_fp,
            "added request headers must affect config_fingerprint"
        );

        let mut with_resp_add = base.clone();
        with_resp_add.endpoints[0].shared = Some(Arc::new(crate::config::SharedSettings {
            add_response_headers: vec![("X-Added".into(), "v1".into())],
            ..Default::default()
        }));
        assert_ne!(
            config_fingerprint(&with_resp_add).expect("resp add fp"),
            base_fp,
            "added response headers must affect config_fingerprint"
        );

        let mut with_replace = base.clone();
        with_replace.endpoints[0].backends[0].replace_prefix = Some(("/api".into(), "/v2".into()));
        assert_ne!(
            config_fingerprint(&with_replace).expect("replace_prefix fp"),
            base_fp,
            "backend replace_prefix must affect config_fingerprint"
        );

        let roots = |name: &str| {
            crate::tls::ensure_crypto_provider();
            let ca = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
            crate::net::trusted_roots::TrustedRoots::from_pem(ca.cert.pem().as_bytes()).unwrap()
        };
        let with_ca = |name: &str| {
            let mut config = base.clone();
            config.endpoints[0].backends[0].tls = Some(crate::config::BackendTlsConfig {
                roots: Some(roots(name)),
                ..Default::default()
            });
            config
        };
        let [first, second] = ["a", "b"].map(|name| config_fingerprint(&with_ca(name)).unwrap());
        assert_ne!(
            first, second,
            "the CA of a backend must affect config_fingerprint"
        );
        let split = |name: &str| {
            let mut config = with_ca(name);
            let backend = config.endpoints[0].backends.remove(0);
            let target = crate::config::SplitTarget::Hosts {
                hosts: backend.hosts.clone(),
                http2_only: false,
                tls: backend.tls.clone().map(Box::new),
            };
            config.endpoints[0].split = Some(Arc::new(crate::config::SplitConfig {
                base: Default::default(),
                parts: vec![(1, target), (1, crate::config::SplitTarget::Status(500))],
            }));
            config
        };
        let [first, second] = ["a", "b"].map(|name| config_fingerprint(&split(name)).unwrap());
        assert_ne!(
            first, second,
            "the CA in a split must affect config_fingerprint"
        );

        let mut with_mirror_rp = base.clone();
        with_mirror_rp.endpoints[0].mirror = Some(crate::config::MirrorConfig {
            backend: crate::config::BackendConfig {
                hosts: vec![crate::config::HostEntry::Url(
                    "http://127.0.0.1:9002".into(),
                )]
                .into(),
                ..Default::default()
            },
            percentage: 10.0,
            max_body_size: None,
        });
        let mirror_base_fp = config_fingerprint(&with_mirror_rp).expect("mirror base fp");
        with_mirror_rp.endpoints[0]
            .mirror
            .as_mut()
            .unwrap()
            .backend
            .replace_prefix = Some(("/api".into(), "/shadow".into()));
        assert_ne!(
            config_fingerprint(&with_mirror_rp).expect("mirror replace_prefix fp"),
            mirror_base_fp,
            "mirror.backend.replace_prefix must affect config_fingerprint"
        );

        let mut with_fb = base.clone();
        with_fb.endpoints[0]
            .fallback_backends
            .push(crate::config::BackendConfig {
                hosts: vec![crate::config::HostEntry::Url(
                    "http://127.0.0.1:9003".into(),
                )]
                .into(),
                ..Default::default()
            });
        assert_ne!(
            config_fingerprint(&with_fb).expect("fallback_backends fp"),
            base_fp,
            "fallback_backends hosts must affect config_fingerprint"
        );

        let mut with_extra_mirror = base;
        with_extra_mirror.endpoints[0]
            .extra_mirrors
            .push(crate::config::MirrorConfig {
                backend: crate::config::BackendConfig {
                    hosts: vec![crate::config::HostEntry::Url(
                        "http://127.0.0.1:9004".into(),
                    )]
                    .into(),
                    ..Default::default()
                },
                percentage: 5.0,
                max_body_size: None,
            });
        assert_ne!(
            config_fingerprint(&with_extra_mirror).expect("extra_mirrors fp"),
            base_fp,
            "extra_mirrors must affect config_fingerprint"
        );
    }

    fn watcher_ctx(max_bytes: usize, shutdown: watch::Receiver<bool>) -> WatcherCtx {
        WatcherCtx {
            budget: NamespaceBudget::new(max_bytes),
            client: KubeClient::from_config(crate::k8s::client::KubeClientConfig {
                base_url: "http://127.0.0.1:1".into(),
                ca_pem: None,
                client_cert_pem: None,
                client_key_pem: None,
                insecure_skip_tls_verify: false,
                bearer_token: None,
                bearer_token_file: None,
            })
            .unwrap(),
            initial_sync_counter: None,
            snapshot: Arc::default(),
            changes: Arc::default(),
            controller_name: "axle".into(),
            metrics: Arc::new(Metrics::new()),
            shutdown,
        }
    }

    fn ingress(ns: &str, name: &str, bytes: usize) -> Decoded<Ingress> {
        let mut item = Ingress::default();
        item.metadata.namespace = Some(ns.into());
        item.metadata.name = Some(name.into());
        Decoded {
            item,
            resource_version: None,
            footprint: Footprint {
                bytes,
                hash: bytes as u64,
            },
        }
    }

    #[tokio::test]
    async fn sink_keeps_what_fits_and_asks_for_the_rest_once_there_is_room() {
        let (_stop, shutdown) = watch::channel(false);
        let ctx = watcher_ctx(5 * 1024, shutdown);
        let snapshot = Arc::clone(&ctx.snapshot);
        let mut sink = SnapshotSink::new(&ctx, "ingresses", |s| &mut s.ingresses);
        let names = || -> Vec<String> {
            let snapshot = snapshot.read();
            let used = snapshot.ingresses.iter();
            let used = used.filter(|(_, ing)| ing.metadata.over_limit.is_none());
            used.map(|(key, _)| key.name.clone()).collect()
        };

        sink.start_list();
        sink.page(vec![ingress("a", "1", 2000), ingress("a", "2", 2000)]);
        assert!(names().is_empty(), "a LIST counts once it is complete");
        sink.page(vec![ingress("a", "3", 2000), ingress("b", "4", 2000)]);
        sink.finish_list();
        assert_eq!(names(), ["1", "2", "4"]);
        assert!(!sink.wants_relist());

        // An object that no longer fits is not kept in its old version.
        sink.event(WatchAction::Apply(ingress("a", "1", 4000)));
        assert_eq!(names(), ["2", "4"]);
        assert!(sink.wants_relist(), "3 would fit now");
        sink.event(WatchAction::Remove(ResourceKey::new("a", "2")));
        assert_eq!(names(), ["4"]);

        sink.start_list();
        sink.page(vec![ingress("a", "3", 2000)]);
        sink.finish_list();
        assert_eq!(names(), ["3"]);
        assert!(!sink.wants_relist());
    }

    #[test]
    fn issues_are_logged_again_only_after_they_were_gone() {
        let issue = |object: &str| Issue {
            object: object.into(),
            reason: "r".into(),
        };
        let mut known = HashSet::new();
        let hasher = RandomState::new();
        let mut log = |objects: &[&str]| {
            log_new_issues(
                &mut known,
                &hasher,
                objects.iter().map(|o| issue(o)).collect(),
            )
        };
        assert_eq!(log(&["a", "b"]), 2);
        assert_eq!(log(&["b"]), 0);
        assert_eq!(log(&["a", "b"]), 1);
    }

    /// The namespaces to reconcile.
    fn take_changes(ctx: &WatcherCtx) -> HashSet<String> {
        std::mem::take(&mut *ctx.changes.pending.lock()).namespaces
    }

    #[test]
    fn sink_reports_only_changes_that_matter() {
        let (_stop, shutdown) = watch::channel(false);
        let ctx = watcher_ctx(5 * 1024, shutdown);
        let mut sink = SnapshotSink::new(&ctx, "ingresses", |s| &mut s.ingresses);
        let mut is_dirty = |action| {
            sink.event(action);
            !take_changes(&ctx).is_empty()
        };
        let apply = |name: &str, bytes| WatchAction::Apply(ingress("a", name, bytes));
        assert!(is_dirty(apply("1", 1000)));
        assert!(!is_dirty(apply("1", 1000)), "unchanged");
        assert!(is_dirty(apply("1", 1001)));
        assert!(is_dirty(apply("big", 9000)), "its status changes");
        assert!(!is_dirty(apply("big", 9001)), "still not used");
        let unknown = WatchAction::Remove(ResourceKey::new("a", "unknown"));
        assert!(!is_dirty(unknown));
        assert!(is_dirty(WatchAction::Remove(ResourceKey::new("a", "1"))));
        let snapshot = ctx.snapshot.read();
        let big = &snapshot.ingresses[&ResourceKey::new("a", "big")];
        assert_eq!(big.metadata.over_limit, Some(REFUSED));
    }

    #[test]
    fn gateways_that_are_not_kept_at_all_are_noticed() {
        let (_stop, shutdown) = watch::channel(false);
        let ctx = watcher_ctx(4 * 1024, shutdown);
        let mut sink = SnapshotSink::new(&ctx, "gateways", |s| &mut s.gateways);
        let gateway = |name: String, padding: usize| {
            let listener = |i| {
                serde_json::json!({
                    "name": format!("l{i}"), "port": 443, "protocol": "HTTPS",
                    "hostname": format!("{}.org", "a".repeat(padding)),
                    "tls": { "frontendValidation": { "caCertificateRefs": [{ "name": "ca" }] } }
                })
            };
            WatchAction::Apply(serde_json::from_value(serde_json::json!({
                "metadata": { "name": name, "namespace": "a" },
                "spec": { "gatewayClassName": "axle", "listeners": (0..10).map(listener).collect::<Vec<_>>() }
            })).unwrap())
        };
        let is_incomplete = || ctx.snapshot.read().incomplete["gateways"].contains("a");
        sink.event(gateway("big".into(), 200));
        assert!(!is_incomplete());
        {
            let snapshot = ctx.snapshot.read();
            let kept = &snapshot.gateways[&ResourceKey::new("a", "big")];
            assert_eq!(kept.metadata.over_limit, Some(REFUSED));
            // The hostnames that nobody else may serve.
            assert_eq!(kept.spec.listeners.len(), 10);
        }
        for i in 0..crate::k8s::limits::MAX_STUBS {
            sink.event(gateway(format!("g{i}"), 200));
        }
        assert!(is_incomplete());
        for i in 0..crate::k8s::limits::MAX_STUBS {
            let key = ResourceKey::new("a", format!("g{i}"));
            sink.event(WatchAction::Remove(key));
        }
        assert!(!is_incomplete());
    }

    #[test]
    fn what_axle_writes_into_a_status_is_no_change() {
        let (_stop, shutdown) = watch::channel(false);
        let ctx = watcher_ctx(1024 * 1024, shutdown);
        let mut sink = SnapshotSink::new(&ctx, "httproutes", |s| &mut s.http_routes);
        let mut apply = |parents: &[&str]| {
            let count = parents.len();
            let parents = parents.iter();
            let parents = parents
                .map(|name| serde_json::json!({ "controllerName": name, "conditions": [count] }));
            let mut route = serde_json::json!({
                "metadata": { "name": "r", "namespace": "a" },
                "spec": { "hostnames": ["a.example.com"] }
            });
            if count > 0 {
                route["status"] = serde_json::json!({ "parents": parents.collect::<Vec<_>>() });
            }
            sink.event(WatchAction::Apply(serde_json::from_value(route).unwrap()));
            let snapshot = ctx.snapshot.read();
            let route = &snapshot.http_routes[&ResourceKey::new("a", "r")];
            let parents = route.status.iter().flat_map(|status| &status.parents);
            let names = parents.map(|p| p["controllerName"].as_str().unwrap().to_string());
            (!take_changes(&ctx).is_empty(), names.collect::<Vec<_>>())
        };
        assert!(apply(&[]).0);
        // It is remembered nevertheless, to clean up when the route moves to another Gateway.
        assert_eq!(apply(&["axle"]), (false, vec!["axle".to_string()]));
        assert!(!apply(&["axle", "axle"]).0);
        assert!(apply(&["axle", "other"]).0);
    }

    #[test]
    fn refused_objects_occupy_little_in_any_order() {
        let (_stop, shutdown) = watch::channel(false);
        let ctx = watcher_ctx(4096, shutdown);
        let mut sink = SnapshotSink::new(&ctx, "ingresses", |s| &mut s.ingresses);
        let large = "x".repeat(200 * 1024);
        let mut apply = |name: usize, class: &str| {
            let mut decoded = ingress("a", &format!("{name:05}"), 5000);
            let annotations = &mut decoded.item.metadata.annotations;
            annotations.insert("axle.io/timeout".into(), large.clone());
            annotations.insert("kubernetes.io/ingress.class".into(), class.into());
            sink.event(WatchAction::Apply(decoded));
            let snapshot = ctx.snapshot.read();
            let kept = snapshot.ingresses.values();
            let bytes: usize = kept.clone().map(|ing| Footprint::of(&**ing, 0).bytes).sum();
            (kept.len(), bytes)
        };
        for name in (0..1500).rev() {
            let (kept, bytes) = apply(name, "axle");
            assert!(
                kept <= 200 && bytes <= crate::k8s::limits::MAX_STUB_BYTES,
                "{kept} objects, {bytes}"
            );
        }
        assert_eq!(apply(2000, "axle").0, 200);
        for name in 0..1500 {
            let (_, bytes) = apply(name, &large);
            assert!(bytes <= crate::k8s::limits::MAX_STUB_BYTES, "{bytes}");
        }
    }

    #[tokio::test]
    async fn a_busy_namespace_waits_but_not_the_others() {
        let ms = Duration::from_millis;
        let changes = Changes::default();
        let mut pace = ReconcilePace {
            max_pause: ms(1000),
            quiet_time: ms(300),
            ..Default::default()
        };
        let waited = async |pace: &mut ReconcilePace, namespaces: &[&str]| {
            for namespace in namespaces {
                changes.add(namespace);
            }
            let start = Instant::now();
            let changed = pace.wait(&changes, ms(1)).await;
            (start.elapsed(), changed)
        };
        let set = |names: &[&str]| -> HashSet<String> {
            names.iter().map(|name| name.to_string()).collect()
        };
        assert!(waited(&mut pace, &["busy"]).await.0 < ms(100));

        // Each reconcile takes a second, and has a change of `busy`. The first ones of a rollout do not
        // wait long.
        let long = || Instant::now() - Duration::from_secs(1);
        for pause in [250, 500, 1000, 1000] {
            pace.finished(long(), set(&["busy"]));
            let (time, changed) = waited(&mut pace, &["busy"]).await;
            assert!(
                (ms(pause - 10)..ms(pause + 230)).contains(&time),
                "{pause}: {time:?}"
            );
            assert_eq!(changed, set(&["busy"]));
        }

        pace.finished(long(), set(&["busy"]));
        let other = async {
            tokio::time::sleep(ms(400)).await;
            changes.add("other");
        };
        let ((time, changed), ()) = tokio::join!(waited(&mut pace, &["busy"]), other);
        assert!((ms(390)..ms(700)).contains(&time), "{time:?}");
        assert_eq!(changed, set(&["busy", "other"]));

        // After a quiet time it starts again.
        pace.finished(long(), set(&["busy"]));
        tokio::time::sleep(ms(1400)).await;
        pace.finished(long(), set(&["busy"]));
        let (time, _) = waited(&mut pace, &["busy"]).await;
        assert!((ms(240)..ms(480)).contains(&time), "{time:?}");

        // A change that was reconciled leaves nothing behind.
        pace.finished(Instant::now(), set(&["busy"]));
        let again = tokio::time::timeout(ms(50), pace.wait(&changes, ms(1))).await;
        assert!(again.is_err());

        // Quick reconciles are not held up at all.
        for _ in 0..5 {
            pace.finished(Instant::now(), set(&["busy"]));
            assert!(waited(&mut pace, &["busy"]).await.0 < ms(100));
        }
    }
}
