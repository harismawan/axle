use crate::config::GatewayConfig;
use crate::k8s::client::{percent_encode_component, Decoded, KubeClient, WatchAction, WatchSink};
use crate::k8s::leader::{format_rfc3339_utc, run_leader_election};
use crate::k8s::limits::{Admission, Admitted, NamespaceBudget, MAX_REFUSED_KEPT};
use crate::k8s::translator::{
    translate_snapshot, Issue, KubeSnapshot, SniCert, StatusPatch, TRANSITION_TIME_PLACEHOLDER,
};
use crate::k8s::types::{
    EndpointSlice, Gateway, GatewayClass, GrpcRoute, HttpRoute, Ingress, IngressClass, KubeObject,
    ReferenceGrant, ResourceKey, Secret, Service,
};
use crate::k8s::{KubeControllerConfig, KubeMode};
use crate::proxy::l7::GatewayState;
use crate::server::{run_server_thread_per_core, TlsAcceptorHolder};
use crate::tls::{build_tls_acceptor_with_resolver, SniCertResolver};
use arc_swap::ArcSwap;
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};
use tokio::sync::{watch, Notify};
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
    let dirty = Arc::new(Notify::new());
    let reconciled = Arc::new(Notify::new());
    let is_leader = Arc::new(AtomicBool::new(!cfg.leader_election));
    let (leader_tx, leader_rx) = watch::channel(!cfg.leader_election);

    // Track initial LIST completion across required watchers before flipping `/__ready` to 200
    let required_syncs = Arc::new(AtomicUsize::new(3)); // services, endpointslices, secrets

    // Optional Lease leader election (gates `.status` writes)
    let (leader_task, keep_leader_tx) = if cfg.leader_election {
        let le_client = client.clone();
        let le_ns = cfg.lease_namespace.clone();
        let le_name = cfg.lease_name.clone();
        let le_id = cfg.holder_identity.clone();
        let le_flag = Arc::clone(&is_leader);
        let le_shutdown = shutdown.clone();
        let handle = tokio::spawn(async move {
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
        dirty: Arc::clone(&dirty),
        shutdown: shutdown.clone(),
    };

    // Core resources: Service, EndpointSlice, Secret
    spawn_typed_watcher::<Service, _>(
        &watcher_ctx,
        "services",
        vec![format!("/api/v1{ns_prefix}/services")],
        false,
        |s| &mut s.services,
    );
    spawn_typed_watcher::<EndpointSlice, _>(
        &watcher_ctx,
        "endpointslices",
        vec![format!(
            "/apis/discovery.k8s.io/v1{ns_prefix}/endpointslices"
        )],
        false,
        |s| &mut s.endpoint_slices,
    );
    spawn_typed_watcher::<Secret, _>(
        &watcher_ctx,
        "secrets",
        vec![format!(
            "/api/v1{ns_prefix}/secrets?fieldSelector=type%3Dkubernetes.io%2Ftls"
        )],
        false,
        |s| &mut s.secrets,
    );

    // Ingress resources (`networking.k8s.io/v1`)
    if matches!(cfg.mode, KubeMode::Auto | KubeMode::Ingress) {
        required_syncs.fetch_add(2, Ordering::AcqRel);
        spawn_typed_watcher::<IngressClass, _>(
            &watcher_ctx,
            "ingressclasses",
            vec!["/apis/networking.k8s.io/v1/ingressclasses".to_string()],
            false,
            |s| &mut s.ingress_classes,
        );
        spawn_typed_watcher::<Ingress, _>(
            &watcher_ctx,
            "ingresses",
            vec![format!("/apis/networking.k8s.io/v1{ns_prefix}/ingresses")],
            false,
            |s| &mut s.ingresses,
        );
    }

    // Gateway API resources (`gateway.networking.k8s.io/v1` + `v1`/`v1beta1` ReferenceGrant)
    if matches!(cfg.mode, KubeMode::Auto | KubeMode::Gateway) {
        let optional = cfg.mode == KubeMode::Auto;
        // Wait for initial LIST (or confirmed 404 for optional CRDs) across all Gateway API
        // resources including GRPCRoute and ReferenceGrant so cross-namespace refs are never
        // temporarily denied before ReferenceGrant finishes syncing.
        required_syncs.fetch_add(5, Ordering::AcqRel);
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
            true,
            |s| &mut s.grpc_routes,
        );
        // Support both Gateway API v1 and v1beta1 ReferenceGrant seamlessly
        spawn_typed_watcher::<ReferenceGrant, _>(
            &watcher_ctx,
            "referencegrants",
            vec![
                format!("/apis/gateway.networking.k8s.io/v1{ns_prefix}/referencegrants"),
                format!("/apis/gateway.networking.k8s.io/v1beta1{ns_prefix}/referencegrants"),
            ],
            true,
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

    // Debounced data-plane reconciler task
    let rec_state = Arc::clone(&state_holder);
    let rec_tls = Arc::clone(&tls_holder);
    let rec_done = Arc::clone(&reconciled);
    let rec_syncs = Arc::clone(&required_syncs);
    let mut rec_shutdown = shutdown;

    tokio::spawn(async move {
        let mut last_cert_fingerprint: Vec<u8> = cert_fingerprint(&[]);
        let mut last_config_fingerprint: Option<Vec<u8>> = None;
        let mut marked_ready = false;
        let mut known_issues = BTreeSet::new();
        let mut pace = ReconcilePace::default();

        loop {
            tokio::select! {
                _ = rec_shutdown.changed() => return,
                _ = dirty.notified() => {}
            }

            // Debounce bursty K8s watch events (e.g. rolling Pod deployments), longer if reconciles
            // are expensive.
            tokio::select! {
                _ = rec_shutdown.changed() => return,
                _ = pace.wait(cfg.reconcile_debounce) => {}
            }
            let started = tokio::time::Instant::now();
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

            log_new_issues(&mut known_issues, translated.issues);

            // 1. Update SNI TLS acceptor atomically when certificates changed (offloaded from async worker)
            let mut tls_ok = true;
            if tls_mode && cert_fp != last_cert_fingerprint {
                let tls_certs = translated.tls_certs;
                let client_auth_cfg = cfg.server.tls.as_ref().and_then(|t| t.client_auth.clone());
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
                    build_tls_acceptor_with_resolver(Arc::new(resolver), client_auth_cfg.as_ref())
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
            let should_compile = match (&last_config_fingerprint, &cfg_fp) {
                (Some(prev), Some(curr)) => prev != curr,
                _ => true,
            };
            if should_compile {
                let current = rec_state.load_full();
                let new_cfg = translated.config;
                let compile_res = tokio::task::spawn_blocking(move || {
                    let mut state = GatewayState::from_config_reloading(&new_cfg, &current)?;
                    state.separate_routes();
                    Ok::<_, crate::config::ConfigError>(state)
                })
                .await;
                match compile_res {
                    Ok(Ok(new_state)) => {
                        let ep_count = new_state.config.endpoints.len();
                        let has_default = new_state.config.default_backend.is_some();
                        pace.retired(&rec_state.swap(Arc::new(new_state)));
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
            if !marked_ready && compile_ok && tls_ok && synced {
                marked_ready = true;
                rec_state.load().metrics.set_ready(true);
                info!("k8s initial resource sync complete; /__ready is now healthy");
            }

            // 3. Publish latest status patches non-blockingly only when patches actually changed,
            // so unrelated EndpointSlice/Secret churn does not reset status worker retry backoff.
            status_tx.send_if_modified(|cur| {
                if **cur != translated.status_patches {
                    *cur = Arc::new(translated.status_patches);
                    true
                } else {
                    false
                }
            });
            pace.finished(started);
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
    let mut last_status_cache: HashMap<String, serde_json::Value> = HashMap::new();
    // Track `(status_path, condition_key) -> (status_val, rfc3339_transition_time)`
    let mut transition_times: HashMap<(String, String), (String, String)> = HashMap::new();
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
        transition_times.retain(|(p, _), _| active_paths.contains(p.as_str()));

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
            // Stamp stable real RFC 3339 lastTransitionTime values before comparing/patching
            let mut body = patch.body.clone();
            stamp_transition_times(&patch.status_path, &mut body, &mut transition_times);

            if last_status_cache.get(&patch.status_path) == Some(&body) {
                continue;
            }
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
                    last_status_cache.insert(patch.status_path.clone(), body);
                }
                Err(crate::k8s::client::KubeError::Api { status, message })
                    if status == http::StatusCode::NOT_FOUND
                        || status == http::StatusCode::UNPROCESSABLE_ENTITY =>
                {
                    // Permanent error for the current resource/payload: cache body so we wait
                    // for the next reconcile instead of hammering the API server.
                    last_status_cache.insert(patch.status_path.clone(), body);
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
            retry_after = Some(tokio::time::Instant::now() + retry_backoff);
            retry_backoff = (retry_backoff * 2).min(MAX_STATUS_RETRY_BACKOFF);
        } else {
            retry_after = None;
            retry_backoff = std::time::Duration::from_secs(2);
        }
    }
}

fn stamp_transition_times(
    status_path: &str,
    val: &mut serde_json::Value,
    cache: &mut HashMap<(String, String), (String, String)>,
) {
    stamp_transition_times_inner(status_path, "", val, cache);
}

fn stamp_transition_times_inner(
    status_path: &str,
    scope: &str,
    val: &mut serde_json::Value,
    cache: &mut HashMap<(String, String), (String, String)>,
) {
    match val {
        serde_json::Value::Object(map) => {
            if let (Some(cond_type), Some(cond_status), Some(lt)) = (
                map.get("type").and_then(|v| v.as_str()).map(str::to_string),
                map.get("status")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                map.get("lastTransitionTime").and_then(|v| v.as_str()),
            ) {
                if lt == TRANSITION_TIME_PLACEHOLDER {
                    let key = (status_path.to_string(), format!("{scope}:{cond_type}"));
                    let ts = match cache.get(&key) {
                        Some((prev_st, prev_ts)) if *prev_st == cond_status => prev_ts.clone(),
                        _ => {
                            let now = format_rfc3339_utc(SystemTime::now());
                            cache.insert(key, (cond_status, now.clone()));
                            now
                        }
                    };
                    map.insert(
                        "lastTransitionTime".to_string(),
                        serde_json::Value::String(ts),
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
                stamp_transition_times_inner(status_path, &next_scope, v, cache);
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
                        if let Some(pref) = obj.get("parentRef").and_then(|v| v.as_object()) {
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
                stamp_transition_times_inner(status_path, &next_scope, item, cache);
            }
        }
        _ => {}
    }
}

/// Keeps a namespace that changes its objects without pause from occupying the CPU with reconciles, or
/// the memory with replaced routing tables that waiting requests still use.
struct ReconcilePace {
    max_pause: Duration,
    not_before: Option<tokio::time::Instant>,
    retired: Vec<(Weak<GatewayState>, usize)>,
}

impl Default for ReconcilePace {
    fn default() -> Self {
        Self {
            max_pause: Duration::from_secs(5),
            not_before: None,
            retired: Vec::new(),
        }
    }
}

impl ReconcilePace {
    /// Reconciles take at most one part in this many of the time.
    const PAUSE_FACTOR: u32 = 4;
    /// Routes in replaced tables that do not slow down reconciles.
    const FREE_RETIRED_ROUTES: usize = 10_000;

    /// After a quiet time this only takes `debounce`.
    async fn wait(&mut self, debounce: Duration) {
        let start = tokio::time::Instant::now();
        tokio::time::sleep(debounce).await;
        if let Some(not_before) = self.not_before {
            tokio::time::sleep_until(not_before).await;
        }
        while self.retired_routes() > Self::FREE_RETIRED_ROUTES && start.elapsed() < self.max_pause
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn retired_routes(&mut self) -> usize {
        self.retired.retain(|(state, _)| state.strong_count() > 0);
        self.retired.iter().map(|(_, routes)| routes).sum()
    }

    fn retired(&mut self, state: &Arc<GatewayState>) {
        let routes = state
            .config
            .endpoints
            .iter()
            .map(|ep| ep.hosts.len().max(1));
        self.retired.push((Arc::downgrade(state), routes.sum()));
    }

    fn finished(&mut self, started: tokio::time::Instant) {
        let now = tokio::time::Instant::now();
        let pause = ((now - started) * Self::PAUSE_FACTOR).min(self.max_pause);
        self.not_before = Some(now + pause);
    }
}

struct WatcherCtx {
    budget: Arc<NamespaceBudget>,
    client: KubeClient,
    initial_sync_counter: Option<Arc<AtomicUsize>>,
    snapshot: Arc<RwLock<KubeSnapshot>>,
    dirty: Arc<Notify>,
    shutdown: watch::Receiver<bool>,
}

fn spawn_typed_watcher<T, FMap>(
    ctx: &WatcherCtx,
    label: &'static str,
    paths: Vec<String>,
    optional_crd: bool,
    map_selector: FMap,
) where
    T: KubeObject,
    FMap: Fn(&mut KubeSnapshot) -> &mut BTreeMap<ResourceKey, Arc<T>> + Send + 'static,
{
    let client = ctx.client.clone();
    let shutdown = ctx.shutdown.clone();
    let sink = SnapshotSink::new(ctx, label, map_selector);
    tokio::spawn(async move {
        client
            .watch_loop::<T, _>(label, paths, optional_crd, sink, shutdown)
            .await;
    });
}

/// Writes one kind of object into the snapshot, as far as the budget of each namespace allows.
struct SnapshotSink<T, F> {
    kind: &'static str,
    snapshot: Arc<RwLock<KubeSnapshot>>,
    dirty: Arc<Notify>,
    /// Taken by the first complete LIST.
    initial_sync_counter: Option<Arc<AtomicUsize>>,
    select: F,
    admission: Admission,
    pending: Option<(BTreeMap<ResourceKey, Arc<T>>, Admission)>,
    warned_namespaces: HashSet<String>,
}

impl<T, F> SnapshotSink<T, F>
where
    F: Fn(&mut KubeSnapshot) -> &mut BTreeMap<ResourceKey, Arc<T>>,
{
    fn new(ctx: &WatcherCtx, kind: &'static str, select: F) -> Self {
        Self {
            kind,
            snapshot: Arc::clone(&ctx.snapshot),
            dirty: Arc::clone(&ctx.dirty),
            initial_sync_counter: ctx.initial_sync_counter.clone(),
            select,
            admission: Admission::new(kind, Arc::clone(&ctx.budget)),
            pending: None,
            warned_namespaces: HashSet::new(),
        }
    }

    fn warn_refused(&mut self) {
        const MAX_NAMED: usize = 10;
        let refused = self.admission.refused_namespaces();
        self.warned_namespaces
            .retain(|namespace| refused.contains(namespace.as_str()));
        for namespace in refused {
            if self.warned_namespaces.insert(namespace.to_string()) {
                let names: Vec<&str> = self
                    .admission
                    .refused_in(namespace)
                    .take(MAX_NAMED)
                    .map(|key| key.name.as_str())
                    .collect();
                warn!(
                    namespace,
                    kind = self.kind,
                    objects = self.admission.refused_in(namespace).count(),
                    first = names.join(", "),
                    "namespace exceeds --max-namespace-bytes; ignoring its objects that do not fit"
                );
            }
        }
    }
}

/// Whether `key` is one of the refused objects whose emptied form is kept.
fn is_kept(admission: &Admission, key: &ResourceKey) -> bool {
    admission
        .refused_in(&key.namespace)
        .take(MAX_REFUSED_KEPT)
        .any(|refused| refused == key)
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
            let key = ResourceKey::from_meta(decoded.item.meta());
            if !admission.admit_listed(&key, decoded.footprint) {
                if !is_kept(admission, &key) {
                    continue;
                }
                decoded.item.empty(REFUSED);
            }
            objects.insert(key, Arc::new(decoded.item));
        }
    }

    fn finish_list(&mut self) {
        let Some((mut objects, mut admission)) = self.pending.take() else {
            return;
        };
        for key in admission.commit_list(&self.admission) {
            match objects.get_mut(&key).and_then(Arc::get_mut) {
                Some(object) if is_kept(&admission, &key) => object.empty(REFUSED),
                _ => {
                    objects.remove(&key);
                }
            }
        }
        self.admission = admission;
        let previous = std::mem::replace((self.select)(&mut self.snapshot.write()), objects);
        tokio::task::spawn_blocking(move || drop(previous));
        self.warn_refused();
        if let Some(counter) = self.initial_sync_counter.take() {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
        self.dirty.notify_one();
    }

    fn event(&mut self, action: WatchAction<T>) {
        let (key, item) = match action {
            WatchAction::Apply(mut decoded) => {
                let key = ResourceKey::from_meta(decoded.item.meta());
                match self.admission.admit_live(&key, decoded.footprint) {
                    Admitted::Unchanged => return,
                    Admitted::Yes => (key, Some(Arc::new(decoded.item))),
                    Admitted::No => {
                        decoded.item.empty(REFUSED);
                        let kept = is_kept(&self.admission, &key);
                        (key, kept.then(|| Arc::new(decoded.item)))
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
        let before = {
            let mut snapshot = self.snapshot.write();
            let objects = (self.select)(&mut snapshot);
            match item {
                Some(item) => objects.insert(key, item),
                None => objects.remove(&key),
            }
        };
        self.warn_refused();
        if now == Some(true) || now != is_used(before.as_ref()) {
            self.dirty.notify_one();
        }
    }

    fn wants_relist(&self) -> bool {
        self.admission.has_room_for_refused()
    }
}

/// Warn about what the last reconcile left out, once for each problem as long as it lasts. Returns how
/// many are new.
fn log_new_issues(known: &mut BTreeSet<Issue>, current: BTreeSet<Issue>) -> usize {
    const MAX_LOGGED: usize = 100;
    let new: Vec<&Issue> = current.difference(known).collect();
    for issue in new.iter().take(MAX_LOGGED) {
        warn!(object = %issue.object, reason = %issue.reason, "Kubernetes object is not fully used");
    }
    if new.len() > MAX_LOGGED {
        let more = new.len() - MAX_LOGGED;
        warn!(more, "further Kubernetes objects are not fully used");
    }
    let new = new.len();
    *known = current;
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
        default_status,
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
    let not_serialized = format!("{default_status:?} {host_scopes:?}");
    for part in [&global[..], not_serialized.as_bytes()] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    for endpoint in endpoints {
        let bytes = serde_json::to_vec(&serde_json::to_value(endpoint).ok()?).ok()?;
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
    }
    // Explicitly hash `#[serde(skip)]` fields populated by `k8s/translator.rs` so Gateway API
    // `RequestHeaderModifier.add`, `ResponseHeaderModifier.add`, and `URLRewrite.ReplacePrefixMatch`
    // changes always trigger live hot-reload.
    let update_str = |h: &mut Sha256, s: &str| {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    };
    let update_pairs = |h: &mut Sha256, pairs: &[(String, String)]| {
        h.update((pairs.len() as u64).to_be_bytes());
        for (k, v) in pairs {
            update_str(h, k);
            update_str(h, v);
        }
    };
    let update_json = |h: &mut Sha256, bytes: &[u8]| {
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    };
    let update_replace_prefix = |h: &mut Sha256, rp: &Option<(String, String)>| match rp {
        Some((from, to)) => {
            h.update([1u8]);
            update_str(h, from);
            update_str(h, to);
        }
        None => h.update([0u8]),
    };
    let update_backends = |h: &mut Sha256, backends: &[crate::config::BackendConfig]| {
        h.update((backends.len() as u64).to_be_bytes());
        for b in backends {
            update_replace_prefix(h, &b.replace_prefix);
        }
    };
    hasher.update((cfg.endpoints.len() as u64).to_be_bytes());
    for ep in &cfg.endpoints {
        update_pairs(&mut hasher, &ep.extra_add_request_headers);
        update_pairs(&mut hasher, &ep.extra_response_headers);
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
                update_replace_prefix(&mut hasher, &m.backend.replace_prefix);
            }
            None => hasher.update([0u8]),
        }
        let em_val = serde_json::to_value(&ep.extra_mirrors).ok()?;
        let em_bytes = serde_json::to_vec(&em_val).ok()?;
        update_json(&mut hasher, &em_bytes);
        hasher.update((ep.extra_mirrors.len() as u64).to_be_bytes());
        for m in &ep.extra_mirrors {
            update_replace_prefix(&mut hasher, &m.backend.replace_prefix);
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
    use crate::k8s::limits::Footprint;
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
        stamp_transition_times("/apis/gateway/httproutes/r/status", &mut body, &mut cache);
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
        with_req_add.endpoints[0]
            .extra_add_request_headers
            .push(("X-Added".into(), "v1".into()));
        assert_ne!(
            config_fingerprint(&with_req_add).expect("req add fp"),
            base_fp,
            "extra_add_request_headers must affect config_fingerprint"
        );

        let mut with_resp_add = base.clone();
        with_resp_add.endpoints[0]
            .extra_response_headers
            .push(("X-Resp-Added".into(), "v1".into()));
        assert_ne!(
            config_fingerprint(&with_resp_add).expect("resp add fp"),
            base_fp,
            "extra_response_headers must affect config_fingerprint"
        );

        let mut with_replace = base.clone();
        with_replace.endpoints[0].backends[0].replace_prefix = Some(("/api".into(), "/v2".into()));
        assert_ne!(
            config_fingerprint(&with_replace).expect("replace_prefix fp"),
            base_fp,
            "backend replace_prefix must affect config_fingerprint"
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
            dirty: Arc::new(Notify::new()),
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
        let mut known = BTreeSet::new();
        let mut log = |objects: &[&str]| {
            log_new_issues(&mut known, objects.iter().map(|o| issue(o)).collect())
        };
        assert_eq!(log(&["a", "b"]), 2);
        assert_eq!(log(&["b"]), 0);
        assert_eq!(log(&["a", "b"]), 1);
    }

    #[tokio::test]
    async fn sink_reports_only_changes_that_matter() {
        let (_stop, shutdown) = watch::channel(false);
        let ctx = watcher_ctx(5 * 1024, shutdown);
        let mut sink = SnapshotSink::new(&ctx, "ingresses", |s| &mut s.ingresses);
        let mut is_dirty = async |action| {
            sink.event(action);
            tokio::time::timeout(Duration::ZERO, ctx.dirty.notified())
                .await
                .is_ok()
        };
        let apply = |name: &str, bytes| WatchAction::Apply(ingress("a", name, bytes));
        assert!(is_dirty(apply("1", 1000)).await);
        assert!(!is_dirty(apply("1", 1000)).await, "unchanged");
        assert!(is_dirty(apply("1", 1001)).await);
        assert!(is_dirty(apply("big", 9000)).await, "its status changes");
        assert!(!is_dirty(apply("big", 9001)).await, "still not used");
        let unknown = WatchAction::Remove(ResourceKey::new("a", "unknown"));
        assert!(!is_dirty(unknown).await);
        assert!(is_dirty(WatchAction::Remove(ResourceKey::new("a", "1"))).await);
        let snapshot = ctx.snapshot.read();
        let big = &snapshot.ingresses[&ResourceKey::new("a", "big")];
        assert_eq!(big.metadata.over_limit, Some(REFUSED));
    }

    #[tokio::test]
    async fn reconciles_leave_time_in_between_but_start_fast_after_a_pause() {
        let now = tokio::time::Instant::now;
        let ms = Duration::from_millis;
        let mut pace = ReconcilePace {
            max_pause: ms(600),
            ..Default::default()
        };
        let waited = async |pace: &mut ReconcilePace| {
            let start = now();
            pace.wait(ms(1)).await;
            start.elapsed()
        };
        assert!(waited(&mut pace).await < ms(100));
        pace.finished(now() - ms(100));
        assert!(waited(&mut pace).await >= ms(390));
        assert!(waited(&mut pace).await < ms(100));
        pace.finished(now() - Duration::from_secs(60));
        assert!(pace.not_before.unwrap() - now() <= ms(600));
        pace.not_before = None;

        let config = translate_snapshot(&KubeSnapshot::default(), &Default::default()).config;
        let state = Arc::new(GatewayState::from_config(&config).unwrap());
        pace.retired.push((Arc::downgrade(&state), 10_000));
        assert!(waited(&mut pace).await < ms(100));
        pace.retired.push((Arc::downgrade(&state), 1));
        assert!(waited(&mut pace).await >= ms(600));
        drop(state);
        assert!(waited(&mut pace).await < ms(100));
    }
}
