use crate::k8s::client::{percent_encode_component, KubeClient, WatchAction};
use crate::k8s::leader::{format_rfc3339_utc, run_leader_election};
use crate::k8s::translator::{
    translate_snapshot, KubeSnapshot, StatusPatch, TRANSITION_TIME_PLACEHOLDER,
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
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::SystemTime;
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
    let tls_mode = cfg.tls_enabled || cfg.server.http_listen.is_some() || cfg.server.tls.is_some();
    let empty_initial = translate_snapshot(&KubeSnapshot::default(), &cfg);
    let mut initial_state = GatewayState::from_config(&empty_initial.config)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    // Reflect the live dynamic TLS listener in `startup_tls_enabled` so subsequent reconciles
    // (`GatewayState::from_config_reloading`) preserve `--https-redirect` even when `server.tls` is `None`.
    initial_state.config.startup_tls_enabled = tls_mode;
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

    // Core resources: Service, EndpointSlice, Secret
    spawn_typed_watcher::<Service, _>(
        client.clone(),
        "services",
        vec![format!("/api/v1{ns_prefix}/services")],
        false,
        Some(Arc::clone(&required_syncs)),
        Arc::clone(&snapshot),
        Arc::clone(&dirty),
        shutdown.clone(),
        |s| &mut s.services,
    );
    spawn_typed_watcher::<EndpointSlice, _>(
        client.clone(),
        "endpointslices",
        vec![format!(
            "/apis/discovery.k8s.io/v1{ns_prefix}/endpointslices"
        )],
        false,
        Some(Arc::clone(&required_syncs)),
        Arc::clone(&snapshot),
        Arc::clone(&dirty),
        shutdown.clone(),
        |s| &mut s.endpoint_slices,
    );
    spawn_typed_watcher::<Secret, _>(
        client.clone(),
        "secrets",
        vec![format!(
            "/api/v1{ns_prefix}/secrets?fieldSelector=type%3Dkubernetes.io%2Ftls"
        )],
        false,
        Some(Arc::clone(&required_syncs)),
        Arc::clone(&snapshot),
        Arc::clone(&dirty),
        shutdown.clone(),
        |s| &mut s.secrets,
    );

    // Ingress resources (`networking.k8s.io/v1`)
    if matches!(cfg.mode, KubeMode::Auto | KubeMode::Ingress) {
        required_syncs.fetch_add(2, Ordering::AcqRel);
        spawn_typed_watcher::<IngressClass, _>(
            client.clone(),
            "ingressclasses",
            vec!["/apis/networking.k8s.io/v1/ingressclasses".to_string()],
            false,
            Some(Arc::clone(&required_syncs)),
            Arc::clone(&snapshot),
            Arc::clone(&dirty),
            shutdown.clone(),
            |s| &mut s.ingress_classes,
        );
        spawn_typed_watcher::<Ingress, _>(
            client.clone(),
            "ingresses",
            vec![format!("/apis/networking.k8s.io/v1{ns_prefix}/ingresses")],
            false,
            Some(Arc::clone(&required_syncs)),
            Arc::clone(&snapshot),
            Arc::clone(&dirty),
            shutdown.clone(),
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
        let gw_sync = Some(Arc::clone(&required_syncs));
        spawn_typed_watcher::<GatewayClass, _>(
            client.clone(),
            "gatewayclasses",
            vec!["/apis/gateway.networking.k8s.io/v1/gatewayclasses".to_string()],
            optional,
            gw_sync.clone(),
            Arc::clone(&snapshot),
            Arc::clone(&dirty),
            shutdown.clone(),
            |s| &mut s.gateway_classes,
        );
        spawn_typed_watcher::<Gateway, _>(
            client.clone(),
            "gateways",
            vec![format!(
                "/apis/gateway.networking.k8s.io/v1{ns_prefix}/gateways"
            )],
            optional,
            gw_sync.clone(),
            Arc::clone(&snapshot),
            Arc::clone(&dirty),
            shutdown.clone(),
            |s| &mut s.gateways,
        );
        spawn_typed_watcher::<HttpRoute, _>(
            client.clone(),
            "httproutes",
            vec![format!(
                "/apis/gateway.networking.k8s.io/v1{ns_prefix}/httproutes"
            )],
            optional,
            gw_sync.clone(),
            Arc::clone(&snapshot),
            Arc::clone(&dirty),
            shutdown.clone(),
            |s| &mut s.http_routes,
        );
        // Optional GRPCRoute CRD (`gateway.networking.k8s.io/v1`) with periodic 404 re-probing
        spawn_typed_watcher::<GrpcRoute, _>(
            client.clone(),
            "grpcroutes",
            vec![format!(
                "/apis/gateway.networking.k8s.io/v1{ns_prefix}/grpcroutes"
            )],
            true,
            gw_sync.clone(),
            Arc::clone(&snapshot),
            Arc::clone(&dirty),
            shutdown.clone(),
            |s| &mut s.grpc_routes,
        );
        // Support both Gateway API v1 and v1beta1 ReferenceGrant seamlessly
        spawn_typed_watcher::<ReferenceGrant, _>(
            client.clone(),
            "referencegrants",
            vec![
                format!("/apis/gateway.networking.k8s.io/v1{ns_prefix}/referencegrants"),
                format!("/apis/gateway.networking.k8s.io/v1beta1{ns_prefix}/referencegrants"),
            ],
            true,
            gw_sync,
            Arc::clone(&snapshot),
            Arc::clone(&dirty),
            shutdown.clone(),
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

        loop {
            tokio::select! {
                _ = rec_shutdown.changed() => return,
                _ = dirty.notified() => {}
            }

            // Debounce bursty K8s watch events (e.g. rolling Pod deployments)
            if !cfg.reconcile_debounce.is_zero() {
                tokio::select! {
                    _ = rec_shutdown.changed() => return,
                    _ = tokio::time::sleep(cfg.reconcile_debounce) => {}
                }
            }

            // Offload snapshot translation + JSON config fingerprinting to `spawn_blocking` so
            // frequent EndpointSlice/Pod churn never stalls Tokio async HTTP worker threads.
            let snap_clone = snapshot.read().clone();
            let cfg_for_translate = cfg.clone();
            let (translated, cfg_fp) = match tokio::task::spawn_blocking(move || {
                let t = translate_snapshot(&snap_clone, &cfg_for_translate);
                let fp = config_fingerprint(&t.config);
                (t, fp)
            })
            .await
            {
                Ok(pair) => pair,
                Err(err) => {
                    rec_state
                        .load()
                        .metrics
                        .record_controller_reconcile("k8s", false);
                    error!(error = %err, "k8s reconciler translate task panicked");
                    continue;
                }
            };

            // 1. Update SNI TLS acceptor atomically when certificates changed (offloaded from async worker)
            let mut tls_ok = true;
            if tls_mode {
                let fp = cert_fingerprint(&translated.pem_certs);
                if fp != last_cert_fingerprint {
                    let pem_certs = translated.pem_certs;
                    let client_auth_cfg =
                        cfg.server.tls.as_ref().and_then(|t| t.client_auth.clone());
                    let build_res = tokio::task::spawn_blocking(move || {
                        let resolver = if pem_certs.is_empty() {
                            SniCertResolver::empty()
                        } else {
                            SniCertResolver::from_pem_entries(&pem_certs)?
                        };
                        build_tls_acceptor_with_resolver(
                            Arc::new(resolver),
                            client_auth_cfg.as_ref(),
                        )
                    })
                    .await;
                    match build_res {
                        Ok(Ok(acceptor)) => {
                            rec_tls.store(Arc::new(Some(acceptor)));
                            last_cert_fingerprint = fp;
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
                    GatewayState::from_config_reloading(&new_cfg, &current)
                })
                .await;
                match compile_res {
                    Ok(Ok(new_state)) => {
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
            if !marked_ready && compile_ok && tls_ok && rec_syncs.load(Ordering::Acquire) == 0 {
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

#[allow(clippy::too_many_arguments)]
fn spawn_typed_watcher<T, FMap>(
    client: KubeClient,
    label: &'static str,
    paths: Vec<String>,
    optional_crd: bool,
    initial_sync_counter: Option<Arc<AtomicUsize>>,
    snapshot: Arc<RwLock<KubeSnapshot>>,
    dirty: Arc<Notify>,
    shutdown: watch::Receiver<bool>,
    map_selector: FMap,
) where
    T: KubeObject,
    FMap: Fn(&mut KubeSnapshot) -> &mut BTreeMap<ResourceKey, T> + Send + Sync + 'static,
{
    let map_selector = Arc::new(map_selector);
    tokio::spawn(async move {
        let s_list = Arc::clone(&snapshot);
        let d_list = Arc::clone(&dirty);
        let sel_list = Arc::clone(&map_selector);
        let s_ev = Arc::clone(&snapshot);
        let d_ev = Arc::clone(&dirty);
        let sel_ev = map_selector;
        let synced_once = AtomicBool::new(false);

        client
            .watch_loop::<T, _, _>(
                label,
                paths,
                optional_crd,
                move |items| {
                    let mut guard = s_list.write();
                    let map = sel_list(&mut guard);
                    map.clear();
                    for item in items {
                        let key = ResourceKey::from_meta(item.meta());
                        map.insert(key, item);
                    }
                    drop(guard);
                    if !synced_once.swap(true, Ordering::AcqRel) {
                        if let Some(counter) = &initial_sync_counter {
                            counter.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    d_list.notify_one();
                },
                move |action| {
                    let mut guard = s_ev.write();
                    let map = sel_ev(&mut guard);
                    match action {
                        WatchAction::Apply(item) => {
                            let key = ResourceKey::from_meta(item.meta());
                            map.insert(key, item);
                        }
                        WatchAction::Delete(item) => {
                            let key = ResourceKey::from_meta(item.meta());
                            map.remove(&key);
                        }
                    }
                    drop(guard);
                    d_ev.notify_one();
                },
                shutdown,
            )
            .await;
    });
}

pub(crate) fn config_fingerprint(cfg: &crate::config::GatewayConfig) -> Option<Vec<u8>> {
    use sha2::{Digest, Sha256};
    // Convert via `serde_json::Value` (BTreeMap keys) so HashMap fields serialize deterministically.
    let val = serde_json::to_value(cfg).ok()?;
    let bytes = serde_json::to_vec(&val).ok()?;
    let mut hasher = Sha256::new();
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(&bytes);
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

fn cert_fingerprint(certs: &[crate::tls::PemCertEntry]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for c in certs {
        hasher.update((c.hosts.len() as u64).to_be_bytes());
        for h in &c.hosts {
            hasher.update(h.as_bytes());
            hasher.update([0u8]);
        }
        hasher.update([u8::from(c.default)]);
        hasher.update((c.cert_pem.len() as u64).to_be_bytes());
        hasher.update(&c.cert_pem);
        hasher.update((c.key_pem.len() as u64).to_be_bytes());
        hasher.update(&c.key_pem);
    }
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;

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
                )],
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
                )],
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
                    )],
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
}
