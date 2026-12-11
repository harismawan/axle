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
use crate::proxy::GatewayState;
use crate::server::{run_server_with_tls_holder, TlsAcceptorHolder};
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
    let handles = spawn_kube_reconciler(client, cfg, stop_rx);

    run_server_with_tls_holder(
        Arc::clone(&handles.state_holder),
        Arc::clone(&handles.tls_holder),
        async move {
            shutdown.await;
            let _ = stop_tx.send(true);
        },
    )
    .await
}

/// Spawn Kubernetes API watchers, leader election, debounced hot-swap reconciler, and a dedicated
/// non-blocking status-patching worker returning live `ArcSwap<GatewayState>` + `TlsAcceptorHolder`.
pub fn spawn_kube_reconciler(
    client: KubeClient,
    cfg: KubeControllerConfig,
    shutdown: watch::Receiver<bool>,
) -> KubeControllerHandles {
    let empty_initial = translate_snapshot(&KubeSnapshot::default(), &cfg);
    let initial_state = GatewayState::from_config(&empty_initial.config)
        .expect("initial empty kube GatewayState must compile");
    // Gate `/__ready` (503) until initial core + primary resource LISTs have synced and reconciled
    initial_state.metrics.set_ready(false);
    let state_holder = Arc::new(ArcSwap::from_pointee(initial_state));

    // Dedicated TLS mode when `--tls`, `--http-listen`, or `server.tls` is configured:
    // initialize with an empty SniCertResolver so the HTTPS port never speaks plaintext HTTP.
    let tls_mode = cfg.tls_enabled || cfg.server.http_listen.is_some() || cfg.server.tls.is_some();
    let initial_acceptor = if tls_mode {
        let resolver = Arc::new(SniCertResolver::empty());
        Some(
            build_tls_acceptor_with_resolver(
                resolver,
                cfg.server.tls.as_ref().and_then(|t| t.client_auth.as_ref()),
            )
            .expect("empty SniCertResolver acceptor must build"),
        )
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
    if cfg.leader_election {
        let le_client = client.clone();
        let le_ns = cfg.lease_namespace.clone();
        let le_name = cfg.lease_name.clone();
        let le_id = cfg.holder_identity.clone();
        let le_flag = Arc::clone(&is_leader);
        let le_shutdown = shutdown.clone();
        tokio::spawn(async move {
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
    } else {
        // Keep sender alive in status worker so `leader_rx.changed()` never observes Closed
        std::mem::forget(leader_tx);
    }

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
        let gw_sync = if !optional {
            required_syncs.fetch_add(3, Ordering::AcqRel);
            Some(Arc::clone(&required_syncs))
        } else {
            None
        };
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
            gw_sync,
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
            None,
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
            None,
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

            let snap_clone = snapshot.read().clone();
            let translated = translate_snapshot(&snap_clone, &cfg);

            // 1. Update SNI TLS acceptor atomically when certificates changed
            if tls_mode {
                let fp = cert_fingerprint(&translated.pem_certs);
                if fp != last_cert_fingerprint {
                    let resolver_res = if translated.pem_certs.is_empty() {
                        Ok(SniCertResolver::empty())
                    } else {
                        SniCertResolver::from_pem_entries(&translated.pem_certs)
                    };
                    match resolver_res.and_then(|r| {
                        build_tls_acceptor_with_resolver(
                            Arc::new(r),
                            cfg.server.tls.as_ref().and_then(|t| t.client_auth.as_ref()),
                        )
                    }) {
                        Ok(acceptor) => {
                            rec_tls.store(Arc::new(Some(acceptor)));
                            last_cert_fingerprint = fp;
                            info!(
                                cert_count = translated.pem_certs.len(),
                                "k8s reconciler updated SNI TLS certificates"
                            );
                        }
                        Err(err) => {
                            error!(
                                error = %err,
                                "k8s reconciler failed to build TLS acceptor; keeping previous certs"
                            );
                        }
                    }
                }
            }

            // 2. Compile and atomically swap GatewayState (carrying over unchanged pools/breakers/RLs)
            let current = rec_state.load();
            match GatewayState::from_config_reloading(&translated.config, &current) {
                Ok(new_state) => {
                    let ep_count = new_state.config.endpoints.len();
                    let has_default = new_state.config.default_backend.is_some();
                    rec_state.store(Arc::new(new_state));
                    debug!(
                        endpoints = ep_count,
                        default_backend = has_default,
                        "k8s reconciler swapped live GatewayState"
                    );
                }
                Err(err) => {
                    error!(
                        error = %err,
                        "k8s reconciler failed to compile GatewayState; keeping previous routing table"
                    );
                }
            }

            // Mark `/__ready` healthy once all required initial LISTs have completed and reconciled
            if !marked_ready && rec_syncs.load(Ordering::Acquire) == 0 {
                marked_ready = true;
                rec_state.load().metrics.set_ready(true);
                info!("k8s initial resource sync complete; /__ready is now healthy");
            }

            // 3. Publish latest status patches non-blockingly to the status worker
            let _ = status_tx.send(Arc::new(translated.status_patches));
            rec_done.notify_waiters();
        }
    });

    KubeControllerHandles {
        state_holder,
        tls_holder,
        is_leader,
        reconciled,
    }
}

async fn run_status_worker(
    client: KubeClient,
    mut status_rx: watch::Receiver<Arc<Vec<StatusPatch>>>,
    mut leader_rx: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut last_status_cache: HashMap<String, serde_json::Value> = HashMap::new();
    // Track `(status_path, condition_key) -> (status_val, rfc3339_transition_time)`
    let mut transition_times: HashMap<(String, String), (String, String)> = HashMap::new();
    let mut was_leader = *leader_rx.borrow();

    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            res = status_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
            res = leader_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
        }

        let is_leader = *leader_rx.borrow();
        if !is_leader {
            if was_leader {
                last_status_cache.clear();
            }
            was_leader = false;
            continue;
        }
        if !was_leader {
            // Freshly acquired leadership -> clear cache so all statuses are re-synchronized
            last_status_cache.clear();
            was_leader = true;
        }

        let patches = Arc::clone(&*status_rx.borrow());
        let active_paths: HashSet<&str> = patches.iter().map(|p| p.status_path.as_str()).collect();
        last_status_cache.retain(|k, _| active_paths.contains(k.as_str()));
        transition_times.retain(|(p, _), _| active_paths.contains(p.as_str()));

        for patch in patches.iter() {
            if *shutdown.borrow() || !*leader_rx.borrow() {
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
                res = client.patch_status(&patch.status_path, &body) => res,
            };
            match patch_res {
                Ok(()) => {
                    last_status_cache.insert(patch.status_path.clone(), body);
                }
                Err(err) => {
                    warn!(
                        path = %patch.status_path,
                        error = %err,
                        "failed to patch Kubernetes resource status"
                    );
                }
            }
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
                let next_scope = format!("{scope}[{idx}]");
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
