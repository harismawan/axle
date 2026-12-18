//! Background ACME certificate manager: loads stored/static/migrated certificates,
//! reconciles newly discovered Pangolin domains, renews expiring certificates, and
//! atomically hot-swaps Axle's `SniCertResolver` + `TlsAcceptorHolder` + `PerHostTlsConfig`.

use crate::acme::challenge::AcmeChallengeStore;
use crate::acme::client::AcmeClient;
use crate::acme::dns::Dns01Provider;
use crate::acme::storage::{parse_cert_metadata, AcmeStorage, StoredAccountMeta, StoredCert};
use crate::proxy::l7::client::UpstreamClient;
use crate::server::TlsAcceptorHolder;
use crate::tls::{
    build_tls_acceptor_with_resolver_and_options, PemCertEntry, PerHostTlsConfig, SniCertResolver,
    TlsServerOptions,
};
use arc_swap::ArcSwap;
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};
use tracing::{debug, info, warn};

const RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60); // 1 hour
const FAILURE_BACKOFF_INITIAL: Duration = Duration::from_secs(60);
const FAILURE_BACKOFF_MAX: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct AcmeManagerConfig {
    /// Whether TLS is active on the primary listener at all (false in `--no-tls` mode).
    pub tls_enabled: bool,
    pub enabled: bool,
    pub email: String,
    pub directory_url: String,
    pub storage_dir: PathBuf,
    pub dns_provider: Option<Dns01Provider>,
    pub static_cert_path: Option<PathBuf>,
    pub static_key_path: Option<PathBuf>,
    pub import_traefik_acme: Option<PathBuf>,
}

/// Desired TLS domain set (e.g. exact `["app.example.com"]` or wildcard `["*.example.com", "example.com"]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DesiredCertOrder {
    pub main: String,
    pub sans: Vec<String>,
}

impl DesiredCertOrder {
    pub fn all_domains(&self) -> Vec<String> {
        let mut out = vec![self.main.clone()];
        for s in &self.sans {
            if !out.contains(s) {
                out.push(s.clone());
            }
        }
        out
    }
}

type PerHostTlsCallback = Arc<dyn Fn(Option<Arc<PerHostTlsConfig>>) + Send + Sync>;

pub struct AcmeManager {
    cfg: AcmeManagerConfig,
    storage: Option<AcmeStorage>,
    challenge_store: Arc<AcmeChallengeStore>,
    tls_holder: TlsAcceptorHolder,
    sni_resolver: Arc<ArcSwap<SniCertResolver>>,
    live_tls_options: Arc<ArcSwap<TlsServerOptions>>,
    tls_gen: Arc<AtomicU64>,
    /// Keyed by unique cert fingerprint (`__static__:<fp>` for static certs) to avoid SAN[0] collisions.
    certs: RwLock<BTreeMap<String, StoredCert>>,
    desired_orders: RwLock<BTreeSet<DesiredCertOrder>>,
    host_mtls: RwLock<Vec<(String, Vec<String>, bool)>>,
    tls_options: RwLock<TlsServerOptions>,
    notify: Notify,
    on_tls_updated: RwLock<Option<PerHostTlsCallback>>,
}

impl AcmeManager {
    pub fn new(
        cfg: AcmeManagerConfig,
        challenge_store: Arc<AcmeChallengeStore>,
        tls_holder: TlsAcceptorHolder,
    ) -> std::io::Result<Arc<Self>> {
        let storage = if cfg.tls_enabled && cfg.enabled {
            let st = AcmeStorage::new(cfg.storage_dir.clone())?;
            let traefik_path = cfg
                .import_traefik_acme
                .clone()
                .unwrap_or_else(|| cfg.storage_dir.join("acme.json"));
            if traefik_path.exists() {
                st.import_traefik_acme_json(&traefik_path);
            }
            Some(st)
        } else {
            None
        };

        let mut initial_certs = BTreeMap::new();
        if let Some(ref st) = storage {
            for cert in st.load_all_certs() {
                if !cert.is_expired() {
                    initial_certs.insert(cert.fingerprint.clone(), cert);
                }
            }
        }
        if cfg.tls_enabled {
            if let (Some(cert_path), Some(key_path)) = (&cfg.static_cert_path, &cfg.static_key_path)
            {
                match (std::fs::read(cert_path), std::fs::read(key_path)) {
                    (Ok(cert_pem), Ok(key_pem)) => match parse_cert_metadata(&cert_pem, &key_pem) {
                        Ok(cert) => {
                            info!(
                                cert = %cert_path.display(),
                                sans = ?cert.sans,
                                "loaded static TLS certificate"
                            );
                            initial_certs.insert(format!("__static__:{}", cert.fingerprint), cert);
                        }
                        Err(e) => warn!(error = %e, "failed to parse static TLS certificate"),
                    },
                    (Err(e), _) | (_, Err(e)) => {
                        warn!(error = %e, "failed to read static TLS cert/key files");
                    }
                }
            }
        }

        let mgr = Arc::new(Self {
            cfg,
            storage,
            challenge_store,
            tls_holder,
            sni_resolver: Arc::new(ArcSwap::from_pointee(SniCertResolver::empty())),
            live_tls_options: Arc::new(ArcSwap::from_pointee(TlsServerOptions::default())),
            tls_gen: Arc::new(AtomicU64::new(0)),
            certs: RwLock::new(initial_certs),
            desired_orders: RwLock::new(BTreeSet::new()),
            host_mtls: RwLock::new(Vec::new()),
            tls_options: RwLock::new(TlsServerOptions::default()),
            notify: Notify::new(),
            on_tls_updated: RwLock::new(None),
        });
        if mgr.cfg.tls_enabled {
            mgr.rebuild_tls_acceptor();
            mgr.sync_traefik_acme_json_blocking();
        }
        Ok(mgr)
    }

    fn snapshot_active_acme_certs(&self) -> Vec<StoredCert> {
        let certs_guard = self.certs.read();
        certs_guard
            .iter()
            .filter(|(k, c)| !k.starts_with("__static__:") && !c.is_expired())
            .map(|(_, c)| c.clone())
            .collect()
    }

    fn sync_traefik_acme_json_blocking(&self) {
        let Some(ref storage) = self.storage else {
            return;
        };
        let active_acme = self.snapshot_active_acme_certs();
        if active_acme.is_empty() {
            return;
        }
        let acme_json_path = storage.dir().join("acme.json");
        let refs: Vec<&StoredCert> = active_acme.iter().collect();
        if let Err(e) = storage.sync_traefik_acme_json(&acme_json_path, &refs) {
            warn!(
                path = %acme_json_path.display(),
                error = %e,
                "failed to sync ACME certificates to Traefik acme.json"
            );
        }
    }

    async fn sync_traefik_acme_json_async(&self) {
        let Some(storage) = self.storage.clone() else {
            return;
        };
        let active_acme = self.snapshot_active_acme_certs();
        if active_acme.is_empty() {
            return;
        }
        let acme_json_path = storage.dir().join("acme.json");
        let res = tokio::task::spawn_blocking(move || {
            let refs: Vec<&StoredCert> = active_acme.iter().collect();
            storage.sync_traefik_acme_json(&acme_json_path, &refs)
        })
        .await;
        match res {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                warn!(
                    error = %e,
                    "failed to sync ACME certificates to Traefik acme.json"
                );
            }
            Err(e) => {
                warn!(
                    error = %e,
                    "blocking task panicked while syncing ACME certificates to Traefik acme.json"
                );
            }
        }
    }

    pub fn set_per_host_tls_callback<F>(&self, cb: F)
    where
        F: Fn(Option<Arc<PerHostTlsConfig>>) + Send + Sync + 'static,
    {
        *self.on_tls_updated.write() = Some(Arc::new(cb));
    }

    pub fn sni_resolver_holder(&self) -> Arc<ArcSwap<SniCertResolver>> {
        Arc::clone(&self.sni_resolver)
    }

    pub fn tls_options_holder(&self) -> Arc<ArcSwap<TlsServerOptions>> {
        Arc::clone(&self.live_tls_options)
    }

    pub fn tls_generation(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.tls_gen)
    }

    /// Update the desired TLS domains and per-host mTLS CA map from a reconciled Pangolin config.
    pub fn update_desired(
        &self,
        orders: BTreeSet<DesiredCertOrder>,
        mtls_hosts: Vec<(String, Vec<String>, bool)>,
    ) {
        self.update_desired_with_options(orders, mtls_hosts, None);
    }

    /// Update desired TLS domains, per-host mTLS CA map, and optional default `TlsServerOptions`
    /// (`minVersion` / `curvePreferences` from Traefik `tls.options.default`).
    pub fn update_desired_with_options(
        &self,
        orders: BTreeSet<DesiredCertOrder>,
        mtls_hosts: Vec<(String, Vec<String>, bool)>,
        tls_options: Option<TlsServerOptions>,
    ) {
        if !self.cfg.tls_enabled {
            return;
        }
        let mtls_changed = {
            let mut guard = self.host_mtls.write();
            if *guard != mtls_hosts {
                *guard = mtls_hosts;
                true
            } else {
                false
            }
        };
        let opts_changed = if let Some(new_opts) = tls_options {
            let mut guard = self.tls_options.write();
            if *guard != new_opts {
                *guard = new_opts;
                true
            } else {
                false
            }
        } else {
            false
        };
        let orders_changed = {
            let mut guard = self.desired_orders.write();
            if *guard != orders {
                *guard = orders;
                true
            } else {
                false
            }
        };
        if mtls_changed || opts_changed {
            self.rebuild_tls_acceptor();
        }
        if orders_changed && self.cfg.enabled {
            self.notify.notify_one();
        }
    }

    /// Build the latest `SniCertResolver` + `TlsAcceptor` + optional `PerHostTlsConfig` and
    /// atomically swap them into live listeners. Never clobbers an active healthy `tls_holder`
    /// with an empty resolver on error, and isolates per-host mTLS CA failures fail-closed.
    pub fn rebuild_tls_acceptor(&self) -> Option<Arc<PerHostTlsConfig>> {
        if !self.cfg.tls_enabled {
            return None;
        }

        let certs_guard = self.certs.read();
        let mtls_guard = self.host_mtls.read();

        // Filter out expired certs and prefer newest `not_after_unix` first when claiming SANs
        let mut active: Vec<(&String, &StoredCert)> = certs_guard
            .iter()
            .filter(|(_, c)| !c.is_expired())
            .collect();
        active.sort_by(|a, b| {
            let a_static = a.0.starts_with("__static__:");
            let b_static = b.0.starts_with("__static__:");
            b.1.not_after_unix
                .cmp(&a.1.not_after_unix)
                .then_with(|| b_static.cmp(&a_static))
                .then_with(|| a.0.cmp(b.0))
        });

        let mut entries: Vec<PemCertEntry> = Vec::with_capacity(active.len());
        let mut seen_hosts: BTreeSet<String> = BTreeSet::new();
        let mut has_default = false;

        for (key, cert) in active {
            let mut hosts = Vec::new();
            for san in &cert.sans {
                if seen_hosts.insert(san.clone()) {
                    hosts.push(san.clone());
                }
            }
            let is_static = key.starts_with("__static__:");
            let is_default = if is_static && !has_default {
                has_default = true;
                true
            } else {
                false
            };
            if hosts.is_empty() && !is_default {
                // Only promote genuinely SAN-less certificates to default fallback; skip older
                // superseded certs whose SANs were already claimed by a newer certificate.
                if cert.sans.is_empty() && !has_default {
                    has_default = true;
                    entries.push(PemCertEntry {
                        hosts: vec![],
                        cert_pem: cert.cert_pem.clone(),
                        key_pem: cert.key_pem.clone(),
                        default: true,
                    });
                }
                continue;
            }
            entries.push(PemCertEntry {
                hosts,
                cert_pem: cert.cert_pem.clone(),
                key_pem: cert.key_pem.clone(),
                default: is_default,
            });
        }

        if !has_default {
            if let Some(first) = entries.first_mut() {
                first.default = true;
            }
        }

        let resolver = if entries.is_empty() {
            Arc::new(SniCertResolver::empty())
        } else {
            match SniCertResolver::from_pem_entries(&entries) {
                Ok(r) => Arc::new(r),
                Err(e) => {
                    warn!(
                        error = %e,
                        "failed to build SNI cert resolver; retrying per-entry to isolate invalid certs"
                    );
                    let mut valid_entries = Vec::new();
                    for entry in entries {
                        let probe = PemCertEntry {
                            hosts: entry.hosts.clone(),
                            cert_pem: entry.cert_pem.clone(),
                            key_pem: entry.key_pem.clone(),
                            default: entry.hosts.is_empty(),
                        };
                        if SniCertResolver::from_pem_entries(&[probe]).is_ok() {
                            valid_entries.push(entry);
                        }
                    }
                    let has_default = valid_entries.iter().any(|e| e.default);
                    if !has_default {
                        if let Some(first) = valid_entries.first_mut() {
                            first.default = true;
                        }
                    }
                    match SniCertResolver::from_pem_entries(&valid_entries) {
                        Ok(r) => Arc::new(r),
                        Err(e2) => {
                            warn!(
                                error = %e2,
                                "no valid TLS certificates could be loaded; keeping previous live TLS acceptor"
                            );
                            return None;
                        }
                    }
                }
            }
        };

        let tls_opts = self.tls_options.read().clone();
        self.sni_resolver.store(Arc::clone(&resolver));
        self.live_tls_options.store(Arc::new(tls_opts.clone()));
        self.tls_gen.fetch_add(1, Ordering::Release);
        if let Ok(acceptor) =
            build_tls_acceptor_with_resolver_and_options(Arc::clone(&resolver), None, &tls_opts)
        {
            self.tls_holder.store(Arc::new(Some(acceptor)));
        }

        let per_host = if !mtls_guard.is_empty() || tls_opts.default_client_auth.is_some() {
            let ph =
                PerHostTlsConfig::build_fail_closed_with_options(resolver, &mtls_guard, &tls_opts);
            ph.has_mtls_hosts().then(|| Arc::new(ph))
        } else {
            None
        };

        if let Some(cb) = self.on_tls_updated.read().as_ref() {
            cb(per_host.clone());
        }
        per_host
    }

    fn is_order_covered(&self, order: &DesiredCertOrder) -> bool {
        let certs = self.certs.read();
        order.all_domains().iter().all(|needed| {
            certs
                .values()
                .any(|c| !c.needs_renewal() && cert_covers_domain(&c.sans, needed))
        })
    }

    /// Run the background ACME issuance and renewal worker until `shutdown` fires.
    pub async fn run_loop(
        self: Arc<Self>,
        http_client: UpstreamClient,
        mut shutdown: watch::Receiver<bool>,
    ) {
        if !self.cfg.tls_enabled || !self.cfg.enabled {
            return;
        }
        let Some(ref storage) = self.storage else {
            return;
        };

        let mut client: Option<AcmeClient> = None;
        let mut init_backoff: Option<(Instant, Duration)> = None;
        let mut backoff: HashMap<String, (Instant, Duration)> = HashMap::new();
        let mut renewal_tick = tokio::time::interval(RENEWAL_CHECK_INTERVAL);
        renewal_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let orders: Vec<DesiredCertOrder> =
                self.desired_orders.read().iter().cloned().collect();
            let any_uncovered = orders.iter().any(|o| !self.is_order_covered(o));
            if !any_uncovered {
                init_backoff = None;
            }
            // Prune backoff entries for removed or already-covered domains so `next_backoff_sleep`
            // never busy-polls every 1s after a failing domain is removed or covered by a wildcard/static cert.
            backoff.retain(|domain, _| {
                orders
                    .iter()
                    .any(|o| &o.main == domain && !self.is_order_covered(o))
            });
            let pending: Vec<DesiredCertOrder> = orders
                .into_iter()
                .filter(|o| {
                    if self.is_order_covered(o) {
                        return false;
                    }
                    if let Some((retry_at, _)) = backoff.get(&o.main) {
                        if Instant::now() < *retry_at {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            if !pending.is_empty() {
                if client.is_none()
                    && init_backoff.is_none_or(|(retry_at, _)| Instant::now() >= retry_at)
                {
                    match storage.load_or_create_account_key() {
                        Ok(key) => {
                            let thumbprint = key.jwk_thumbprint();
                            let existing_kid = storage
                                .load_account_meta()
                                .filter(|m| {
                                    m.directory_url == self.cfg.directory_url
                                        && (m.jwk_thumbprint.is_empty()
                                            || m.jwk_thumbprint == thumbprint)
                                })
                                .map(|m| m.kid);
                            match AcmeClient::init(
                                http_client.clone(),
                                &self.cfg.directory_url,
                                &self.cfg.email,
                                key,
                                existing_kid,
                            )
                            .await
                            {
                                Ok(c) => {
                                    let _ = storage.save_account_meta(&StoredAccountMeta {
                                        directory_url: c.directory_url().to_string(),
                                        email: self.cfg.email.clone(),
                                        kid: c.account_kid().to_string(),
                                        jwk_thumbprint: c.account_thumbprint(),
                                    });
                                    client = Some(c);
                                    init_backoff = None;
                                }
                                Err(e) => {
                                    let next_delay = init_backoff
                                        .map(|(_, d)| (d * 2).min(FAILURE_BACKOFF_MAX))
                                        .unwrap_or(FAILURE_BACKOFF_INITIAL);
                                    warn!(
                                        retry_in_secs = next_delay.as_secs(),
                                        error = %e,
                                        "failed to initialize ACME v2 client; backing off"
                                    );
                                    init_backoff = Some((Instant::now() + next_delay, next_delay));
                                }
                            }
                        }
                        Err(e) => {
                            let next_delay = init_backoff
                                .map(|(_, d)| (d * 2).min(FAILURE_BACKOFF_MAX))
                                .unwrap_or(FAILURE_BACKOFF_INITIAL);
                            warn!(
                                retry_in_secs = next_delay.as_secs(),
                                error = %e,
                                "failed to load/create ACME account key; backing off"
                            );
                            init_backoff = Some((Instant::now() + next_delay, next_delay));
                        }
                    }
                }

                if let Some(ref acme) = client {
                    let mut issued_any = false;
                    for order in pending {
                        if *shutdown.borrow() {
                            return;
                        }
                        let domains = order.all_domains();
                        debug!(domains = ?domains, "requesting ACME v2 certificate");
                        match acme
                            .issue_certificate(
                                &domains,
                                &self.challenge_store,
                                self.cfg.dns_provider.as_ref(),
                            )
                            .await
                        {
                            Ok((cert_pem, key_pem)) => {
                                // Validate cert + keypair match BEFORE persisting to disk so a corrupt
                                // ACME response can never overwrite a healthy certificate on disk.
                                match parse_cert_metadata(&cert_pem, &key_pem) {
                                    Ok(meta) => {
                                        if let Err(e) =
                                            storage.save_cert(&order.main, &cert_pem, &key_pem)
                                        {
                                            warn!(domain = %order.main, error = %e, "failed to persist issued ACME cert");
                                        }
                                        let mut certs_w = self.certs.write();
                                        let new_fp = meta.fingerprint.clone();
                                        let new_not_after = meta.not_after_unix;
                                        let new_sans = meta.sans.clone();
                                        certs_w.insert(new_fp.clone(), meta);
                                        // Prune expired or superseded certificates covered by the new cert
                                        certs_w.retain(|k, c| {
                                            if k == &new_fp || k.starts_with("__static__:") {
                                                return true;
                                            }
                                            if c.is_expired() {
                                                return false;
                                            }
                                            let superseded = !c.sans.is_empty()
                                                && c.not_after_unix <= new_not_after
                                                && c.sans.iter().all(|s| new_sans.contains(s));
                                            !superseded
                                        });
                                        backoff.remove(&order.main);
                                        issued_any = true;
                                    }
                                    Err(e) => {
                                        let next_delay = backoff
                                            .get(&order.main)
                                            .map(|(_, d)| (*d * 2).min(FAILURE_BACKOFF_MAX))
                                            .unwrap_or(FAILURE_BACKOFF_INITIAL);
                                        warn!(
                                            domain = %order.main,
                                            retry_in_secs = next_delay.as_secs(),
                                            error = %e,
                                            "failed to parse newly issued ACME cert; keeping previous cert on disk and backing off"
                                        );
                                        backoff.insert(
                                            order.main.clone(),
                                            (Instant::now() + next_delay, next_delay),
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                let (next_delay, next_backoff_base) =
                                    if let Some(ra) = e.retry_after {
                                        let clamped =
                                            ra.clamp(Duration::from_secs(5), FAILURE_BACKOFF_MAX);
                                        // Reset exponential base so recovery right after a server
                                        // 429 Retry-After window does not inherit inflated backoff.
                                        (clamped, FAILURE_BACKOFF_INITIAL)
                                    } else {
                                        let d = backoff
                                            .get(&order.main)
                                            .map(|(_, d)| (*d * 2).min(FAILURE_BACKOFF_MAX))
                                            .unwrap_or(FAILURE_BACKOFF_INITIAL);
                                        (d, d)
                                    };
                                warn!(
                                    domains = ?domains,
                                    retry_in_secs = next_delay.as_secs(),
                                    error = %e,
                                    "ACME certificate issuance failed; backing off"
                                );
                                backoff.insert(
                                    order.main.clone(),
                                    (Instant::now() + next_delay, next_backoff_base),
                                );
                            }
                        }
                    }
                    if issued_any {
                        self.rebuild_tls_acceptor();
                        self.sync_traefik_acme_json_async().await;
                    }
                }
            }

            let next_backoff_sleep = backoff
                .values()
                .map(|(t, _)| t.saturating_duration_since(Instant::now()))
                .chain(init_backoff.map(|(t, _)| t.saturating_duration_since(Instant::now())))
                .min();

            tokio::select! {
                _ = shutdown.changed() => break,
                _ = self.notify.notified() => {}
                _ = renewal_tick.tick() => {}
                _ = async {
                    match next_backoff_sleep {
                        Some(d) => tokio::time::sleep(d.max(Duration::from_secs(1))).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {}
            }
        }
    }
}

fn cert_covers_domain(cert_sans: &[String], needed: &str) -> bool {
    let lower = needed.trim().trim_end_matches('.').to_ascii_lowercase();
    if cert_sans.iter().any(|s| s == &lower) {
        return true;
    }
    if !lower.starts_with("*.") {
        if let Some(dot) = lower.find('.') {
            if dot > 0 {
                let wild = format!("*.{}", &lower[dot + 1..]);
                if cert_sans.iter().any(|s| s == &wild) {
                    return true;
                }
            }
        }
    }
    false
}
