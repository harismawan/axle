//! Background ACME certificate manager: loads stored/static/migrated certificates,
//! reconciles newly discovered Pangolin domains, renews expiring certificates, and
//! atomically hot-swaps Axle's `SniCertResolver` + `TlsAcceptorHolder` + `PerHostTlsConfig`.

use crate::acme::challenge::AcmeChallengeStore;
use crate::acme::client::{AcmeChallengeType, AcmeClient, AcmeIssueOptions};
use crate::acme::crypto::AcmeEabConfig;
use crate::acme::dns::{Dns01Provider, DEFAULT_DNS_PROPAGATION_DELAY};
use crate::acme::storage::{
    export_traefik_acme_json, parse_cert_metadata, san_list_covers_domain, unix_now, AcmeStorage,
    StoredAccountMeta, StoredCert, RENEWAL_WINDOW,
};
use crate::core::storage;
use crate::proxy::l7::client::UpstreamClient;
use crate::server::TlsAcceptorHolder;
use crate::tls::{
    build_rejecting_tls_acceptor, build_tls_acceptor_with_client_cas, local_client_ca_files,
    read_bounded_private_key_file, read_bounded_tls_file, same_host_tls_entries, ClientCaFiles,
    PemCertEntry, PerHostTlsConfig, PerHostTlsEntry, SniCertResolver, TlsGeneration,
    TlsServerOptions, MAX_TLS_FILE_BYTES,
};
use arc_swap::ArcSwap;
use parking_lot::{Mutex, MutexGuard, RwLock};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};
use tracing::{debug, info, warn};

const RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60); // 1 hour
/// A certificate that was replaced in the configuration but is still served stands in for its hosts
/// until it has this long left, or a third of its lifetime. That is enough to order an ACME
/// certificate for them, and no order is made while the operator is still replacing files.
const HELD_CERT_RESERVE: Duration = Duration::from_secs(24 * 60 * 60);
const FAILURE_BACKOFF_INITIAL: Duration = Duration::from_secs(60);
const FAILURE_BACKOFF_MAX: Duration = Duration::from_secs(3600);

#[derive(Clone)]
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
    /// Optional path to atomically export active ACME certs in Traefik v2/v3 `acme.json` format.
    pub export_traefik_acme: Option<PathBuf>,
    /// Default ACME challenge type (`auto`, `http01`, `tlsalpn01`, `dns01`).
    pub default_challenge: AcmeChallengeType,
    /// Per-`certificatesResolver` challenge overrides (`--acme-resolver NAME=CHALLENGE`).
    pub resolver_challenges: HashMap<String, AcmeChallengeType>,
    /// Whether the plain HTTP listener (port 80) is enabled (used by `Auto` challenge selection).
    pub http_listener_enabled: bool,
    /// Propagation wait after presenting a DNS-01 TXT record before triggering ACME validation.
    pub dns_propagation_delay: Duration,
    /// Optional ACME External Account Binding (EAB — RFC 8555 §7.3.4) credentials.
    pub eab: Option<AcmeEabConfig>,
}

impl std::fmt::Debug for AcmeManagerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeManagerConfig")
            .field("tls_enabled", &self.tls_enabled)
            .field("enabled", &self.enabled)
            .field("email", &self.email)
            .field(
                "directory_url",
                &crate::config::redact_configured_url(&self.directory_url),
            )
            .field("storage_dir", &self.storage_dir)
            .field("dns_provider", &self.dns_provider)
            .field("default_challenge", &self.default_challenge)
            .field("resolver_challenges", &self.resolver_challenges)
            .field("eab", &self.eab)
            .finish_non_exhaustive()
    }
}

impl Default for AcmeManagerConfig {
    fn default() -> Self {
        Self {
            tls_enabled: false,
            enabled: false,
            email: String::new(),
            directory_url: crate::acme::client::LETS_ENCRYPT_PRODUCTION.to_string(),
            storage_dir: PathBuf::from("/letsencrypt"),
            dns_provider: None,
            static_cert_path: None,
            static_key_path: None,
            import_traefik_acme: None,
            export_traefik_acme: None,
            default_challenge: AcmeChallengeType::Auto,
            resolver_challenges: HashMap::new(),
            http_listener_enabled: true,
            dns_propagation_delay: DEFAULT_DNS_PROPAGATION_DELAY,
            eab: None,
        }
    }
}

/// Desired TLS domain set (e.g. exact `["app.example.com"]` or wildcard `["*.example.com", "example.com"]`),
/// optionally tagged with a Traefik `certResolver` name for multi-resolver challenge routing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DesiredCertOrder {
    pub main: String,
    pub sans: Vec<String>,
    pub resolver: Option<String>,
}

/// Local TLS certificate/key file reference sourced strictly from trusted `@file` configuration
/// (`tls.certificates` or `tls.stores.default.defaultCertificate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTlsCertRef {
    pub cert_file: String,
    pub key_file: String,
    pub is_default: bool,
}

impl DesiredCertOrder {
    pub fn all_domains(&self) -> Vec<String> {
        let mut seen = HashSet::from([self.main.as_str()]);
        let mut out = vec![self.main.clone()];
        out.extend(self.sans.iter().filter(|s| seen.insert(s)).cloned());
        out
    }
}

/// `(cert_file, key_file)` of a configured certificate.
type CertPaths = (String, String);

impl FileTlsCertRef {
    fn paths(&self) -> CertPaths {
        (self.cert_file.clone(), self.key_file.clone())
    }

    /// Set `quiet` when checking the files over and over.
    fn load(&self, quiet: bool) -> Result<StoredCert, String> {
        let cert_pem = read_bounded_tls_file(
            &self.cert_file,
            "tls.certificates.certFile",
            MAX_TLS_FILE_BYTES,
        )
        .map_err(|e| e.to_string())?;
        let label = "tls.certificates.keyFile";
        let key_pem = if quiet {
            read_bounded_tls_file(&self.key_file, label, MAX_TLS_FILE_BYTES)
                .map(crate::util::ZeroizingBytes::new)
        } else {
            read_bounded_private_key_file(&self.key_file, label, MAX_TLS_FILE_BYTES)
        }
        .map_err(|e| e.to_string())?;
        parse_cert_metadata(&cert_pem, &key_pem)
    }
}

/// A certificate loaded from `@file` `tls.certificates` or `tls.stores.default.defaultCertificate`.
struct FileCert {
    cert_ref: FileTlsCertRef,
    cert: StoredCert,
    /// Not empty if the certificate is no longer configured, but still served because these new
    /// files cannot be loaded.
    held_for: BTreeSet<CertPaths>,
    /// Used to be the default of the store, and still acts as such because the new default cannot be
    /// loaded.
    stands_in_as_default: bool,
}

impl FileCert {
    fn is_held(&self) -> bool {
        !self.held_for.is_empty()
    }

    fn is_default(&self) -> bool {
        self.cert_ref.is_default || self.stands_in_as_default
    }
}

/// A configured certificate with the outcome of reading its files.
type LoadedCert = (FileTlsCertRef, Result<StoredCert, String>);

fn load_file_certs(configured: &[FileTlsCertRef]) -> Vec<LoadedCert> {
    let load = |r: &FileTlsCertRef| (r.clone(), r.load(false));
    configured.iter().map(load).collect()
}

#[derive(Default)]
struct FileCerts {
    configured: Vec<FileTlsCertRef>,
    served: Vec<FileCert>,
    /// Configured files that cannot be loaded, and why.
    failing: BTreeMap<CertPaths, String>,
    /// Counts the changes made to this, to notice them while reading files without a lock.
    revision: u64,
}

impl FileCerts {
    /// Use the certificates in `loaded` from now on. Files that could not be loaded, perhaps only
    /// because they are being replaced, leave the previous certificate in place: the one loaded from
    /// the same paths, or, for new paths, all those that the same update removed.
    fn replaced_by(&self, loaded: Vec<LoadedCert>) -> Self {
        let mut served = Vec::with_capacity(loaded.len());
        let mut failing = BTreeMap::new();
        let mut configured = Vec::with_capacity(loaded.len());
        for (cert_ref, outcome) in loaded {
            configured.push(cert_ref.clone());
            let paths = cert_ref.paths();
            let cert = match outcome {
                Ok(cert) => {
                    if self.failing.contains_key(&paths) {
                        info!(cert = %cert_ref.cert_file, "@file TLS certificate can be loaded again");
                    }
                    cert
                }
                Err(error) => {
                    let previous = self.served.iter().find(|c| c.cert_ref.paths() == paths);
                    if self.failing.get(&paths) != Some(&error) {
                        warn!(
                            cert = %cert_ref.cert_file,
                            key = %cert_ref.key_file,
                            error = %error,
                            keeps_previous = previous.is_some(),
                            "cannot load @file TLS certificate"
                        );
                    }
                    failing.insert(paths, error);
                    let Some(previous) = previous else {
                        continue;
                    };
                    previous.cert.clone()
                }
            };
            served.push(FileCert {
                cert_ref,
                cert,
                held_for: BTreeSet::new(),
                stands_in_as_default: false,
            });
        }
        let wants_default = configured.iter().any(|r| r.is_default);
        if wants_default && !served.iter().any(|f| f.cert_ref.is_default) {
            let mut previous = self.served.iter().filter(|f| f.is_default());
            let previous = previous.find_map(|old| {
                let paths = old.cert_ref.paths();
                served.iter().position(|f| f.cert_ref.paths() == paths)
            });
            if let Some(at) = previous {
                served[at].stands_in_as_default = true;
            }
        }

        let known: HashSet<CertPaths> = self.configured.iter().map(|r| r.paths()).collect();
        let current: HashSet<CertPaths> = configured.iter().map(|r| r.paths()).collect();
        for old in &self.served {
            if current.contains(&old.cert_ref.paths()) {
                continue;
            }
            // It waits for the files that this update brought, or, if it has been waiting already,
            // only if they replace some of those it waited for.
            let is_replaced = old.held_for.is_empty()
                || old.held_for.iter().any(|paths| !current.contains(paths));
            let held_for: BTreeSet<CertPaths> = failing
                .keys()
                .filter(|paths| {
                    old.held_for.contains(*paths) || is_replaced && !known.contains(*paths)
                })
                .cloned()
                .collect();
            if held_for.is_empty() {
                if !old.held_for.is_empty() {
                    info!(cert = %old.cert_ref.cert_file, "no longer serving the replaced TLS certificate");
                }
                continue;
            }
            if old.held_for.is_empty() {
                warn!(
                    cert = %old.cert_ref.cert_file,
                    sans = ?old.cert.sans,
                    waiting_for = ?held_for.iter().map(|(cert, _)| cert).collect::<Vec<_>>(),
                    "TLS certificate is no longer configured, but still served until the new files can be loaded"
                );
            }
            served.push(FileCert {
                cert_ref: old.cert_ref.clone(),
                cert: old.cert.clone(),
                held_for,
                stands_in_as_default: false,
            });
        }
        Self {
            configured,
            served,
            failing,
            revision: self.revision + 1,
        }
    }

    fn serves_the_same(&self, other: &Self) -> bool {
        self.served.len() == other.served.len()
            && self.served.iter().zip(&other.served).all(|(a, b)| {
                a.is_default() == b.is_default()
                    && a.is_held() == b.is_held()
                    && a.cert.fingerprint == b.cert.fingerprint
                    && a.cert.cert_pem == b.cert.cert_pem
            })
    }
}

/// Read the client CA files again, or go on with what is in use of `configured` ones if the storage does
/// not answer. What is left of others may be outdated.
fn read_client_cas(configured: &BTreeSet<String>, live: &TlsGeneration) -> ClientCaFiles<'static> {
    let in_use = configured.iter();
    let in_use = in_use.filter_map(|path| Some((path.clone(), live.client_ca(path)?)));
    ClientCaFiles::with_last_known(in_use.collect())
}

fn client_cas_changed(
    configured: &BTreeSet<String>,
    live: &TlsGeneration,
    files: &ClientCaFiles<'_>,
) -> bool {
    let has_changed = |path: &String| files.contents(path) != live.client_ca(path);
    configured.iter().any(has_changed)
}

type PerHostTlsCallback = Arc<dyn Fn(Option<Arc<PerHostTlsConfig>>) + Send + Sync>;

pub struct AcmeManager {
    cfg: AcmeManagerConfig,
    storage: Option<AcmeStorage>,
    challenge_store: Arc<AcmeChallengeStore>,
    tls_holder: TlsAcceptorHolder,
    sni_resolver: Arc<ArcSwap<SniCertResolver>>,
    tls_generation: Arc<ArcSwap<TlsGeneration>>,
    /// Keyed by unique cert fingerprint (`__static__:<fp>` for CLI static certs) to avoid SAN[0] collisions.
    certs: RwLock<BTreeMap<String, StoredCert>>,
    file_certs: RwLock<FileCerts>,
    /// When the first of the certificates in the live resolver expires, in Unix seconds.
    live_until: AtomicU64,
    /// When the worker expects the next order to become due, in Unix seconds.
    next_due: AtomicU64,
    desired_orders: RwLock<BTreeSet<DesiredCertOrder>>,
    host_tls_entries: RwLock<Vec<PerHostTlsEntry>>,
    tls_options: RwLock<TlsServerOptions>,
    /// The configured local client CA files. Held while rebuilding the TLS state, so a slower rebuild
    /// cannot bring back CAs that a later one has dropped, and while replacing the settings a rebuild
    /// reads, so it never sees half of them. Always locked before the locks of those settings.
    client_cas: Mutex<BTreeSet<String>>,
    notify: Notify,
    on_tls_updated: RwLock<Option<PerHostTlsCallback>>,
    orders_ok: AtomicU64,
    orders_err: AtomicU64,
    /// An export that failed at startup, for the worker.
    due_export: Mutex<Option<DueExport>>,
}

impl AcmeManager {
    /// The ACME storage, after importing from Traefik, and the certificates in it along with the static
    /// one. Fails if the storage of any of these does not answer.
    fn load_stored_certs(
        cfg: &AcmeManagerConfig,
    ) -> std::io::Result<(Option<AcmeStorage>, BTreeMap<String, StoredCert>)> {
        let storage = if cfg.tls_enabled && cfg.enabled {
            let st = AcmeStorage::new(cfg.storage_dir.clone())?;
            let traefik_path = cfg
                .import_traefik_acme
                .clone()
                .unwrap_or_else(|| cfg.storage_dir.join("acme.json"));
            // Avoid re-importing our own export file over already-present native `certs/`
            // when `--import-traefik-acme` was not explicitly set.
            let skip_default_import = cfg.import_traefik_acme.is_none()
                && cfg
                    .export_traefik_acme
                    .as_ref()
                    .is_some_and(|exp| paths_equivalent(exp, &traefik_path))
                && !st.load_all_certs()?.is_empty();
            if !skip_default_import {
                st.import_traefik_acme_json(&traefik_path)?;
            }
            Some(st)
        } else {
            None
        };

        let mut initial_certs = BTreeMap::new();
        if let Some(ref st) = storage {
            for cert in st.load_all_certs()? {
                if !cert.is_expired() {
                    initial_certs.insert(cert.fingerprint.clone(), cert);
                }
            }
        }
        if cfg.tls_enabled {
            if let (Some(cert_path), Some(key_path)) = (&cfg.static_cert_path, &cfg.static_key_path)
            {
                let cert_res = crate::util::read_bounded_regular_file(
                    cert_path,
                    "static_cert",
                    MAX_TLS_FILE_BYTES as u64,
                    true,
                );
                let key_res = crate::tls::read_bounded_private_key_file(
                    key_path,
                    "static_key",
                    MAX_TLS_FILE_BYTES,
                );
                match (cert_res, key_res) {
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
                    (Err(e), _) | (_, Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                        return Err(e);
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        warn!(error = %e, "failed to read static TLS cert/key files");
                    }
                }
            }
        }
        Ok((storage, initial_certs))
    }

    pub fn new(
        cfg: AcmeManagerConfig,
        challenge_store: Arc<AcmeChallengeStore>,
        tls_holder: TlsAcceptorHolder,
    ) -> std::io::Result<Arc<Self>> {
        // None of this is read again later, so wait for storage that is slow to come up.
        let (storage, initial_certs) = storage::retry_for(storage::PATIENCE_AT_STARTUP, || {
            Self::load_stored_certs(&cfg)
        })?;

        let mgr = Arc::new(Self {
            cfg,
            storage,
            challenge_store,
            tls_holder,
            sni_resolver: Arc::new(ArcSwap::from_pointee(SniCertResolver::empty())),
            tls_generation: Arc::default(),
            certs: RwLock::new(initial_certs),
            file_certs: RwLock::default(),
            live_until: AtomicU64::new(u64::MAX),
            next_due: AtomicU64::new(u64::MAX),
            desired_orders: RwLock::new(BTreeSet::new()),
            host_tls_entries: RwLock::new(Vec::new()),
            tls_options: RwLock::new(TlsServerOptions::default()),
            client_cas: Mutex::default(),
            notify: Notify::new(),
            on_tls_updated: RwLock::new(None),
            orders_ok: AtomicU64::new(0),
            orders_err: AtomicU64::new(0),
            due_export: Mutex::default(),
        });
        if mgr.cfg.tls_enabled {
            mgr.rebuild_tls_acceptor();
            let mut is_exported = mgr.sync_traefik_acme_json_blocking();
            if mgr.cfg.enabled && mgr.has_active_acme_certs() {
                let saved_kid = mgr
                    .storage
                    .as_ref()
                    .and_then(|s| s.load_account_meta())
                    .map(|m| m.kid);
                is_exported &= mgr.maybe_export_traefik_acme(saved_kid.as_deref());
                *mgr.due_export.lock() = (!is_exported).then(|| DueExport::now(saved_kid));
            }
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

    fn has_active_acme_certs(&self) -> bool {
        self.certs
            .read()
            .iter()
            .any(|(k, c)| !k.starts_with("__static__:") && !c.is_expired())
    }

    /// Resolve which ACME challenge type to use for a given Traefik `certResolver` name.
    pub fn challenge_for_resolver(&self, resolver: Option<&str>) -> AcmeChallengeType {
        if let Some(name) = resolver.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(&ch) = self.cfg.resolver_challenges.get(name) {
                return ch;
            }
            if let Some((_, &ch)) = self
                .cfg
                .resolver_challenges
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
            {
                return ch;
            }
        }
        self.cfg.default_challenge
    }

    fn default_export_resolver_name(&self) -> String {
        if self.cfg.resolver_challenges.contains_key("letsencrypt") {
            return "letsencrypt".to_string();
        }
        self.cfg
            .resolver_challenges
            .keys()
            .min()
            .cloned()
            .unwrap_or_else(|| "letsencrypt".to_string())
    }

    /// Tells whether it succeeded, or there was nothing to do.
    fn sync_traefik_acme_json_blocking(&self) -> bool {
        let Some(ref storage) = self.storage else {
            return true;
        };
        let active_acme = self.snapshot_active_acme_certs();
        if active_acme.is_empty() {
            return true;
        }
        let acme_json_path = storage.dir().join("acme.json");
        let refs: Vec<&StoredCert> = active_acme.iter().collect();
        let synced = storage.sync_traefik_acme_json(&acme_json_path, &refs);
        if let Err(e) = &synced {
            warn!(
                path = %acme_json_path.display(),
                error = %e,
                "failed to sync ACME certificates to Traefik acme.json"
            );
        }
        synced.is_ok()
    }

    /// Bring `acme.json` files up to date if that is due, and set when to try it again if it fails.
    async fn export_if_due(&self, due: &mut Option<DueExport>) {
        let Some(DueExport { at, delay, kid }) = due else {
            return;
        };
        if Instant::now() < *at {
            return;
        }
        if self.sync_and_export_traefik_acme_async(kid.clone()).await {
            *due = None;
        } else {
            *delay = (*delay * 2).clamp(FAILURE_BACKOFF_INITIAL, FAILURE_BACKOFF_MAX);
            *at = Instant::now() + *delay;
        }
    }

    /// Tells whether everything succeeded.
    async fn sync_and_export_traefik_acme_async(&self, account_kid: Option<String>) -> bool {
        let storage = self.storage.clone();
        let export_path = self.cfg.export_traefik_acme.clone();
        if storage.is_none() && export_path.is_none() {
            return true;
        }
        let active_acme = self.snapshot_active_acme_certs();
        let default_res = self.default_export_resolver_name();
        let email = self.cfg.email.clone();
        let res = tokio::task::spawn_blocking(move || {
            let refs: Vec<&StoredCert> = active_acme.iter().collect();
            let mut is_complete = true;
            let storage_acme_path = storage.as_ref().map(|st| st.dir().join("acme.json"));
            let export_same_as_storage = match (&storage_acme_path, &export_path) {
                (Some(sp), Some(ep)) => paths_equivalent(sp, ep),
                _ => false,
            };
            if export_same_as_storage {
                if let Some(ref exp_path) = export_path {
                    if !refs.is_empty() || !exp_path.exists() {
                        if let Err(e) = export_traefik_acme_json(
                            exp_path,
                            &default_res,
                            &email,
                            account_kid.as_deref(),
                            &refs,
                        ) {
                            warn!(
                                path = %exp_path.display(),
                                error = %e,
                                "failed to sync/export ACME certificates to Traefik acme.json"
                            );
                            is_complete = false;
                        }
                    }
                }
                return is_complete;
            }
            if let (Some(st), Some(ref acme_path)) = (&storage, &storage_acme_path) {
                if !refs.is_empty() {
                    if let Err(e) = st.sync_traefik_acme_json(acme_path, &refs) {
                        warn!(
                            path = %acme_path.display(),
                            error = %e,
                            "failed to sync ACME certificates to Traefik acme.json"
                        );
                        is_complete = false;
                    }
                }
            }
            if let Some(ref exp_path) = export_path {
                if refs.is_empty() && exp_path.exists() {
                    debug!(
                        path = %exp_path.display(),
                        "skipping Traefik acme.json export with zero active ACME certs to preserve existing file"
                    );
                } else if let Err(e) = export_traefik_acme_json(
                    exp_path,
                    &default_res,
                    &email,
                    account_kid.as_deref(),
                    &refs,
                ) {
                    warn!(
                        path = %exp_path.display(),
                        error = %e,
                        "failed to export ACME certificates to Traefik acme.json"
                    );
                    is_complete = false;
                }
            }
            is_complete
        })
        .await;
        res.unwrap_or_else(|e| {
            warn!(
                error = %e,
                "blocking task panicked while syncing/exporting Traefik acme.json"
            );
            false
        })
    }

    /// Tells whether it succeeded, or there was nothing to do.
    fn maybe_export_traefik_acme(&self, account_kid: Option<&str>) -> bool {
        let Some(ref export_path) = self.cfg.export_traefik_acme else {
            return true;
        };
        let active_acme = self.snapshot_active_acme_certs();
        if active_acme.is_empty() && export_path.exists() {
            debug!(
                path = %export_path.display(),
                "skipping Traefik acme.json export with zero active ACME certs to preserve existing file"
            );
            return true;
        }
        let default_res = self.default_export_resolver_name();
        let active_refs: Vec<&StoredCert> = active_acme.iter().collect();
        let exported = export_traefik_acme_json(
            export_path,
            &default_res,
            &self.cfg.email,
            account_kid,
            &active_refs,
        );
        match &exported {
            Ok(()) => {
                info!(
                    path = %export_path.display(),
                    certs = active_acme.len(),
                    "exported ACME certificates to Traefik acme.json"
                );
            }
            Err(e) => {
                warn!(
                    path = %export_path.display(),
                    error = %e,
                    "failed to export ACME certificates to Traefik acme.json"
                );
            }
        }
        exported.is_ok()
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

    pub fn tls_generation(&self) -> Arc<ArcSwap<TlsGeneration>> {
        Arc::clone(&self.tls_generation)
    }

    /// Snapshot cumulative ACME certificate order outcomes `(ok, error)`.
    pub fn order_stats(&self) -> (u64, u64) {
        (
            self.orders_ok.load(Ordering::Relaxed),
            self.orders_err.load(Ordering::Relaxed),
        )
    }

    /// Snapshot `(common_name, sans, not_after_unix)` for every currently active (non-expired)
    /// loaded certificate (ACME, CLI static, and `@file` `tls.certificates` / `tls.stores`),
    /// deduplicated by `(cn, joined_sans)` keeping the newest `not_after_unix` so Prometheus
    /// never sees duplicate label sets.
    pub fn active_certs_metadata(&self) -> Vec<(String, Vec<String>, u64)> {
        let mut dedup: BTreeMap<(String, String), (Vec<String>, u64)> = BTreeMap::new();
        let mut record_cert = |cert: &StoredCert| {
            if cert.is_expired() {
                return;
            }
            let cn = if cert.common_name.is_empty() {
                cert.main_domain.clone()
            } else {
                cert.common_name.clone()
            };
            let sans_joined = cert.sans.join(",");
            dedup
                .entry((cn, sans_joined))
                .and_modify(|(_, ts)| {
                    if cert.not_after_unix > *ts {
                        *ts = cert.not_after_unix;
                    }
                })
                .or_insert_with(|| (cert.sans.clone(), cert.not_after_unix));
        };
        {
            let certs_guard = self.certs.read();
            for cert in certs_guard.values() {
                record_cert(cert);
            }
        }
        {
            let file_certs_guard = self.file_certs.read();
            for file in &file_certs_guard.served {
                record_cert(&file.cert);
            }
        }
        dedup
            .into_iter()
            .map(|((cn, _), (sans, not_after))| (cn, sans, not_after))
            .collect()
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
        let base_opts = tls_options
            .clone()
            .unwrap_or_else(|| self.tls_options.read().clone());
        let host_entries: Vec<PerHostTlsEntry> = mtls_hosts
            .into_iter()
            .map(|(host, cas, req)| {
                let mut opts = base_opts.clone();
                opts.default_client_auth = Some((cas, req));
                PerHostTlsEntry {
                    host,
                    options: Arc::new(opts),
                }
            })
            .collect();
        let client_ca_files = host_entries
            .iter()
            .map(|entry| &*entry.options)
            .chain(tls_options.as_ref())
            .flat_map(local_client_ca_files)
            .cloned()
            .collect();
        self.update_desired_full(
            orders,
            host_entries,
            tls_options,
            Vec::new(),
            client_ca_files,
        );
    }

    /// Full TLS reconciliation update: desired ACME cert orders, per-host named `tls.options`,
    /// default `TlsServerOptions`, and `@file`-only `tls.certificates` / `tls.stores` references.
    ///
    /// `client_ca_files` lists every local client CA file used by any HTTP or TCP router. Changed
    /// contents rebuild the TLS state even if the options, which only hold the paths, are equal:
    /// this starts a new TLS generation for TCP routes, drops resumable sessions, and changes the
    /// policy hash that open HTTPS connections are checked against. Performs blocking file I/O.
    pub fn update_desired_full(
        &self,
        orders: BTreeSet<DesiredCertOrder>,
        host_tls_entries: Vec<PerHostTlsEntry>,
        tls_options: Option<TlsServerOptions>,
        file_tls_certs: Vec<FileTlsCertRef>,
        client_ca_files: BTreeSet<String>,
    ) {
        storage::pass(|| {
            self.update_desired_in_pass(
                orders,
                host_tls_entries,
                tls_options,
                file_tls_certs,
                client_ca_files,
            );
        });
    }

    fn update_desired_in_pass(
        &self,
        orders: BTreeSet<DesiredCertOrder>,
        host_tls_entries: Vec<PerHostTlsEntry>,
        tls_options: Option<TlsServerOptions>,
        file_tls_certs: Vec<FileTlsCertRef>,
        client_ca_files: BTreeSet<String>,
    ) {
        if !self.cfg.tls_enabled {
            return;
        }
        let (mut client_cas, loaded) = self.load_and_lock(&file_tls_certs);
        let file_certs_changed = self.replace_file_certs(loaded);
        let host_tls_changed = {
            let mut guard = self.host_tls_entries.write();
            if !same_host_tls_entries(&guard, &host_tls_entries) {
                *guard = host_tls_entries;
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
        let live = self.tls_generation.load_full();
        let files = read_client_cas(&client_cas, &live);
        *client_cas = client_ca_files;
        if file_certs_changed
            || host_tls_changed
            || opts_changed
            || client_cas_changed(&client_cas, &live, &files)
        {
            self.rebuild_with(&client_cas, &files);
        }
        drop(client_cas);
        self.wake_worker(orders_changed, file_certs_changed);
    }

    /// Let the ACME worker look at the orders again now. It sleeps until the next certificate is due,
    /// which these changes may have brought forward.
    fn wake_worker(&self, orders_changed: bool, file_certs_changed: bool) {
        if self.cfg.enabled && (orders_changed || file_certs_changed) {
            self.notify.notify_one();
        }
    }

    /// Read the certificate files and lock `client_cas`. The files are read before locking, so that a
    /// file system that does not answer cannot hold up a client CA change.
    fn load_and_lock(
        &self,
        configured: &[FileTlsCertRef],
    ) -> (MutexGuard<'_, BTreeSet<String>>, Vec<LoadedCert>) {
        let mut revision = self.file_certs.read().revision;
        loop {
            let loaded = load_file_certs(configured);
            let client_cas = self.client_cas.lock();
            let current = self.file_certs.read().revision;
            if current == revision {
                return (client_cas, loaded);
            }
            // Files may have been replaced and used since they were read here.
            revision = current;
        }
    }

    /// Tells whether other certificates are served now. Call it with `client_cas` locked.
    fn replace_file_certs(&self, loaded: Vec<LoadedCert>) -> bool {
        let mut guard = self.file_certs.write();
        let next = guard.replaced_by(loaded);
        let changed = !guard.serves_the_same(&next);
        *guard = next;
        changed
    }

    /// Rebuild the TLS state if a client CA file in use has other contents than when it was last
    /// loaded, or can be read again, or if a certificate in use has expired. Independent of
    /// configuration reloads and of certificate files, so that a CA can be revoked while those fail.
    /// Performs blocking file I/O.
    pub fn refresh_client_cas(&self) {
        storage::pass(|| self.refresh_client_cas_in_pass());
    }

    fn refresh_client_cas_in_pass(&self) {
        let client_cas = self.client_cas.lock();
        let live = self.tls_generation.load_full();
        let files = read_client_cas(&client_cas, &live);
        let cas_changed = client_cas_changed(&client_cas, &live, &files);
        let certificate_expired = self.live_certificate_expired();
        if cas_changed || certificate_expired {
            info!(
                cas_changed,
                certificate_expired, "client CAs or certificates changed; rebuilding TLS state"
            );
            self.rebuild_with(&client_cas, &files);
        }
        drop(client_cas);
        self.wake_worker_if_due();
    }

    /// Whether a certificate that is being served has expired while a valid one is loaded, which may
    /// have been left out in favor of it. Rebuilding drops the expired one, so this is true only once
    /// for each. Without a valid one, expiry alone changes nothing.
    fn live_certificate_expired(&self) -> bool {
        if unix_now().as_secs() < self.live_until.load(Ordering::Acquire) {
            return false;
        }
        let certs = self.certs.read();
        let file_certs = self.file_certs.read();
        let mut loaded = certs
            .values()
            .chain(file_certs.served.iter().map(|f| &f.cert));
        loaded.any(|c| !c.is_expired())
    }

    /// Use configured certificate files that could not be loaded before, as soon as they can be.
    /// Independent of configuration reloads. Performs blocking file I/O.
    pub fn refresh_certificates(&self) {
        storage::pass(|| self.refresh_certificates_in_pass());
    }

    fn refresh_certificates_in_pass(&self) {
        let (configured, failing, revision) = {
            let certs = self.file_certs.read();
            let is_failing = |r: &&FileTlsCertRef| certs.failing.contains_key(&r.paths());
            let failing: Vec<_> = certs
                .configured
                .iter()
                .filter(is_failing)
                .cloned()
                .collect();
            if failing.is_empty() {
                return;
            }
            (certs.configured.clone(), failing, certs.revision)
        };
        if !failing.iter().any(|r| r.load(true).is_ok()) {
            return;
        }
        let loaded = load_file_certs(&configured);
        let client_cas = self.client_cas.lock();
        if self.file_certs.read().revision != revision {
            // A reload has read the files meanwhile, perhaps later than this did.
            return;
        }
        let changed = self.replace_file_certs(loaded);
        if changed {
            let files = read_client_cas(&client_cas, &self.tls_generation.load());
            self.rebuild_with(&client_cas, &files);
        }
        drop(client_cas);
        self.wake_worker(false, changed);
    }

    /// Build the latest `SniCertResolver` + `TlsAcceptor` + optional `PerHostTlsConfig` and
    /// atomically swap them into live listeners. If certificates were loaded but `SniCertResolver`
    /// accepts none of them, the live ones are kept; if none were loaded or all have expired, the
    /// resolver becomes empty and handshakes fail. Isolates per-host TLS option failures fail-closed.
    pub fn rebuild_tls_acceptor(&self) -> Option<Arc<PerHostTlsConfig>> {
        let client_cas = self.client_cas.lock();
        let files = read_client_cas(&client_cas, &self.tls_generation.load());
        storage::pass(|| self.rebuild_with(&client_cas, &files))
    }

    fn rebuild_with(
        &self,
        client_cas: &BTreeSet<String>,
        ca_files: &ClientCaFiles<'_>,
    ) -> Option<Arc<PerHostTlsConfig>> {
        if !self.cfg.tls_enabled {
            return None;
        }

        let certs_guard = self.certs.read();
        let file_certs_guard = self.file_certs.read();
        let host_tls_guard = self.host_tls_entries.read();

        struct CertRole {
            /// 2 = explicit default store cert, 1 = @file/CLI static cert, 0 = ACME cert
            tier: u8,
            /// Only serves names, or acts as the default, where no other certificate can.
            held: bool,
        }
        // Collect all active non-expired certs
        let mut active: Vec<(CertRole, String, &StoredCert)> =
            Vec::with_capacity(certs_guard.len() + file_certs_guard.served.len());
        for (idx, file) in file_certs_guard.served.iter().enumerate() {
            let role = CertRole {
                tier: if file.is_default() { 2 } else { 1 },
                held: file.is_held(),
            };
            let key = format!("__file__{idx}:{}", file.cert.fingerprint);
            active.push((role, key, &file.cert));
        }
        for (key, cert) in certs_guard.iter() {
            let role = CertRole {
                tier: u8::from(key.starts_with("__static__:")),
                held: false,
            };
            active.push((role, key.clone(), cert));
        }
        active.retain(|(_, _, cert)| !cert.is_expired());
        let others: Vec<&StoredCert> = active
            .iter()
            .filter(|(role, _, _)| !role.held)
            .map(|(_, _, cert)| *cert)
            .collect();
        // Held certificates last. Then prefer explicit default store cert first, then newest
        // `not_after_unix`, then static over ACME
        active.sort_by(|a, b| {
            let a_store_def = a.0.tier == 2;
            let b_store_def = b.0.tier == 2;
            a.0.held
                .cmp(&b.0.held)
                .then_with(|| b_store_def.cmp(&a_store_def))
                .then_with(|| b.2.not_after_unix.cmp(&a.2.not_after_unix))
                .then_with(|| b.0.tier.cmp(&a.0.tier))
                .then_with(|| a.1.cmp(&b.1))
        });

        let mut entries: Vec<PemCertEntry> = Vec::with_capacity(active.len());
        let mut seen_hosts: BTreeSet<String> = BTreeSet::new();
        let mut has_default = false;
        let mut live_until = u64::MAX;

        for (role, _key, cert) in active {
            let mut hosts = Vec::new();
            for san in &cert.sans {
                let replaced =
                    role.held && others.iter().any(|c| san_list_covers_domain(&c.sans, san));
                if !replaced && seen_hosts.insert(san.clone()) {
                    hosts.push(san.clone());
                }
            }
            let may_be_default = !role.held || others.is_empty();
            let is_default = if role.tier >= 1 && may_be_default && !has_default {
                has_default = true;
                true
            } else {
                false
            };
            if hosts.is_empty() && !is_default {
                if cert.sans.is_empty() && may_be_default && !has_default {
                    has_default = true;
                    live_until = live_until.min(cert.not_after_unix);
                    entries.push(PemCertEntry {
                        hosts: vec![],
                        cert_pem: cert.cert_pem.clone(),
                        key_pem: cert.key_pem.clone(),
                        default: true,
                    });
                }
                continue;
            }
            live_until = live_until.min(cert.not_after_unix);
            entries.push(PemCertEntry {
                hosts,
                cert_pem: cert.cert_pem.clone(),
                key_pem: cert.key_pem.clone(),
                default: is_default,
            });
        }

        self.live_until.store(live_until, Ordering::Release);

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
                            // Go on with the live certificates: TLS options and client CAs must
                            // still take effect, or a revoked CA would stay trusted.
                            warn!(
                                error = %e2,
                                "none of the loaded TLS certificates can be served; keeping the live certificates"
                            );
                            self.sni_resolver.load_full()
                        }
                    }
                }
            }
        };

        let mut tls_opts = self.tls_options.read().clone();
        // Build the new `TlsAcceptor` BEFORE committing `sni_resolver` / `live_tls_options`.
        // If `tls_opts` contains incompatible TLS settings (e.g. TLS 1.2 max with TLS 1.3-only
        // ciphers/curves), fail closed rather than retaining a permissive previous acceptor.
        let acceptor = match build_tls_acceptor_with_client_cas(
            Arc::clone(&resolver),
            None,
            &tls_opts,
            ca_files,
        ) {
            Ok(a) => a,
            Err(e) => {
                warn!(
                    error = %e,
                    "TLS options invalid while rebuilding acceptor; installing fail-closed TLS acceptor"
                );
                tls_opts.fail_closed = true;
                build_rejecting_tls_acceptor(&tls_opts)
            }
        };
        self.sni_resolver.store(Arc::clone(&resolver));

        let per_host = if !host_tls_guard.is_empty()
            || tls_opts.default_client_auth.is_some()
            || tls_opts.fail_closed
            || tls_opts.has_non_default_policy()
        {
            let ph = PerHostTlsConfig::build_with_client_cas(
                resolver,
                &host_tls_guard,
                &tls_opts,
                ca_files,
            );
            ph.has_mtls_hosts().then(|| Arc::new(ph))
        } else {
            None
        };

        if let Some(cb) = self.on_tls_updated.read().as_ref() {
            cb(per_host.clone());
        }
        // Last, so that handshakes with these always find the policies that belong to them.
        self.tls_generation.store(Arc::new(TlsGeneration {
            number: self.tls_generation.load().number + 1,
            client_cas: ca_files.all(client_cas.iter()),
        }));
        self.tls_holder.store(Arc::new(Some(acceptor)));
        per_host
    }

    /// Until when, in Unix seconds, no certificate has to be ordered for the hosts of `order`. `None`
    /// if one is due now, or, with `in_batch`, so soon that it is ordered along with others.
    fn covered_until(&self, order: &DesiredCertOrder, in_batch: bool) -> Option<u64> {
        let now = unix_now().as_secs();
        let certs = self.certs.read();
        let file_certs = self.file_certs.read();
        let renewal = |c: &StoredCert, at_most: Duration| {
            let earlier = if in_batch { c.batch_window() } else { 0 };
            c.renewal_time(at_most).saturating_sub(earlier)
        };
        let covered_until = |needed: &String| {
            let covers = |c: &StoredCert| san_list_covers_domain(&c.sans, needed);
            let is_served = |c: &&StoredCert| c.not_after_unix > now && covers(c);
            // A held certificate is not served for this name if there is any other.
            let held_is_served = !certs.values().any(|c| is_served(&c));
            let renewals = certs
                .values()
                .filter(is_served)
                .map(|c| renewal(c, RENEWAL_WINDOW));
            let files = file_certs.served.iter().filter(|f| covers(&f.cert));
            let files = files.filter_map(|f| match f.is_held() {
                true => held_is_served.then(|| renewal(&f.cert, HELD_CERT_RESERVE)),
                false => Some(f.cert.not_after_unix),
            });
            renewals.chain(files).filter(|until| *until > now).max()
        };
        let domains = order.all_domains();
        let until: Option<Vec<u64>> = domains.iter().map(covered_until).collect();
        until?.into_iter().min()
    }

    /// Whether each host of `order` has a certificate that has not expired.
    fn has_valid_certificates(&self, order: &DesiredCertOrder) -> bool {
        let certs = self.certs.read();
        let file_certs = self.file_certs.read();
        let has_one = |needed: &String| {
            let mut loaded = certs
                .values()
                .chain(file_certs.served.iter().map(|f| &f.cert));
            loaded.any(|c| !c.is_expired() && san_list_covers_domain(&c.sans, needed))
        };
        order.all_domains().iter().all(has_one)
    }

    /// Whether there are orders for hosts without a certificate that are not among the `known` ones.
    fn has_new_hosts_besides(&self, known: &BTreeSet<DesiredCertOrder>) -> bool {
        let orders = self.desired_orders.read();
        let mut added = orders.difference(known);
        added.any(|order| !self.has_valid_certificates(order))
    }

    async fn rebuild_after_issuance(self: &Arc<Self>) {
        let manager = Arc::clone(self);
        let rebuild = tokio::task::spawn_blocking(move || manager.rebuild_tls_acceptor());
        if let Err(e) = rebuild.await {
            warn!(error = %e, "ACME TLS acceptor rebuild task failed");
        }
    }

    /// How long the worker may sleep. `backoff` holds when to retry orders that failed. While there is
    /// no ACME client, for which `init_retry` is set, orders that are due wait for that alone.
    fn sleep_time(
        &self,
        backoff: &HashMap<DesiredCertOrder, (Instant, Duration)>,
        init_retry: Option<Instant>,
    ) -> Duration {
        let mut next_due = u64::MAX;
        let mut next_retry = init_retry;
        for order in self.desired_orders.read().iter() {
            match self.covered_until(order, false) {
                Some(until) => next_due = next_due.min(until),
                None if init_retry.is_some() => {}
                None => {
                    // Without an entry, it has become due since the worker looked at the orders.
                    let retry_at = backoff
                        .get(order)
                        .map_or_else(Instant::now, |(retry_at, _)| *retry_at);
                    next_retry = Some(next_retry.map_or(retry_at, |next| next.min(retry_at)));
                }
            }
        }
        self.next_due.store(next_due, Ordering::Release);
        let until_due = Duration::from_secs(next_due).saturating_sub(unix_now());
        let until_retry = next_retry.map(|at| at.saturating_duration_since(Instant::now()));
        let sleep = until_retry.map_or(until_due, |retry| retry.min(until_due));
        sleep.max(Duration::from_secs(1))
    }

    /// Wake the worker if the next certificate is due by the clock. Its own timer does not notice when
    /// the clock is set or the system was suspended.
    fn wake_worker_if_due(&self) {
        let next_due = self.next_due.load(Ordering::Acquire);
        if unix_now().as_secs() >= next_due {
            // Only once. The worker sets it again.
            let _ = self.next_due.compare_exchange(
                next_due,
                u64::MAX,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            self.notify.notify_one();
        }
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
        let mut ignore_saved_kid = false;
        let mut export = self.due_export.lock().take();
        let mut init_backoff: Option<(Instant, Duration)> = None;
        let mut account_reset_backoff: Option<Duration> = None;
        let mut backoff: HashMap<DesiredCertOrder, (Instant, Duration)> = HashMap::new();
        let mut renewal_tick = tokio::time::interval(RENEWAL_CHECK_INTERVAL);
        renewal_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let orders = self.desired_orders.read().clone();
            let known = orders.clone();
            // Certificates issued together are due one shortly after the other. Order them in one go,
            // since every round rebuilds the TLS state, but only once the first is really due.
            let (due, others): (Vec<_>, Vec<_>) = orders
                .into_iter()
                .partition(|order| self.covered_until(order, false).is_none());
            let due_soon: Vec<DesiredCertOrder> = others
                .into_iter()
                .filter(|order| self.covered_until(order, true).is_none())
                .collect();
            if due.is_empty() {
                init_backoff = None;
                account_reset_backoff = None;
            }
            // Prune backoff entries for removed or already covered orders, so that they do not wake
            // the worker up again.
            backoff.retain(|order, _| due.contains(order) || due_soon.contains(order));
            let may_try = |order: &DesiredCertOrder| {
                let retry_at = backoff.get(order).map(|(retry_at, _)| *retry_at);
                retry_at.is_none_or(|retry_at| Instant::now() >= retry_at)
            };
            let mut pending: Vec<(DesiredCertOrder, bool)> = due
                .into_iter()
                .filter(may_try)
                .map(|order| (order, false))
                .collect();
            if !pending.is_empty() {
                let due_soon = due_soon.into_iter().filter(may_try);
                pending.extend(due_soon.map(|order| (order, true)));
            }

            // Hosts that cannot be served yet come first, and do not wait for those whose orders have
            // failed before, which can take minutes each, nor for renewals.
            let mut pending: Vec<_> = pending
                .into_iter()
                .map(|(order, in_batch)| {
                    let turn = if self.has_valid_certificates(&order) {
                        OrderTurn::Renewal
                    } else if backoff.contains_key(&order) {
                        OrderTurn::NewHostRetry
                    } else {
                        OrderTurn::NewHost
                    };
                    (turn, order, in_batch)
                })
                .collect();
            pending.sort_by_key(|(turn, _, _)| *turn);

            let had_pending = !pending.is_empty();
            if had_pending {
                if client.is_none()
                    && init_backoff.is_none_or(|(retry_at, _)| Instant::now() >= retry_at)
                {
                    let storage_load = storage.clone();
                    let load_res = tokio::task::spawn_blocking(move || {
                        let key = storage_load.load_or_create_account_key()?;
                        let meta = storage_load.load_account_meta();
                        Ok::<_, String>((key, meta))
                    })
                    .await
                    .map_err(|e| format!("ACME account storage worker failed: {e}"))
                    .and_then(|r| r);
                    match load_res {
                        Ok((key, saved_meta)) => {
                            let thumbprint = key.jwk_thumbprint();
                            let existing_kid = if ignore_saved_kid {
                                None
                            } else {
                                saved_meta
                                    .filter(|m| {
                                        m.directory_url == self.cfg.directory_url
                                            && (m.jwk_thumbprint.is_empty()
                                                || m.jwk_thumbprint == thumbprint)
                                    })
                                    .map(|m| m.kid)
                            };
                            match AcmeClient::init_with_eab(
                                http_client.clone(),
                                &self.cfg.directory_url,
                                &self.cfg.email,
                                key,
                                existing_kid,
                                self.cfg.eab.as_ref(),
                            )
                            .await
                            {
                                Ok(c) => {
                                    let storage_save = storage.clone();
                                    let meta_to_save = StoredAccountMeta {
                                        directory_url: c.directory_url().to_string(),
                                        email: self.cfg.email.clone(),
                                        kid: c.account_kid().to_string(),
                                        jwk_thumbprint: c.account_thumbprint(),
                                    };
                                    match tokio::task::spawn_blocking(move || {
                                        storage_save.save_account_meta(&meta_to_save)
                                    })
                                    .await
                                    {
                                        Ok(Ok(())) => {}
                                        Ok(Err(e)) => {
                                            warn!(error = %e, "failed to persist ACME account metadata");
                                        }
                                        Err(e) => {
                                            warn!(error = %e, "ACME account metadata persistence task failed");
                                        }
                                    }
                                    client = Some(c);
                                    ignore_saved_kid = false;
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

                let mut account_missing = false;
                if let Some(ref acme) = client {
                    let mut issued_any = false;
                    // Whether there is a certificate that is not served yet, and one for a host that
                    // had none.
                    let mut rebuild_due = false;
                    let mut new_hosts_wait = false;
                    let mut last_turn = OrderTurn::NewHost;
                    for (turn, order, in_batch) in pending {
                        if *shutdown.borrow() {
                            return;
                        }
                        // Hosts that were added meanwhile come before retries and renewals, so
                        // start over with them.
                        if turn != OrderTurn::NewHost && self.has_new_hosts_besides(&known) {
                            break;
                        }
                        // For example by the wildcard certificate that was issued just before.
                        if self.covered_until(&order, in_batch).is_some() {
                            continue;
                        }
                        if std::mem::replace(&mut last_turn, turn) != turn
                            && std::mem::take(&mut new_hosts_wait)
                        {
                            self.rebuild_after_issuance().await;
                            rebuild_due = false;
                        }
                        let domains = order.all_domains();
                        let storage_key = order_storage_key(&order);
                        let challenge_type = self.challenge_for_resolver(order.resolver.as_deref());
                        debug!(
                            domains = ?domains,
                            resolver = ?order.resolver,
                            challenge = challenge_type.as_str(),
                            "requesting ACME v2 certificate"
                        );
                        match acme
                            .issue_certificate_with_options(
                                &domains,
                                &self.challenge_store,
                                self.cfg.dns_provider.as_ref(),
                                AcmeIssueOptions {
                                    challenge_type,
                                    http_listener_enabled: self.cfg.http_listener_enabled,
                                    dns_propagation_delay: self.cfg.dns_propagation_delay,
                                },
                            )
                            .await
                        {
                            Ok((cert_pem, key_pem)) => {
                                let key_pem = crate::util::ZeroizingBytes::new(key_pem);
                                // Validate cert + keypair match BEFORE persisting to disk so a corrupt
                                // ACME response can never overwrite a healthy certificate on disk.
                                match parse_cert_metadata(&cert_pem, &key_pem) {
                                    Ok(mut meta) => {
                                        meta.resolver = order.resolver.clone();
                                        let save_res = {
                                            let st = storage.clone();
                                            let sk = storage_key.clone();
                                            tokio::task::spawn_blocking(move || {
                                                st.save_cert(&sk, &cert_pem, &key_pem)
                                            })
                                            .await
                                        };
                                        match save_res {
                                            Ok(Ok(())) => {}
                                            Ok(Err(e)) => {
                                                warn!(domain = %order.main, error = %e, "failed to persist issued ACME cert");
                                            }
                                            Err(e) => {
                                                warn!(domain = %order.main, error = %e, "ACME cert persistence task failed");
                                            }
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
                                        drop(certs_w);
                                        let previous = backoff.remove(&order).map(|(_, d)| d);
                                        if self.covered_until(&order, false).is_none() {
                                            // For example issued for so short a time that it is due
                                            // for renewal at once. The next one will hardly differ,
                                            // and CAs limit the number of identical certificates.
                                            let left = Duration::from_secs(new_not_after)
                                                .saturating_sub(unix_now());
                                            let next_delay =
                                                delay_if_due_when_issued(left, previous);
                                            warn!(
                                                domains = ?domains,
                                                retry_in_secs = next_delay.as_secs(),
                                                "issued ACME certificate is already due for renewal or does not cover its order; backing off"
                                            );
                                            backoff.insert(
                                                order,
                                                (Instant::now() + next_delay, next_delay),
                                            );
                                        }
                                        self.orders_ok.fetch_add(1, Ordering::Relaxed);
                                        issued_any = true;
                                        rebuild_due = true;
                                        new_hosts_wait |= turn != OrderTurn::Renewal;
                                    }
                                    Err(e) => {
                                        self.orders_err.fetch_add(1, Ordering::Relaxed);
                                        let next_delay = backoff
                                            .get(&order)
                                            .map(|(_, d)| (*d * 2).min(FAILURE_BACKOFF_MAX))
                                            .unwrap_or(FAILURE_BACKOFF_INITIAL);
                                        warn!(
                                            domain = %order.main,
                                            retry_in_secs = next_delay.as_secs(),
                                            error = %e,
                                            "failed to parse newly issued ACME cert; keeping previous cert on disk and backing off"
                                        );
                                        backoff.insert(
                                            order,
                                            (Instant::now() + next_delay, next_delay),
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                self.orders_err.fetch_add(1, Ordering::Relaxed);
                                if e.message.contains("accountDoesNotExist") {
                                    warn!(
                                        error = %e,
                                        "ACME account kid no longer exists on server; clearing cached client to re-register"
                                    );
                                    account_missing = true;
                                    break;
                                }
                                let prev_base = backoff.get(&order).map(|(_, d)| *d);
                                let (next_delay, next_backoff_base) =
                                    if let Some(ra) = e.retry_after {
                                        let clamped =
                                            ra.clamp(Duration::from_secs(5), FAILURE_BACKOFF_MAX);
                                        // Escalate exponential floor on consecutive failures so
                                        // repeated `Retry-After: 0` / past-date 429/503 responses
                                        // can never trigger a 720 req/hr retry storm.
                                        let exp_next = prev_base
                                            .map(|d| (d * 2).min(FAILURE_BACKOFF_MAX))
                                            .unwrap_or(Duration::from_secs(5));
                                        let effective = clamped.max(exp_next);
                                        (effective, effective.max(FAILURE_BACKOFF_INITIAL))
                                    } else {
                                        let d = prev_base
                                            .map(|d| (d * 2).min(FAILURE_BACKOFF_MAX))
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
                                    order,
                                    (Instant::now() + next_delay, next_backoff_base),
                                );
                            }
                        }
                    }
                    if issued_any {
                        account_reset_backoff = None;
                        if rebuild_due {
                            self.rebuild_after_issuance().await;
                        }
                        export = Some(DueExport::now(Some(acme.account_kid().to_string())));
                    } else if !account_missing {
                        account_reset_backoff = None;
                    }
                }
                if account_missing {
                    client = None;
                    ignore_saved_kid = true;
                    let next_delay = account_reset_backoff
                        .map(|d| (d * 2).min(FAILURE_BACKOFF_MAX))
                        .unwrap_or(Duration::from_secs(5));
                    account_reset_backoff = Some(next_delay);
                    init_backoff = Some((Instant::now() + next_delay, next_delay));
                }
            }

            self.export_if_due(&mut export).await;
            let init_is_failing = had_pending && client.is_none();
            let init_retry = init_backoff.filter(|_| init_is_failing);
            let mut sleep = self.sleep_time(&backoff, init_retry.map(|(retry_at, _)| retry_at));
            if let Some(export) = &export {
                sleep = sleep.min(export.at.saturating_duration_since(Instant::now()));
            }

            tokio::select! {
                _ = shutdown.changed() => break,
                _ = self.notify.notified() => {}
                _ = renewal_tick.tick() => {}
                _ = tokio::time::sleep(sleep) => {}
            }
        }
    }
}

/// Certificates that have to be written to `acme.json` files.
struct DueExport {
    at: Instant,
    /// How long the last try was put off.
    delay: Duration,
    /// The ACME account, if known.
    kid: Option<String>,
}

impl DueExport {
    fn now(kid: Option<String>) -> Self {
        Self {
            at: Instant::now(),
            delay: Duration::ZERO,
            kid,
        }
    }
}

/// The part of a round in which an order is placed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OrderTurn {
    NewHost,
    NewHostRetry,
    Renewal,
}

/// When to order a certificate again that is already due when it is issued and has `left` until it
/// expires. If that is too little to be of use, the CA or a clock is wrong, and the delay grows from
/// the `previous` one. Otherwise it has to be replaced in time, however often that is.
fn delay_if_due_when_issued(left: Duration, previous: Option<Duration>) -> Duration {
    const USEFUL: Duration = Duration::from_secs(10 * 60);
    if left.is_zero() {
        return FAILURE_BACKOFF_MAX;
    }
    let half = (left / 2).max(FAILURE_BACKOFF_INITIAL);
    let delay = match previous {
        Some(previous) if left < USEFUL => half.max(previous * 2),
        _ => half,
    };
    delay.min(FAILURE_BACKOFF_MAX)
}

/// Build a collision-free storage filename stem for a `DesiredCertOrder`: keeps `<main>` for
/// single-domain orders (backwards-compatible with existing `certs/<main>.pem`) and appends a
/// short SHA-256 suffix of sorted SANs/resolver when SANs or a resolver distinguish sibling orders.
fn order_storage_key(order: &DesiredCertOrder) -> String {
    if order.sans.is_empty() && order.resolver.is_none() {
        return order.main.clone();
    }
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    h.update(order.main.as_bytes());
    h.update([0]);
    let mut sorted_sans = order.sans.clone();
    sorted_sans.sort();
    sorted_sans.dedup();
    for s in &sorted_sans {
        h.update(s.as_bytes());
        h.update([0]);
    }
    if let Some(res) = &order.resolver {
        h.update(b"r:");
        h.update(res.as_bytes());
    }
    let digest = h.finalize();
    format!(
        "{}-{:02x}{:02x}{:02x}{:02x}",
        order.main, digest[0], digest[1], digest[2], digest[3]
    )
}

fn normalize_path_for_compare(path: &std::path::Path) -> PathBuf {
    if let Ok(canon) = storage::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    if let (Some(parent), Some(fname)) = (abs.parent(), abs.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            return canon_parent.join(fname);
        }
    }
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

pub fn paths_equivalent(a: &std::path::Path, b: &std::path::Path) -> bool {
    normalize_path_for_compare(a) == normalize_path_for_compare(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(60 * 60);

    /// A manager that has a certificate for `a.example.com`, due in `due_in`, and orders for `hosts`.
    fn manager(name: &str, due_in: Duration, hosts: &[&str]) -> (Arc<AcmeManager>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("axle_acme_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = AcmeManagerConfig {
            tls_enabled: true,
            enabled: true,
            storage_dir: dir.clone(),
            ..Default::default()
        };
        let holder = Arc::new(ArcSwap::from_pointee(None));
        let manager = AcmeManager::new(config, Default::default(), holder).unwrap();
        let pair = rcgen::generate_simple_self_signed(vec!["a.example.com".into()]).unwrap();
        let mut cert = parse_cert_metadata(
            pair.cert.pem().as_bytes(),
            pair.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        // Lives for six days, so it is renewed two days before it expires.
        cert.not_after_unix = (unix_now() + due_in + 48 * HOUR).as_secs();
        cert.not_before_unix = cert.not_after_unix - (144 * HOUR).as_secs();
        manager.certs.write().insert("a".into(), cert);
        *manager.desired_orders.write() = hosts.iter().map(|host| order(host)).collect();
        (manager, dir)
    }

    fn order(host: &str) -> DesiredCertOrder {
        DesiredCertOrder {
            main: host.into(),
            sans: vec![],
            resolver: None,
        }
    }

    fn assert_about(actual: Duration, expected: Duration) {
        let tolerance = Duration::from_secs(30);
        assert!(
            actual <= expected && actual + tolerance >= expected,
            "{actual:?} instead of {expected:?}"
        );
    }

    #[tokio::test]
    async fn policies_are_set_before_what_belongs_to_them_is_used() {
        let (manager, dir) = manager("order", 5 * HOUR, &[]);
        let (holder, generation) = (Arc::clone(&manager.tls_holder), manager.tls_generation());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let see = Arc::clone(&seen);
        let live = move || {
            (
                Arc::as_ptr(&holder.load_full()) as usize,
                generation.load().number,
            )
        };
        let before = live();
        let live_then = live.clone();
        manager.set_per_host_tls_callback(move |_| see.lock().push(live_then()));
        manager.rebuild_tls_acceptor();
        assert_eq!(*seen.lock(), [before]);
        let after = live();
        assert!(after.0 != before.0 && after.1 == before.1 + 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// For example at the next issuance, weeks after the storage was gone and back.
    #[tokio::test]
    async fn files_that_are_read_rarely_are_read_at_once_after_an_outage() {
        use crate::core::storage::hold;
        let (manager, dir) = manager("rare", 5 * HOUR, &[]);
        let stored = manager.storage.clone().unwrap();
        let key = stored
            .load_or_create_account_key()
            .unwrap()
            .jwk_thumbprint();
        let meta = StoredAccountMeta {
            directory_url: "https://acme.example.com".into(),
            email: String::new(),
            kid: "kid".into(),
            jwk_thumbprint: key.clone(),
        };
        stored.save_account_meta(&meta).unwrap();
        let acme_json = dir.join("acme.json");
        std::fs::write(&acme_json, "{}").unwrap();

        let held = hold::hold(&dir);
        let failed = stored.load_or_create_account_key().err().unwrap();
        assert!(failed.contains("does not answer"), "{failed}");
        assert!(stored.load_account_meta().is_none());
        let mut export = Some(DueExport::now(None));
        manager.export_if_due(&mut export).await;
        let retry = export.as_ref().expect("it is tried again");
        assert_eq!(retry.delay, FAILURE_BACKOFF_INITIAL);
        let exported = || std::fs::read_to_string(&acme_json).unwrap();
        assert_eq!(exported(), "{}");
        // Nobody reads any of them for a long time.
        drop(held);
        let deadline = Instant::now() + Duration::from_secs(20);
        while hold::blocked_threads(&dir) > 0 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        let loaded = stored.load_or_create_account_key().unwrap();
        assert_eq!(loaded.jwk_thumbprint(), key);
        assert_eq!(stored.load_account_meta().unwrap().kid, "kid");
        manager.export_if_due(&mut export).await;
        assert_eq!(exported(), "{}", "not due yet");
        export.as_mut().unwrap().at = Instant::now();
        manager.export_if_due(&mut export).await;
        assert!(export.is_none());
        assert!(exported().contains("a.example.com"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_start_fails_if_stored_certificates_do_not_answer() {
        use base64::Engine as _;
        let dir = std::env::temp_dir().join(format!("axle_acme_stall_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // The same host, stored with a later and imported with an earlier expiry.
        let pem = |year| {
            let mut params = rcgen::CertificateParams::new(vec!["a.example.com".into()]).unwrap();
            params.not_after = rcgen::date_time_ymd(year, 1, 1);
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap().pem();
            (cert, key.serialize_pem())
        };
        let (stored, imported) = (pem(4000), pem(3000));
        let bundle = dir.join("certs/a.example.com.pem");
        std::fs::create_dir_all(bundle.parent().unwrap()).unwrap();
        std::fs::write(&bundle, format!("{}{}", stored.0, stored.1)).unwrap();
        let base64 = |pem: &str| base64::engine::general_purpose::STANDARD.encode(pem);
        let traefik = serde_json::json!({ "le": { "Certificates": [{
            "domain": { "main": "a.example.com" },
            "certificate": base64(&imported.0), "key": base64(&imported.1)
        }] } });
        std::fs::write(dir.join("acme.json"), traefik.to_string()).unwrap();
        let (cert, key) = (dir.join("static.crt"), dir.join("static.key"));
        std::fs::write(&cert, &imported.0).unwrap();
        std::fs::write(&key, &imported.1).unwrap();

        let start = || {
            let config = AcmeManagerConfig {
                tls_enabled: true,
                enabled: true,
                storage_dir: dir.clone(),
                static_cert_path: Some(cert.clone()),
                static_key_path: Some(key.clone()),
                ..Default::default()
            };
            let holder = Arc::new(ArcSwap::from_pointee(None));
            AcmeManager::new(config, Default::default(), holder)
        };
        let blocked = [
            &bundle,
            &dir.join("certs"),
            &dir.join("acme.json"),
            &cert,
            &key,
        ];
        for path in blocked {
            let held = crate::core::storage::hold::hold(path);
            let error = start().err().expect("it must not go on without them");
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{path:?}");
            drop(held);
            while crate::core::storage::hold::blocked_threads(&dir) > 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        // It waits for a while.
        let held = crate::core::storage::hold::hold(&bundle);
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(held);
        });
        assert!(start().is_ok());
        release.join().unwrap();
        // Without anything to import, only loading reads the stored one.
        std::fs::remove_file(dir.join("acme.json")).unwrap();
        let held = crate::core::storage::hold::hold(&bundle);
        assert!(start().is_err());
        drop(held);
        while crate::core::storage::hold::blocked_threads(&dir) > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::fs::write(dir.join("acme.json"), traefik.to_string()).unwrap();
        let manager = start().unwrap();
        let expiries: Vec<u64> = manager
            .certs
            .read()
            .values()
            .map(|cert| cert.not_after_unix)
            .collect();
        assert_eq!(expiries.len(), 2);
        assert!(expiries[0] != expiries[1], "the later one was not replaced");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_worker_sleeps_until_something_can_be_done() {
        let now = Instant::now();
        let hosts = ["a.example.com", "b.example.com"];
        let (manager, dir) = manager("sleep", 5 * HOUR, &hosts);
        let retry = |at: Instant| HashMap::from([(order(hosts[1]), (at, HOUR))]);
        // Has become due just now.
        let second = Duration::from_secs(1);
        assert_eq!(manager.sleep_time(&HashMap::new(), None), second);
        assert_about(manager.sleep_time(&retry(now + HOUR), None), HOUR);
        assert_about(manager.sleep_time(&retry(now + 9 * HOUR), None), 5 * HOUR);
        assert_eq!(manager.sleep_time(&retry(now), None), second);
        // Without an ACME client, orders cannot be retried.
        let init_retry = Some(now + HOUR);
        assert_about(manager.sleep_time(&retry(now), init_retry), HOUR);
        assert_about(manager.sleep_time(&HashMap::new(), init_retry), HOUR);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_worker_is_woken_once_when_the_clock_passes_the_next_due_time() {
        let (manager, dir) = manager("clock", 5 * HOUR, &["a.example.com"]);
        let is_woken = || async {
            let woken = tokio::time::timeout(Duration::ZERO, manager.notify.notified());
            woken.await.is_ok()
        };
        assert_about(manager.sleep_time(&HashMap::new(), None), 5 * HOUR);
        manager.refresh_client_cas();
        assert!(!is_woken().await, "not due yet");
        // As if the clock had been set forward by five hours since.
        let next_due = manager.next_due.load(Ordering::SeqCst);
        manager
            .next_due
            .store(next_due - (5 * HOUR).as_secs(), Ordering::SeqCst);
        manager.refresh_client_cas();
        assert!(is_woken().await);
        manager.refresh_client_cas();
        assert!(!is_woken().await, "only once");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_certificate_due_when_issued_is_replaced_before_it_expires() {
        let minutes = |n: u64| Duration::from_secs(60 * n);
        for (left, delay) in [(1, 1), (30, 15), (90, 45), (120, 60), (10_000, 60)] {
            assert_eq!(
                delay_if_due_when_issued(minutes(left), None),
                minutes(delay)
            );
        }
        // Has to be ordered this often to be replaced in time.
        let previous = Some(minutes(15));
        assert_eq!(delay_if_due_when_issued(minutes(30), previous), minutes(15));
    }

    #[test]
    fn useless_certificates_are_ordered_less_and_less_often() {
        let minutes = |n: u64| Duration::from_secs(60 * n);
        assert_eq!(delay_if_due_when_issued(Duration::ZERO, None), minutes(60));
        for left in [Duration::from_secs(1), minutes(2)] {
            let mut previous = None;
            for delay in [1, 2, 4, 8, 16, 32, 60, 60] {
                previous = Some(delay_if_due_when_issued(left, previous));
                assert_eq!(previous, Some(minutes(delay)));
            }
        }
    }

    #[tokio::test]
    async fn certificates_due_soon_are_ordered_along_with_others() {
        let order = order("a.example.com");
        for (due_in, is_due_soon) in [(HOUR / 2, true), (2 * HOUR, false)] {
            let (manager, dir) = manager("soon", due_in, &[]);
            assert!(manager.covered_until(&order, false).is_some());
            assert_eq!(manager.covered_until(&order, true).is_none(), is_due_soon);
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
