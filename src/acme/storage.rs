//! Disk storage for ACME account keys & issued certificates, certificate expiry + key-pair
//! validation, atomic 0600 file writes, and lenient migration import from Traefik's `acme.json`.

use crate::acme::crypto::P256Key;
use crate::core::storage::{self, Progress};
use crate::tls::{ZeroizingBytes, MAX_TLS_FILE_BYTES};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

/// Renew certificates when less than 30 days, or a third of their lifetime, remain before `notAfter`.
pub const RENEWAL_WINDOW: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Maximum `acme.json` size read during merge-preserving write-back (16 MiB).
const MAX_ACME_JSON_BYTES: u64 = 16 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredAccountMeta {
    pub directory_url: String,
    pub email: String,
    pub kid: String,
    #[serde(default)]
    pub jwk_thumbprint: String,
}

impl std::fmt::Debug for StoredAccountMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let directory_url = crate::config::redact_configured_url(&self.directory_url);
        f.debug_struct("StoredAccountMeta")
            .field("directory_url", &directory_url)
            .field("email", &self.email)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct StoredCert {
    /// Stable unique key derived from leaf certificate SHA-256 hex (prevents SAN[0] collisions).
    pub fingerprint: String,
    pub main_domain: String,
    pub common_name: String,
    pub sans: Vec<String>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    /// Optional Traefik `certificatesResolver` name associated with this ACME certificate.
    pub resolver: Option<String>,
}

impl std::fmt::Debug for StoredCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCert")
            .field("fingerprint", &self.fingerprint)
            .field("main_domain", &self.main_domain)
            .field("common_name", &self.common_name)
            .field("sans", &self.sans)
            .field("cert_pem_bytes", &self.cert_pem.len())
            .field("key_pem", &"[REDACTED]")
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("resolver", &self.resolver)
            .finish()
    }
}

impl Drop for StoredCert {
    fn drop(&mut self) {
        crate::util::zeroize_bytes(&mut self.key_pem);
    }
}

impl StoredCert {
    /// When to renew this certificate, in Unix seconds: `at_most` before it expires, but not before
    /// two thirds of its lifetime are over.
    pub(crate) fn renewal_time(&self, at_most: Duration) -> u64 {
        let lifetime = self.not_after_unix.saturating_sub(self.not_before_unix);
        self.not_after_unix - (lifetime / 3).min(at_most.as_secs())
    }

    /// How much earlier than `renewal_time` to renew this certificate if others are renewed anyway:
    /// up to an hour, but only a small part of a short lifetime.
    pub(crate) fn batch_window(&self) -> u64 {
        let lifetime = self.not_after_unix.saturating_sub(self.not_before_unix);
        (lifetime / 24).min(60 * 60)
    }

    pub fn needs_renewal(&self) -> bool {
        unix_now().as_secs() >= self.renewal_time(RENEWAL_WINDOW)
    }

    pub fn is_expired(&self) -> bool {
        unix_now().as_secs() >= self.not_after_unix
    }
}

/// The system clock as the time since the Unix epoch.
pub(crate) fn unix_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

#[derive(Clone)]
pub struct AcmeStorage {
    dir: PathBuf,
}

impl AcmeStorage {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        let certs_dir = dir.join("certs");
        let create = {
            let certs_dir = certs_dir.clone();
            move |_: &Progress| fs::create_dir_all(&certs_dir)
        };
        storage::with_timeout(&certs_dir, create)?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn load_or_create_account_key(&self) -> Result<P256Key, String> {
        let _lock = acquire_dir_lock(&self.dir);
        let path = self.dir.join("account.key");
        match read_account_file(&path, "ACME account key") {
            Ok(raw) => {
                let pem = ZeroizingBytes::new(raw);
                return P256Key::from_pkcs8_pem(&pem);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "failed to read ACME account key '{}': {e}",
                    path.display()
                ));
            }
        }
        let key = P256Key::generate()?;
        let pem_bytes = ZeroizingBytes::new(key.to_pkcs8_pem().into_bytes());
        // Write & fsync to a unique 0600 temp file first, then publish exclusively via `hard_link`
        // so concurrent cold-starting replicas sharing a PVC never observe a 0-byte/partial
        // `account.key` on `AlreadyExists` and never overwrite each other's registered key.
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .dir
            .join(format!(".account.key.{}.{seq}.tmp", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let write_tmp = (|| -> std::io::Result<()> {
            let mut f = opts.open(&tmp)?;
            f.write_all(&pem_bytes)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_tmp {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "failed to stage ACME account key '{}': {e}",
                path.display()
            ));
        }

        let link_res = fs::hard_link(&tmp, &path);
        let _ = fs::remove_file(&tmp);
        match link_res {
            Ok(()) => {
                sync_parent_dir(&path);
                Ok(key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let raw = crate::util::read_bounded_regular_file(
                    &path,
                    "ACME account key",
                    MAX_TLS_FILE_BYTES as u64,
                    true,
                )
                .map_err(|e2| {
                    format!("failed to read ACME account key '{}': {e2}", path.display())
                })?;
                let pem = ZeroizingBytes::new(raw);
                P256Key::from_pkcs8_pem(&pem)
            }
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                // Fallback for filesystems without hard-link support (e.g. FAT/exFAT).
                let mut fb = OpenOptions::new();
                fb.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    fb.mode(0o600);
                }
                match fb.open(&path) {
                    Ok(mut f) => {
                        if let Err(e2) = f.write_all(&pem_bytes).and_then(|()| f.sync_all()) {
                            let _ = fs::remove_file(&path);
                            return Err(format!(
                                "failed to save ACME account key '{}': {e2}",
                                path.display()
                            ));
                        }
                        sync_parent_dir(&path);
                        Ok(key)
                    }
                    Err(e2) if e2.kind() == std::io::ErrorKind::AlreadyExists => {
                        let raw = crate::util::read_bounded_regular_file(
                            &path,
                            "ACME account key",
                            MAX_TLS_FILE_BYTES as u64,
                            true,
                        )
                        .map_err(|e3| {
                            format!("failed to read ACME account key '{}': {e3}", path.display())
                        })?;
                        let pem = ZeroizingBytes::new(raw);
                        P256Key::from_pkcs8_pem(&pem)
                    }
                    Err(e2) => Err(format!(
                        "failed to create ACME account key '{}': {e2}",
                        path.display()
                    )),
                }
            }
            Err(e) => Err(format!(
                "failed to publish ACME account key '{}': {e}",
                path.display()
            )),
        }
    }

    pub fn load_account_meta(&self) -> Option<StoredAccountMeta> {
        let path = self.dir.join("account.json");
        let bytes = read_account_file(&path, "ACME account metadata").ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn save_account_meta(&self, meta: &StoredAccountMeta) -> std::io::Result<()> {
        let _lock = acquire_dir_lock(&self.dir);
        let path = self.dir.join("account.json");
        let bytes = serde_json::to_vec_pretty(meta).map_err(std::io::Error::other)?;
        write_atomic(&path, &bytes, false)
    }

    /// Atomically persist certificate chain + private key in a single `0600` combined `.pem`
    /// bundle so a crash or OOM can never leave a torn/mismatched `.crt` + `.key` pair on disk.
    pub fn save_cert(
        &self,
        main_domain: &str,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> std::io::Result<()> {
        let base = sanitize_domain_filename(main_domain);
        let certs_dir = self.dir.join("certs");
        fs::create_dir_all(&certs_dir)?;
        let mut combined = Vec::with_capacity(cert_pem.len() + key_pem.len() + 2);
        combined.extend_from_slice(cert_pem);
        if !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(key_pem);
        if !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        let combined = ZeroizingBytes::new(combined);
        write_atomic(&certs_dir.join(format!("{base}.pem")), &combined, true)?;
        Ok(())
    }

    /// Load all valid certificates stored under `<dir>/certs/` (both atomic combined `*.pem`
    /// bundles and legacy `*.crt` + `*.key` pairs). Fails if the storage does not answer: the
    /// certificates that are missing then would be ordered again, or replaced by older ones.
    pub fn load_all_certs(&self) -> std::io::Result<Vec<StoredCert>> {
        fn unless_blocked<T>(result: std::io::Result<T>) -> std::io::Result<Option<T>> {
            match result {
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Err(e),
                result => Ok(result.ok()),
            }
        }
        let read = |path: &Path, label| {
            let limit = MAX_TLS_FILE_BYTES as u64;
            unless_blocked(crate::util::read_bounded_regular_file(
                path, label, limit, true,
            ))
        };
        let mut out = Vec::new();
        let certs_dir = self.dir.join("certs");
        let list = {
            let certs_dir = certs_dir.clone();
            move |progress: &Progress| {
                let entries = fs::read_dir(&certs_dir)?.flatten();
                let paths = entries.inspect(|_| progress.step()).map(|e| e.path());
                Ok(paths.collect::<Vec<_>>())
            }
        };
        let paths = unless_blocked(storage::with_timeout(&certs_dir, list))?;
        for path in paths.unwrap_or_default() {
            match path.extension().and_then(|e| e.to_str()) {
                Some("pem") => {
                    let Some(raw_bundle) = read(&path, "ACME cert bundle")? else {
                        continue;
                    };
                    let bundle = ZeroizingBytes::new(raw_bundle);
                    let (cert_pem, key_pem_raw) = split_combined_pem(&bundle);
                    let key_pem = ZeroizingBytes::new(key_pem_raw);
                    if cert_pem.is_empty() || key_pem.is_empty() {
                        continue;
                    }
                    match parse_cert_metadata(&cert_pem, &key_pem) {
                        Ok(cert) => out.push(cert),
                        Err(e) => warn!(
                            path = %path.display(),
                            error = %e,
                            "skipping invalid/corrupt stored ACME bundle"
                        ),
                    }
                }
                Some("crt") => {
                    let key_path = path.with_extension("key");
                    let (Some(cert_pem), Some(key_pem_raw)) = (
                        read(&path, "ACME cert file")?,
                        read(&key_path, "ACME key file")?,
                    ) else {
                        continue;
                    };
                    let key_pem = ZeroizingBytes::new(key_pem_raw);
                    match parse_cert_metadata(&cert_pem, &key_pem) {
                        Ok(cert) => out.push(cert),
                        Err(e) => warn!(
                            path = %path.display(),
                            error = %e,
                            "skipping invalid/corrupt stored ACME certificate"
                        ),
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Import existing Let's Encrypt certificates from Traefik's `acme.json` leniently per entry
    /// so one malformed entry never aborts migration of valid certificates. When multiple entries
    /// share the same main domain across resolvers, selects the certificate with the latest `notAfter`.
    /// Fails if the storage does not answer.
    pub fn import_traefik_acme_json(&self, path: &Path) -> std::io::Result<usize> {
        // Read-only migration import follows symlinks (e.g. Kubernetes Secret volume mounts)
        // while still bounding size and rejecting FIFOs/device nodes.
        let bytes = ZeroizingBytes::new(
            match crate::util::read_bounded_regular_file(
                path,
                "acme.json",
                MAX_ACME_JSON_BYTES,
                true,
            ) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Err(e),
                Err(e) => {
                    warn!(
                        path = %path.display(),
                        error = %e,
                        "failed to read Traefik acme.json for migration import"
                    );
                    return Ok(0);
                }
            },
        );
        let Ok(root) = serde_json::from_slice::<HashMap<String, serde_json::Value>>(&bytes) else {
            warn!(path = %path.display(), "failed to parse Traefik acme.json for migration import");
            return Ok(0);
        };

        // Pick the newest valid certificate per sanitized main domain deterministically.
        let mut best_by_base: std::collections::BTreeMap<String, (String, StoredCert)> =
            std::collections::BTreeMap::new();
        for (_resolver, blob) in root {
            let Some(certs) = blob.get("Certificates").and_then(|v| v.as_array()) else {
                continue;
            };
            for raw_entry in certs {
                let Ok(entry) = serde_json::from_value::<TraefikCertEntry>(raw_entry.clone())
                else {
                    continue;
                };
                let (Ok(cert_pem), Ok(key_pem_raw)) = (
                    BASE64_STD.decode(entry.certificate.trim()),
                    BASE64_STD.decode(entry.key.trim()),
                ) else {
                    continue;
                };
                let key_pem = ZeroizingBytes::new(key_pem_raw);
                if let Ok(meta) = parse_cert_metadata(&cert_pem, &key_pem) {
                    if !meta.is_expired() {
                        let main = entry
                            .domain
                            .as_ref()
                            .map(|d| d.main.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or(&meta.main_domain)
                            .to_string();
                        let base = sanitize_domain_filename(&main);
                        let replace = best_by_base
                            .get(&base)
                            .is_none_or(|(_, cur)| meta.not_after_unix > cur.not_after_unix);
                        if replace {
                            best_by_base.insert(base, (main, meta));
                        }
                    }
                }
            }
        }

        let existing_certs = self.load_all_certs()?;
        let certs_dir = self.dir.join("certs");

        let mut imported = 0usize;
        for (base, (main, meta)) in best_by_base {
            // 1. Never overwrite a newer valid certificate already stored at the exact target path.
            let dest_pem = certs_dir.join(format!("{base}.pem"));
            let dest = match crate::util::read_bounded_regular_file(
                &dest_pem,
                "stored ACME bundle",
                MAX_TLS_FILE_BYTES as u64,
                true,
            ) {
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Err(e),
                dest => dest.ok(),
            };
            let dest_has_newer = dest.is_some_and(|raw_bundle| {
                let bundle = ZeroizingBytes::new(raw_bundle);
                let (c_pem, k_pem_raw) = split_combined_pem(&bundle);
                let k_pem = ZeroizingBytes::new(k_pem_raw);
                parse_cert_metadata(&c_pem, &k_pem)
                    .is_ok_and(|cur| !cur.is_expired() && cur.not_after_unix >= meta.not_after_unix)
            });
            if dest_has_newer {
                continue;
            }

            // 2. Skip if any valid certificate already on disk covers all of `meta.sans` (exact or
            //    single-label wildcard) with an equal or later expiry.
            let already_covered = existing_certs.iter().any(|c| {
                !c.is_expired()
                    && c.not_after_unix >= meta.not_after_unix
                    && if meta.sans.is_empty() {
                        c.fingerprint == meta.fingerprint
                    } else {
                        meta.sans.iter().all(|s| san_list_covers_domain(&c.sans, s))
                    }
            });
            if !already_covered {
                if let Err(e) = self.save_cert(&main, &meta.cert_pem, &meta.key_pem) {
                    warn!(domain = %main, error = %e, "failed to import cert from Traefik acme.json");
                } else {
                    imported += 1;
                }
            }
        }
        if imported > 0 {
            info!(
                count = imported,
                path = %path.display(),
                "imported existing TLS certificates from Traefik acme.json"
            );
        }
        Ok(imported)
    }

    /// Merge-preserving atomic write-back of active ACME certificates into Traefik's `acme.json`
    /// (`<storage_dir>/acme.json`) so Pangolin's built-in `acmeCertSync` (`config/letsencrypt/acme.json`)
    /// marks newly issued/renewed certificates as `valid` in the UI and syncs them to Newt tunnels.
    ///
    /// Preserves existing `Account` metadata, other resolver blocks, and unrelated certificates.
    /// Returns `Ok(true)` if the file was written/updated, or `Ok(false)` if already up to date
    /// (or if `active_certs` has no valid SAN-bearing certificates).
    pub fn sync_traefik_acme_json(
        &self,
        path: &Path,
        active_certs: &[&StoredCert],
    ) -> std::io::Result<bool> {
        sync_traefik_acme_json_with_options(path, "letsencrypt", None, active_certs, false)
    }
}

/// Unified merge-preserving atomic writer for Traefik v2/v3-compatible `acme.json` files
/// (mode `0600` on Unix via temp file + `sync_all` + `rename`).
///
/// Groups active non-expired SAN-bearing certificates by resolver (`cert.resolver`, falling back
/// to `default_resolver`), preserves existing `Account` metadata, unrelated resolvers, and
/// unrelated/broader certificates, and reads any existing file with `O_NOFOLLOW | O_NONBLOCK`
/// capped at 16 MiB.
pub fn sync_traefik_acme_json_with_options(
    path: &Path,
    default_resolver: &str,
    account_meta: Option<(&str, Option<&str>)>,
    active_certs: &[&StoredCert],
    ensure_default_bucket: bool,
) -> std::io::Result<bool> {
    use std::collections::{BTreeMap, BTreeSet};

    let default_res = if default_resolver.trim().is_empty() {
        "letsencrypt"
    } else {
        default_resolver.trim()
    };

    let mut by_resolver: BTreeMap<String, BTreeMap<BTreeSet<String>, &StoredCert>> =
        BTreeMap::new();
    for cert in active_certs {
        if cert.is_expired() || cert.sans.is_empty() {
            continue;
        }
        let domain_set: BTreeSet<String> = cert
            .sans
            .iter()
            .map(|s| normalize_domain(s))
            .filter(|s| !s.is_empty())
            .collect();
        if domain_set.is_empty() {
            continue;
        }
        let resolver_name = cert
            .resolver
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_res)
            .to_string();
        let best_by_set = by_resolver.entry(resolver_name).or_default();
        let replace = best_by_set
            .get(&domain_set)
            .is_none_or(|cur| cert.not_after_unix > cur.not_after_unix);
        if replace {
            best_by_set.insert(domain_set, *cert);
        }
    }

    if by_resolver.is_empty() {
        if !ensure_default_bucket {
            return Ok(false);
        }
        by_resolver.entry(default_res.to_string()).or_default();
    } else if ensure_default_bucket {
        by_resolver.entry(default_res.to_string()).or_default();
    }

    // Acquire an exclusive advisory lock around the read-modify-write cycle on `acme.json`
    // so concurrent Axle instances sharing storage cannot silently lose each other's updates.
    let lock_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let _ = fs::create_dir_all(lock_dir);
    let _lock = acquire_dir_lock(lock_dir);

    let (file_existed, mut root) = match read_regular_file_capped(path, MAX_ACME_JSON_BYTES)? {
        None => (false, serde_json::Map::new()),
        Some(existing_bytes) => {
            let existing_bytes = ZeroizingBytes::new(existing_bytes);
            if existing_bytes.trim_ascii().is_empty() {
                (true, serde_json::Map::new())
            } else {
                let parsed: serde_json::Value =
                    serde_json::from_slice(&existing_bytes).map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("existing acme.json is not valid JSON: {e}"),
                        )
                    })?;
                let obj = parsed.as_object().cloned().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "existing acme.json root is not a JSON object",
                    )
                })?;
                (true, obj)
            }
        }
    };

    let build_default_account = || -> serde_json::Value {
        if let Some((email, kid)) = account_meta {
            let registration = match kid.filter(|s| !s.is_empty()) {
                Some(uri) => serde_json::json!({
                    "body": { "status": "valid" },
                    "uri": uri,
                }),
                None => serde_json::Value::Null,
            };
            serde_json::json!({
                "Email": email,
                "Registration": registration,
                "KeyType": "EC256",
            })
        } else {
            serde_json::json!({})
        }
    };

    let mut changed = !file_existed;
    let mut synced_total = 0usize;

    for (resolver_name, best_by_set) in &by_resolver {
        // Reuse an existing resolver block matching case-insensitively (e.g. "LetsEncrypt").
        let resolver_key = root
            .keys()
            .find(|k| k.eq_ignore_ascii_case(resolver_name))
            .cloned()
            .unwrap_or_else(|| resolver_name.clone());
        let existed_resolver = root.contains_key(&resolver_key);
        let resolver_val = root.entry(resolver_key.clone()).or_insert_with(
            || serde_json::json!({ "Account": build_default_account(), "Certificates": [] }),
        );
        if !existed_resolver {
            changed = true;
        }
        let resolver_obj = resolver_val.as_object_mut().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("acme.json '{resolver_key}' entry is not a JSON object"),
            )
        })?;
        if let Some((_, kid)) = account_meta {
            let needs_account = match resolver_obj.get("Account") {
                None => true,
                Some(serde_json::Value::Null) => true,
                Some(serde_json::Value::Object(m)) => m.is_empty(),
                Some(_) => false,
            };
            if needs_account {
                resolver_obj.insert("Account".to_string(), build_default_account());
                changed = true;
            } else if let Some(uri) = kid.filter(|s| !s.is_empty()) {
                // If an Axle-exported Account has no Traefik PrivateKey and null/missing Registration,
                // backfill Registration once the ACME account KID is known.
                if let Some(acct_obj) = resolver_obj
                    .get_mut("Account")
                    .and_then(|v| v.as_object_mut())
                {
                    let has_privkey = acct_obj
                        .get("PrivateKey")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.is_empty());
                    let reg_empty = acct_obj
                        .get("Registration")
                        .is_none_or(serde_json::Value::is_null);
                    if !has_privkey && reg_empty {
                        acct_obj.insert(
                            "Registration".to_string(),
                            serde_json::json!({
                                "body": { "status": "valid" },
                                "uri": uri,
                            }),
                        );
                        changed = true;
                    }
                }
            }
        }
        let certs_val = resolver_obj
            .entry("Certificates".to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if certs_val.is_null() {
            *certs_val = serde_json::Value::Array(Vec::new());
        }
        let certs_arr = certs_val.as_array_mut().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "acme.json 'Certificates' entry is not a JSON array or null",
            )
        })?;

        for (domain_set, cert) in best_by_set {
            synced_total += 1;
            let cert_b64 = BASE64_STD.encode(&cert.cert_pem);
            let key_b64 = BASE64_STD.encode(&cert.key_pem);

            // 1. Exact certificate + key match anywhere in the resolver: already synced (no-op).
            let already_present = certs_arr.iter().any(|entry| {
                entry
                    .get("certificate")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.trim() == cert_b64)
                    && entry
                        .get("key")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s.trim() == key_b64)
            });
            if already_present {
                continue;
            }

            // 2. Exact normalized domain-set match: update cert/key in-place while preserving
            // Traefik's existing `domain` (`main`/`sans`) ordering and `Store` metadata.
            if let Some(existing) = certs_arr
                .iter_mut()
                .find(|entry| entry_domain_set(entry) == *domain_set)
            {
                if let Some(obj) = existing.as_object_mut() {
                    obj.insert(
                        "certificate".to_string(),
                        serde_json::Value::String(cert_b64),
                    );
                    obj.insert("key".to_string(), serde_json::Value::String(key_b64));
                    obj.entry("Store".to_string())
                        .or_insert_with(|| serde_json::Value::String("default".to_string()));
                    changed = true;
                    continue;
                }
            }

            let preferred_main = normalize_domain(&cert.main_domain);
            let main_lower = if domain_set.contains(&preferred_main) {
                preferred_main
            } else {
                domain_set.iter().next().cloned().unwrap_or_default()
            };
            let new_entry = build_traefik_cert_entry(&main_lower, domain_set, &cert_b64, &key_b64);

            // 3. Match existing `domain.main` ONLY when the existing entry's domain set is a
            // subset of the new cert's domain set (never overwrite a broader wildcard/multi-SAN
            // cert with a narrower cert).
            if let Some(existing) = certs_arr.iter_mut().find(|entry| {
                let main_matches = entry
                    .get("domain")
                    .and_then(|d| d.get("main"))
                    .and_then(|m| m.as_str())
                    .is_some_and(|m| normalize_domain(m) == main_lower);
                if !main_matches {
                    return false;
                }
                let existing_set = entry_domain_set(entry);
                !existing_set.is_empty() && existing_set.is_subset(domain_set)
            }) {
                *existing = new_entry;
                changed = true;
            } else {
                certs_arr.push(new_entry);
                changed = true;
            }
        }
    }

    if !changed {
        return Ok(false);
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let bytes = ZeroizingBytes::new(
        serde_json::to_vec_pretty(&serde_json::Value::Object(root))
            .map_err(|e| std::io::Error::other(format!("failed to serialize acme.json: {e}")))?,
    );
    write_atomic(path, &bytes, true)?;
    info!(
        count = synced_total,
        path = %path.display(),
        "synced ACME TLS certificates to Traefik acme.json"
    );
    Ok(true)
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn entry_domain_set(entry: &serde_json::Value) -> std::collections::BTreeSet<String> {
    let mut set = std::collections::BTreeSet::new();
    if let Some(domain) = entry.get("domain") {
        if let Some(main) = domain.get("main").and_then(|v| v.as_str()) {
            let norm = normalize_domain(main);
            if !norm.is_empty() {
                set.insert(norm);
            }
        }
        if let Some(sans) = domain.get("sans").and_then(|v| v.as_array()) {
            for s in sans {
                if let Some(s_str) = s.as_str() {
                    let norm = normalize_domain(s_str);
                    if !norm.is_empty() {
                        set.insert(norm);
                    }
                }
            }
        }
    }
    set
}

fn build_traefik_cert_entry(
    main_lower: &str,
    domain_set: &std::collections::BTreeSet<String>,
    cert_b64: &str,
    key_b64: &str,
) -> serde_json::Value {
    let extra_sans: Vec<serde_json::Value> = domain_set
        .iter()
        .filter(|s| s.as_str() != main_lower)
        .map(|s| serde_json::Value::String(s.clone()))
        .collect();
    let mut domain_obj = serde_json::Map::new();
    domain_obj.insert(
        "main".to_string(),
        serde_json::Value::String(main_lower.to_string()),
    );
    if !extra_sans.is_empty() {
        domain_obj.insert("sans".to_string(), serde_json::Value::Array(extra_sans));
    }
    serde_json::json!({
        "domain": serde_json::Value::Object(domain_obj),
        "certificate": cert_b64,
        "key": key_b64,
        "Store": "default",
    })
}

fn read_account_file(path: &Path, label: &str) -> std::io::Result<Vec<u8>> {
    let limit = MAX_TLS_FILE_BYTES as u64;
    let read = || crate::util::read_bounded_regular_file(path, label, limit, true);
    storage::retry_for(storage::PATIENCE_OF_RARE_READERS, read)
}

/// Open `path` directly without following symlinks or blocking on FIFOs/device nodes, verify it is
/// a regular file, and read up to `max_bytes`. Returns `Ok(None)` when `path` does not exist.
fn read_regular_file_capped(path: &Path, max_bytes: u64) -> std::io::Result<Option<Vec<u8>>> {
    let read = || crate::util::read_bounded_regular_file(path, "acme.json", max_bytes, false);
    match storage::retry_for(storage::PATIENCE_OF_RARE_READERS, read) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Atomically export active non-expired ACME certificates to a Traefik v2/v3-compatible
/// `acme.json` file with `0600` permissions on Unix (via merge-preserving temp file + `sync_all` + `rename`).
pub fn export_traefik_acme_json(
    path: &Path,
    default_resolver: &str,
    account_email: &str,
    account_kid: Option<&str>,
    certs: &[&StoredCert],
) -> std::io::Result<()> {
    sync_traefik_acme_json_with_options(
        path,
        default_resolver,
        Some((account_email, account_kid)),
        certs,
        true,
    )?;
    Ok(())
}

pub(crate) fn san_list_covers_domain(cert_sans: &[String], needed: &str) -> bool {
    let lower = needed.trim().trim_end_matches('.').to_ascii_lowercase();
    if cert_sans.iter().any(|s| s == &lower) {
        return true;
    }
    if !lower.starts_with("*.") {
        if let Some(dot) = lower.find('.') {
            if dot > 0 {
                let wild = format!("*.{}", &lower[dot + 1..]);
                return cert_sans.iter().any(|s| s == &wild);
            }
        }
    }
    false
}

/// Split a combined PEM bundle into `(cert_chain_pem, private_key_pem)` by PEM block headers.
fn split_combined_pem(bundle: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let text = String::from_utf8_lossy(bundle);
    let mut cert_out = String::new();
    let mut key_out = String::new();
    let mut mode: u8 = 0; // 1 = cert, 2 = key
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") {
            if trimmed.contains("CERTIFICATE") {
                mode = 1;
            } else if trimmed.contains("PRIVATE KEY") {
                mode = 2;
            } else {
                mode = 0;
            }
        }
        match mode {
            1 => {
                cert_out.push_str(line);
                cert_out.push('\n');
            }
            2 => {
                key_out.push_str(line);
                key_out.push('\n');
            }
            _ => {}
        }
        if trimmed.starts_with("-----END ") {
            mode = 0;
        }
    }
    (cert_out.into_bytes(), key_out.into_bytes())
}

#[derive(Deserialize)]
struct TraefikCertEntry {
    #[serde(default)]
    domain: Option<TraefikCertDomain>,
    certificate: String,
    key: String,
}

#[derive(Deserialize, Default)]
struct TraefikCertDomain {
    #[serde(default)]
    main: String,
}

/// Parse certificate PEM + private key PEM, eagerly verifying both the keypair match
/// (`CertifiedKey::keys_match`) and X.509 metadata (`notAfter`, SAN DNS names).
pub fn parse_cert_metadata(cert_pem: &[u8], key_pem: &[u8]) -> Result<StoredCert, String> {
    use x509_cert::der::Decode;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::SubjectAltName;

    crate::tls::ensure_crypto_provider();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("invalid certificate PEM: {e}"))?;
    let leaf_der = certs
        .first()
        .ok_or_else(|| "no certificate in PEM".to_string())?;

    // Eagerly validate key PEM & cert/key match so corrupt files can never poison SniCertResolver
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| format!("invalid private key PEM: {e}"))?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| format!("unsupported private key: {e}"))?;
    let ck = CertifiedKey::new(certs.clone(), signing_key);
    ck.keys_match()
        .map_err(|e| format!("certificate and private key mismatch: {e}"))?;

    let cert = x509_cert::Certificate::from_der(leaf_der.as_ref())
        .map_err(|e| format!("failed to decode leaf X.509 DER: {e}"))?;

    let validity = cert.tbs_certificate().validity();
    let not_before_unix = validity.not_before.to_unix_duration().as_secs();
    let not_after_unix = validity.not_after.to_unix_duration().as_secs();

    let mut sans = Vec::new();
    match cert.tbs_certificate().get_extension::<SubjectAltName>() {
        Ok(Some((_, san_ext))) => {
            for gn in &san_ext.0 {
                if let GeneralName::DnsName(d) = gn {
                    let norm = d.as_str().trim().trim_end_matches('.').to_ascii_lowercase();
                    if !norm.is_empty() && !sans.contains(&norm) {
                        sans.push(norm);
                    }
                }
            }
        }
        Ok(None) => {}
        Err(e) => return Err(format!("malformed SubjectAltName extension: {e}")),
    }

    let digest = Sha256::digest(leaf_der.as_ref());
    let fingerprint = crate::util::hex_encode(&digest[..16]);

    let main_domain = sans
        .first()
        .cloned()
        .unwrap_or_else(|| "default".to_string());

    const CN_OID: x509_cert::der::oid::ObjectIdentifier =
        x509_cert::der::oid::ObjectIdentifier::new_unwrap("2.5.4.3");
    let mut common_name = String::new();
    'cn_search: for rdn in cert.tbs_certificate().subject().as_ref().iter() {
        for atv in rdn.as_ref().iter() {
            if atv.oid == CN_OID {
                if let Ok(s) = x509_cert::der::asn1::Utf8StringRef::try_from(&atv.value) {
                    common_name = s.as_str().trim().to_string();
                    break 'cn_search;
                }
                if let Ok(s) = x509_cert::der::asn1::PrintableStringRef::try_from(&atv.value) {
                    common_name = s.as_str().trim().to_string();
                    break 'cn_search;
                }
                if let Ok(s) = x509_cert::der::asn1::Ia5StringRef::try_from(&atv.value) {
                    common_name = s.as_str().trim().to_string();
                    break 'cn_search;
                }
            }
        }
    }
    if common_name.is_empty() {
        common_name = main_domain.clone();
    }

    Ok(StoredCert {
        fingerprint,
        main_domain,
        common_name,
        sans,
        cert_pem: cert_pem.to_vec(),
        key_pem: key_pem.to_vec(),
        not_before_unix,
        not_after_unix,
        resolver: None,
    })
}

fn sanitize_domain_filename(domain: &str) -> String {
    domain
        .trim()
        .to_ascii_lowercase()
        .replace('*', "_wildcard_")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

struct DirLockGuard(fs::File);

impl Drop for DirLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn acquire_dir_lock(dir: &Path) -> Option<DirLockGuard> {
    let lock_path = dir.join(".acme.lock");
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(&lock_path) {
        Ok(f) => f,
        Err(e) => {
            warn!(path = %lock_path.display(), error = %e, "failed to open ACME advisory lock file");
            return None;
        }
    };
    loop {
        match file.lock() {
            Ok(()) => return Some(DirLockGuard(file)),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                warn!(path = %lock_path.display(), error = %e, "failed to acquire ACME advisory lock");
                return None;
            }
        }
    }
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            let dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Atomically write a file via a unique temp path in the same directory created with `0600` mode
/// before writing secret bytes (eliminating world-readable TOCTOU windows and `.tmp` collisions).
fn write_atomic(path: &Path, data: &[u8], secret: bool) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("acme");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{fname}.{}.{seq}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret { 0o600 } else { 0o644 });
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sync_parent_dir(path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_time_depends_on_the_lifetime() {
        const DAY: u64 = 24 * 60 * 60;
        let pair = rcgen::generate_simple_self_signed(vec!["a.example.com".into()]).unwrap();
        let mut cert = parse_cert_metadata(
            pair.cert.pem().as_bytes(),
            pair.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        assert!(cert.not_before_unix < cert.not_after_unix);
        let start = 20_000 * DAY;
        for (lifetime, at_most, left) in [
            (398 * DAY, 30 * DAY, 30 * DAY),
            (90 * DAY, 30 * DAY, 30 * DAY),
            (45 * DAY, 30 * DAY, 15 * DAY),
            (6 * DAY, 30 * DAY, 2 * DAY),
            (3 * 3600, 30 * DAY, 3600),
            (6 * DAY, DAY, DAY),
            (DAY, DAY, 8 * 3600),
            (0, 30 * DAY, 0),
        ] {
            cert.not_before_unix = start;
            cert.not_after_unix = start + lifetime;
            assert_eq!(
                cert.renewal_time(Duration::from_secs(at_most)),
                start + lifetime - left,
                "{lifetime}"
            );
        }
        // Not valid at any time.
        cert.not_after_unix = start - 1;
        assert_eq!(cert.renewal_time(RENEWAL_WINDOW), start - 1);
    }

    #[test]
    fn imports_traefik_acme_json_leniently_and_persists_certs_with_0600_keys() {
        let dir =
            std::env::temp_dir().join(format!("axle_acme_storage_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let storage = AcmeStorage::new(dir.clone()).unwrap();

        let ck = rcgen::generate_simple_self_signed(vec![
            "app.example.com".into(),
            "*.example.com".into(),
        ])
        .unwrap();
        let cert_b64 = BASE64_STD.encode(ck.cert.pem().as_bytes());
        let key_b64 = BASE64_STD.encode(ck.signing_key.serialize_pem().as_bytes());

        // Include a malformed entry with `domain: null` alongside a valid entry
        let acme_json = serde_json::json!({
            "letsencrypt": {
                "Certificates": [
                    { "domain": null, "certificate": "not-base64!!!", "key": "bad" },
                    {
                        "domain": { "main": "*.example.com", "sans": ["app.example.com"] },
                        "certificate": cert_b64,
                        "key": key_b64
                    }
                ]
            }
        });
        let acme_path = dir.join("acme.json");
        fs::write(&acme_path, serde_json::to_vec(&acme_json).unwrap()).unwrap();

        let imported = storage.import_traefik_acme_json(&acme_path).unwrap();
        assert_eq!(imported, 1);

        // Re-importing when `domain.main` (`*.example.com`) != `SAN[0]` (`app.example.com`)
        // must recognize SAN coverage and skip overwriting (idempotent = 0).
        assert_eq!(storage.import_traefik_acme_json(&acme_path).unwrap(), 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let pem_mode = fs::metadata(dir.join("certs/_wildcard_.example.com.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(pem_mode, 0o600);
        }

        let loaded = storage.load_all_certs().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].sans.contains(&"app.example.com".to_string()));
        assert!(loaded[0].sans.contains(&"*.example.com".to_string()));
        assert!(!loaded[0].is_expired());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn syncs_issued_certs_back_to_traefik_acme_json_preserving_account_and_other_resolvers() {
        let dir = std::env::temp_dir().join(format!(
            "axle_acme_sync_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let storage = AcmeStorage::new(dir.clone()).unwrap();
        let acme_path = dir.join("acme.json");

        // Pre-existing Traefik acme.json with Account + another resolver + one existing cert
        let existing_ck =
            rcgen::generate_simple_self_signed(vec!["old.example.com".into()]).unwrap();
        let initial_json = serde_json::json!({
            "letsencrypt": {
                "Account": { "Email": "ops@example.com", "PrivateKey": "KEEP_ME" },
                "Certificates": [{
                    "domain": { "main": "old.example.com", "sans": [] },
                    "certificate": BASE64_STD.encode(existing_ck.cert.pem().as_bytes()),
                    "key": BASE64_STD.encode(existing_ck.signing_key.serialize_pem().as_bytes()),
                    "Store": "default"
                }]
            },
            "other-resolver": {
                "Account": { "Email": "other@example.com" },
                "Certificates": []
            }
        });
        fs::write(
            &acme_path,
            serde_json::to_vec_pretty(&initial_json).unwrap(),
        )
        .unwrap();

        // Newly issued Axle cert for gwen-llm.example.com
        let new_ck =
            rcgen::generate_simple_self_signed(vec!["gwen-llm.example.com".into()]).unwrap();
        let new_cert = parse_cert_metadata(
            new_ck.cert.pem().as_bytes(),
            new_ck.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();

        // First sync appends gwen-llm.example.com without losing Account, other-resolver, or old.example.com
        assert!(storage
            .sync_traefik_acme_json(&acme_path, &[&new_cert])
            .unwrap());
        // Second sync with same cert is a no-op (returns false)
        assert!(!storage
            .sync_traefik_acme_json(&acme_path, &[&new_cert])
            .unwrap());

        let synced: serde_json::Value =
            serde_json::from_slice(&fs::read(&acme_path).unwrap()).unwrap();
        assert_eq!(synced["letsencrypt"]["Account"]["PrivateKey"], "KEEP_ME");
        assert_eq!(
            synced["other-resolver"]["Account"]["Email"],
            "other@example.com"
        );
        let certs = synced["letsencrypt"]["Certificates"].as_array().unwrap();
        assert_eq!(certs.len(), 2);
        assert!(certs
            .iter()
            .any(|c| c["domain"]["main"] == "old.example.com"));
        let gwen_entry = certs
            .iter()
            .find(|c| c["domain"]["main"] == "gwen-llm.example.com")
            .expect("gwen-llm entry present in acme.json");
        assert!(
            gwen_entry["domain"].get("sans").is_none(),
            "empty sans should be omitted (Traefik omitempty)"
        );
        let decoded_cert = BASE64_STD
            .decode(gwen_entry["certificate"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded_cert, new_cert.cert_pem);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&acme_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Empty active_certs never clobbers existing file
        assert!(!storage.sync_traefik_acme_json(&acme_path, &[]).unwrap());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&acme_path).unwrap()).unwrap()
                ["letsencrypt"]["Certificates"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_traefik_acme_json_handles_wildcard_roundtrip_narrower_cert_and_validation() {
        let dir = std::env::temp_dir().join(format!(
            "axle_acme_sync_edge_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let storage = AcmeStorage::new(dir.clone()).unwrap();
        let acme_path = dir.join("acme.json");

        // 1. Round-trip import + sync where Traefik domain.main (`*.example.com`) != SAN[0] (`app.example.com`)
        //    and resolver key has mixed case (`LetsEncrypt`).
        let wild_ck1 = rcgen::generate_simple_self_signed(vec![
            "app.example.com".into(),
            "*.example.com".into(),
        ])
        .unwrap();
        let initial = serde_json::json!({
            "LetsEncrypt": {
                "Account": { "Email": "ops@example.com" },
                "Certificates": [{
                    "domain": { "main": "*.example.com", "sans": ["app.example.com"] },
                    "certificate": BASE64_STD.encode(wild_ck1.cert.pem().as_bytes()),
                    "key": BASE64_STD.encode(wild_ck1.signing_key.serialize_pem().as_bytes()),
                    "Store": "custom-store"
                }]
            }
        });
        fs::write(&acme_path, serde_json::to_vec_pretty(&initial).unwrap()).unwrap();
        assert_eq!(storage.import_traefik_acme_json(&acme_path).unwrap(), 1);
        let loaded = storage.load_all_certs().unwrap();
        assert_eq!(loaded.len(), 1);
        let refs: Vec<&StoredCert> = loaded.iter().collect();
        // Startup sync after import MUST be a no-op (no duplicate entry, no duplicate resolver key)
        assert!(!storage.sync_traefik_acme_json(&acme_path, &refs).unwrap());

        // 2. Renewing the same SAN set updates in-place while preserving `domain.main = *.example.com` and `Store`
        let wild_ck2 = rcgen::generate_simple_self_signed(vec![
            "app.example.com".into(),
            "*.example.com".into(),
        ])
        .unwrap();
        let wild_cert2 = parse_cert_metadata(
            wild_ck2.cert.pem().as_bytes(),
            wild_ck2.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        assert!(storage
            .sync_traefik_acme_json(&acme_path, &[&wild_cert2])
            .unwrap());
        let after_renew: serde_json::Value =
            serde_json::from_slice(&fs::read(&acme_path).unwrap()).unwrap();
        assert!(
            after_renew.get("letsencrypt").is_none(),
            "should reuse existing LetsEncrypt key instead of adding duplicate lowercase key"
        );
        let renew_certs = after_renew["LetsEncrypt"]["Certificates"]
            .as_array()
            .unwrap();
        assert_eq!(renew_certs.len(), 1);
        assert_eq!(renew_certs[0]["domain"]["main"], "*.example.com");
        assert_eq!(renew_certs[0]["Store"], "custom-store");
        assert_eq!(
            BASE64_STD
                .decode(renew_certs[0]["certificate"].as_str().unwrap())
                .unwrap(),
            wild_cert2.cert_pem
        );

        // 3. Narrower single-domain cert (`app.example.com`) must NOT overwrite broader wildcard entry
        let narrow_ck = rcgen::generate_simple_self_signed(vec!["app.example.com".into()]).unwrap();
        let narrow_cert = parse_cert_metadata(
            narrow_ck.cert.pem().as_bytes(),
            narrow_ck.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        assert!(storage
            .sync_traefik_acme_json(&acme_path, &[&narrow_cert])
            .unwrap());
        let after_narrow: serde_json::Value =
            serde_json::from_slice(&fs::read(&acme_path).unwrap()).unwrap();
        let narrow_certs = after_narrow["LetsEncrypt"]["Certificates"]
            .as_array()
            .unwrap();
        assert_eq!(narrow_certs.len(), 2);
        assert!(narrow_certs
            .iter()
            .any(|c| c["domain"]["main"] == "*.example.com"));
        assert!(narrow_certs
            .iter()
            .any(|c| c["domain"]["main"] == "app.example.com"));

        // 4. SAN-less cert (main_domain == "default") is skipped
        let mut sanless = narrow_cert.clone();
        sanless.sans.clear();
        sanless.main_domain = "default".to_string();
        assert!(!storage
            .sync_traefik_acme_json(&acme_path, &[&sanless])
            .unwrap());

        // 5. `"Certificates": null` (Traefik empty slice serialization) succeeds
        let null_path = dir.join("acme_null.json");
        fs::write(
            &null_path,
            br#"{"letsencrypt":{"Account":{},"Certificates":null}}"#,
        )
        .unwrap();
        assert!(storage
            .sync_traefik_acme_json(&null_path, &[&narrow_cert])
            .unwrap());
        let after_null: serde_json::Value =
            serde_json::from_slice(&fs::read(&null_path).unwrap()).unwrap();
        assert_eq!(
            after_null["letsencrypt"]["Certificates"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // 6. Corrupt non-array `"Certificates": {}` returns InvalidData and does NOT clobber file
        let bad_certs_path = dir.join("acme_bad_certs.json");
        let bad_payload = br#"{"letsencrypt":{"Account":{},"Certificates":{"unexpected":1}}}"#;
        fs::write(&bad_certs_path, bad_payload).unwrap();
        let err = storage
            .sync_traefik_acme_json(&bad_certs_path, &[&narrow_cert])
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&bad_certs_path).unwrap(), bad_payload);

        // 7. Malformed JSON returns InvalidData and does NOT clobber file
        let malformed_path = dir.join("acme_malformed.json");
        fs::write(&malformed_path, b"{not json").unwrap();
        let err = storage
            .sync_traefik_acme_json(&malformed_path, &[&narrow_cert])
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&malformed_path).unwrap(), b"{not json");

        // 8. Symlink target is rejected (O_NOFOLLOW) and target is not clobbered
        #[cfg(unix)]
        {
            let target = dir.join("real_target.json");
            fs::write(&target, b"KEEP_TARGET").unwrap();
            let link = dir.join("acme_symlink.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(storage
                .sync_traefik_acme_json(&link, &[&narrow_cert])
                .is_err());
            assert_eq!(fs::read(&target).unwrap(), b"KEEP_TARGET");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exports_traefik_acme_json_with_0600_and_roundtrips_via_import() {
        let dir =
            std::env::temp_dir().join(format!("axle_acme_export_roundtrip_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ck1 = rcgen::generate_simple_self_signed(vec![
            "app.example.com".into(),
            "www.example.com".into(),
        ])
        .unwrap();
        let mut cert1 = parse_cert_metadata(
            ck1.cert.pem().as_bytes(),
            ck1.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        cert1.resolver = Some("letsencrypt".to_string());

        let ck2 = rcgen::generate_simple_self_signed(vec!["*.wild.example.com".into()]).unwrap();
        let mut cert2 = parse_cert_metadata(
            ck2.cert.pem().as_bytes(),
            ck2.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        cert2.resolver = Some("letsencrypt-dns".to_string());

        let export_path = dir.join("exported/acme.json");
        export_traefik_acme_json(
            &export_path,
            "letsencrypt",
            "ops@example.com",
            Some("https://acme-v02.api.letsencrypt.org/acme/acct/42"),
            &[&cert1, &cert2],
        )
        .expect("export acme.json");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&export_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "exported acme.json MUST be mode 0600");
        }

        let json: serde_json::Value =
            serde_json::from_slice(&fs::read(&export_path).unwrap()).unwrap();
        assert_eq!(json["letsencrypt"]["Account"]["Email"], "ops@example.com");
        assert_eq!(
            json["letsencrypt"]["Certificates"][0]["domain"]["main"],
            "app.example.com"
        );
        assert_eq!(
            json["letsencrypt"]["Certificates"][0]["domain"]["sans"],
            serde_json::json!(["www.example.com"])
        );
        assert_eq!(
            json["letsencrypt-dns"]["Certificates"][0]["domain"]["main"],
            "*.wild.example.com"
        );

        // Round-trip re-import into a fresh AcmeStorage
        let import_dir = dir.join("reimport");
        let storage = AcmeStorage::new(import_dir.clone()).unwrap();
        let count = storage.import_traefik_acme_json(&export_path).unwrap();
        assert_eq!(count, 2);
        let reloaded = storage.load_all_certs().unwrap();
        assert_eq!(reloaded.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
