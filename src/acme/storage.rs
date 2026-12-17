//! Disk storage for ACME account keys & issued certificates, certificate expiry + key-pair
//! validation, atomic 0600 file writes, and lenient migration import from Traefik's `acme.json`.

use crate::acme::crypto::P256Key;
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

/// Renew certificates when less than 30 days remain before `notAfter`.
pub const RENEWAL_WINDOW: Duration = Duration::from_secs(30 * 24 * 60 * 60);

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAccountMeta {
    pub directory_url: String,
    pub email: String,
    pub kid: String,
    #[serde(default)]
    pub jwk_thumbprint: String,
}

#[derive(Clone)]
pub struct StoredCert {
    /// Stable unique key derived from leaf certificate SHA-256 hex (prevents SAN[0] collisions).
    pub fingerprint: String,
    pub main_domain: String,
    pub sans: Vec<String>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub not_after_unix: u64,
    /// Optional Traefik `certificatesResolver` name associated with this ACME certificate.
    pub resolver: Option<String>,
}

impl std::fmt::Debug for StoredCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCert")
            .field("fingerprint", &self.fingerprint)
            .field("main_domain", &self.main_domain)
            .field("sans", &self.sans)
            .field("cert_pem_bytes", &self.cert_pem.len())
            .field("key_pem", &"[REDACTED]")
            .field("not_after_unix", &self.not_after_unix)
            .field("resolver", &self.resolver)
            .finish()
    }
}

impl Drop for StoredCert {
    fn drop(&mut self) {
        for b in self.key_pem.iter_mut() {
            // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl StoredCert {
    pub fn needs_renewal(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let renew_at = self.not_after_unix.saturating_sub(RENEWAL_WINDOW.as_secs());
        now >= renew_at
    }

    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now >= self.not_after_unix
    }
}

pub struct AcmeStorage {
    dir: PathBuf,
}

impl AcmeStorage {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        fs::create_dir_all(dir.join("certs"))?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn load_or_create_account_key(&self) -> Result<P256Key, String> {
        let path = self.dir.join("account.key");
        if path.exists() {
            let pem = fs::read(&path).map_err(|e| {
                format!("failed to read ACME account key '{}': {e}", path.display())
            })?;
            return P256Key::from_pkcs8_pem(&pem);
        }
        let key = P256Key::generate()?;
        write_atomic(&path, key.to_pkcs8_pem().as_bytes(), true)
            .map_err(|e| format!("failed to save ACME account key '{}': {e}", path.display()))?;
        Ok(key)
    }

    pub fn load_account_meta(&self) -> Option<StoredAccountMeta> {
        let path = self.dir.join("account.json");
        let bytes = fs::read(path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn save_account_meta(&self, meta: &StoredAccountMeta) -> std::io::Result<()> {
        let path = self.dir.join("account.json");
        let bytes = serde_json::to_vec_pretty(meta).unwrap_or_default();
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
        write_atomic(&certs_dir.join(format!("{base}.pem")), &combined, true)?;
        Ok(())
    }

    /// Load all valid certificates stored under `<dir>/certs/` (both atomic combined `*.pem`
    /// bundles and legacy `*.crt` + `*.key` pairs).
    pub fn load_all_certs(&self) -> Vec<StoredCert> {
        let mut out = Vec::new();
        let certs_dir = self.dir.join("certs");
        let Ok(entries) = fs::read_dir(&certs_dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match path.extension().and_then(|e| e.to_str()) {
                Some("pem") => {
                    let Ok(bundle) = fs::read(&path) else {
                        continue;
                    };
                    let (cert_pem, key_pem) = split_combined_pem(&bundle);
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
                    if !key_path.exists() {
                        continue;
                    }
                    let (Ok(cert_pem), Ok(key_pem)) = (fs::read(&path), fs::read(&key_path)) else {
                        continue;
                    };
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
        out
    }

    /// Import existing Let's Encrypt certificates from Traefik's `acme.json` leniently per entry
    /// so one malformed entry never aborts migration of valid certificates. When multiple entries
    /// share the same main domain across resolvers, selects the certificate with the latest `notAfter`.
    pub fn import_traefik_acme_json(&self, path: &Path) -> usize {
        let Ok(bytes) = fs::read(path) else {
            return 0;
        };
        let Ok(root) = serde_json::from_slice::<HashMap<String, serde_json::Value>>(&bytes) else {
            warn!(path = %path.display(), "failed to parse Traefik acme.json for migration import");
            return 0;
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
                let (Ok(cert_pem), Ok(key_pem)) = (
                    BASE64_STD.decode(entry.certificate.trim()),
                    BASE64_STD.decode(entry.key.trim()),
                ) else {
                    continue;
                };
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

        let existing_certs = self.load_all_certs();
        let certs_dir = self.dir.join("certs");

        let mut imported = 0usize;
        for (base, (main, meta)) in best_by_base {
            // 1. Never overwrite a newer valid certificate already stored at the exact target path.
            let dest_pem = certs_dir.join(format!("{base}.pem"));
            let dest_has_newer = fs::read(&dest_pem).ok().is_some_and(|bundle| {
                let (c_pem, k_pem) = split_combined_pem(&bundle);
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
        imported
    }
}

/// Atomically export active non-expired ACME certificates to a Traefik v2/v3-compatible
/// `acme.json` file with `0600` permissions on Unix (via temp file + `sync_all` + `rename`).
pub fn export_traefik_acme_json(
    path: &Path,
    default_resolver: &str,
    account_email: &str,
    account_kid: Option<&str>,
    certs: &[&StoredCert],
) -> std::io::Result<()> {
    use std::collections::BTreeMap;

    let default_res = if default_resolver.trim().is_empty() {
        "letsencrypt"
    } else {
        default_resolver.trim()
    };

    let mut by_resolver: BTreeMap<String, Vec<&StoredCert>> = BTreeMap::new();
    for cert in certs {
        if cert.is_expired() {
            continue;
        }
        let resolver_name = cert
            .resolver
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_res)
            .to_string();
        by_resolver.entry(resolver_name).or_default().push(*cert);
    }
    // Always emit at least the default resolver bucket so external cert-dumpers see valid schema.
    by_resolver.entry(default_res.to_string()).or_default();

    let mut root = serde_json::Map::new();
    for (resolver_name, mut list) in by_resolver {
        list.sort_by(|a, b| {
            a.main_domain
                .cmp(&b.main_domain)
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });

        let cert_entries: Vec<serde_json::Value> = list
            .into_iter()
            .map(|c| {
                let sans: Vec<&str> = c
                    .sans
                    .iter()
                    .filter(|s| s.as_str() != c.main_domain)
                    .map(String::as_str)
                    .collect();
                serde_json::json!({
                    "domain": {
                        "main": c.main_domain,
                        "sans": sans,
                    },
                    "certificate": BASE64_STD.encode(&c.cert_pem),
                    "key": BASE64_STD.encode(&c.key_pem),
                    "Store": "default",
                })
            })
            .collect();

        let registration = match account_kid.filter(|s| !s.is_empty()) {
            Some(uri) => serde_json::json!({
                "body": { "status": "valid" },
                "uri": uri,
            }),
            None => serde_json::Value::Null,
        };

        root.insert(
            resolver_name,
            serde_json::json!({
                "Account": {
                    "Email": account_email,
                    "Registration": registration,
                    "KeyType": "EC256",
                },
                "Certificates": cert_entries,
            }),
        );
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(&serde_json::Value::Object(root))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_atomic(path, &bytes, true)
}

fn san_list_covers_domain(cert_sans: &[String], needed: &str) -> bool {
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
    use std::fmt::Write as _;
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

    let not_after_unix = cert
        .tbs_certificate()
        .validity()
        .not_after
        .to_unix_duration()
        .as_secs();

    let mut sans = Vec::new();
    if let Ok(Some((_, san_ext))) = cert.tbs_certificate().get_extension::<SubjectAltName>() {
        for gn in &san_ext.0 {
            if let GeneralName::DnsName(d) = gn {
                let norm = d.as_str().trim().trim_end_matches('.').to_ascii_lowercase();
                if !norm.is_empty() && !sans.contains(&norm) {
                    sans.push(norm);
                }
            }
        }
    }

    let digest = Sha256::digest(leaf_der.as_ref());
    let mut fingerprint = String::with_capacity(32);
    for b in &digest[..16] {
        let _ = write!(fingerprint, "{b:02x}");
    }

    let main_domain = sans
        .first()
        .cloned()
        .unwrap_or_else(|| "default".to_string());

    Ok(StoredCert {
        fingerprint,
        main_domain,
        sans,
        cert_pem: cert_pem.to_vec(),
        key_pem: key_pem.to_vec(),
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let imported = storage.import_traefik_acme_json(&acme_path);
        assert_eq!(imported, 1);

        // Re-importing when `domain.main` (`*.example.com`) != `SAN[0]` (`app.example.com`)
        // must recognize SAN coverage and skip overwriting (idempotent = 0).
        assert_eq!(storage.import_traefik_acme_json(&acme_path), 0);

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

        let loaded = storage.load_all_certs();
        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].sans.contains(&"app.example.com".to_string()));
        assert!(loaded[0].sans.contains(&"*.example.com".to_string()));
        assert!(!loaded[0].is_expired());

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
        let count = storage.import_traefik_acme_json(&export_path);
        assert_eq!(count, 2);
        let reloaded = storage.load_all_certs();
        assert_eq!(reloaded.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
