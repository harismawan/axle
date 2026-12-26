use crate::config::{normalize_route_host, ClientAuthMode, TlsConfig};
use crate::net::client_auth::ClientAuth;
#[cfg(any(feature = "k8s", feature = "pangolin"))]
use crate::net::client_auth::ClientAuthPolicy;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Once, OnceLock, Weak};
use tokio_rustls::TlsAcceptor;

pub(crate) use crate::util::ZeroizingBytes;
use crate::util::{with_ascii_lowercased_253, zeroize_bytes};

/// Maximum bytes read from a single TLS certificate, key, CA bundle, or CRL file (4 MiB).
pub(crate) const MAX_TLS_FILE_BYTES: usize = 4 * 1024 * 1024;

#[inline]
fn sha256_prefix_u64(digest: &[u8]) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(arr)
}

#[inline]
fn lookup_exact_or_wildcard<'a, V>(
    exact: &'a HashMap<String, V>,
    wildcards: &'a HashMap<String, V>,
    lower: &str,
) -> Option<&'a V> {
    if let Some(v) = exact.get(lower) {
        return Some(v);
    }
    if !wildcards.is_empty() {
        if let Some(dot) = lower.find('.') {
            if dot > 0 {
                return wildcards.get(&lower[dot + 1..]);
            }
        }
    }
    None
}

#[cfg(feature = "pangolin")]
fn build_reject_all_server_config(alpn_protocols: Vec<Vec<u8>>) -> rustls::ServerConfig {
    let mut cfg = rustls::ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(RejectAllClientCertVerifier))
        .with_cert_resolver(Arc::new(RejectAllCertResolver));
    cfg.alpn_protocols = alpn_protocols;
    cfg
}

/// Read a private key PEM file with bounded size, warning on overly permissive Unix file modes
/// (`0o077`), and zeroize the PEM buffer on drop.
pub(crate) fn read_bounded_private_key_file(
    path: impl AsRef<std::path::Path>,
    label: &str,
    max_bytes: usize,
) -> io::Result<ZeroizingBytes> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(meta) = crate::core::storage::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format_args!("{mode:04o}"),
                    "{label} has overly permissive Unix permissions (recommended 0600)"
                );
            }
        }
    }
    read_bounded_tls_file(path, label, max_bytes).map(ZeroizingBytes::new)
}

/// Open and read a regular TLS PEM file with `O_NONBLOCK` on Unix (preventing hangs on FIFOs or
/// device nodes like `/dev/zero`) and an explicit upper byte cap.
pub(crate) fn read_bounded_tls_file(
    path: impl AsRef<std::path::Path>,
    label: &str,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    crate::util::read_bounded_regular_file(path.as_ref(), label, max_bytes as u64, true)
}

static INIT_TLS_CRYPTO: Once = Once::new();

/// Install the process-wide `rustls` AWS-LC `CryptoProvider` (with post-quantum `X25519MLKEM768`
/// preferred by default) once (idempotent).
pub(crate) fn ensure_crypto_provider() {
    INIT_TLS_CRYPTO.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Danger verifier that accepts any server certificate (only used when the operator explicitly
/// enables `insecure_skip_verify` on an upstream client or Kubernetes kubeconfig).
#[derive(Debug)]
pub(crate) struct NoCertificateVerification;

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Optional server TLS protocol version, cipher suite, curve, SNI, ALPN, and client-auth policy
/// (from `server.tls` or Traefik `tls.options`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsServerOptions {
    /// When `true`, enforce TLS 1.3 only (`minVersion: VersionTLS13` / `"1.3"`).
    /// When `false`, allow TLS 1.3 and TLS 1.2 (`rustls::ALL_VERSIONS`).
    pub min_tls13: bool,
    /// When `true`, cap protocol version at TLS 1.2 (`maxVersion: VersionTLS12` / `"1.2"`).
    /// Combining `min_tls13: true` with `max_tls12: true` is invalid and fails closed.
    pub max_tls12: bool,
    /// Optional ordered cipher suite names (Traefik / IANA names). When empty, uses the
    /// `aws-lc-rs` default cipher suites.
    pub cipher_suites: Vec<String>,
    /// Optional ordered key-exchange group preferences (e.g. `X25519MLKEM768`,
    /// `SecP256r1MLKEM768`, `X25519`, `CurveP256`, `CurveP384`). When empty, uses the
    /// `aws-lc-rs` default (`X25519MLKEM768` first, followed by X25519/P-256/P-384).
    pub curve_preferences: Vec<String>,
    /// When `true`, reject TLS handshakes when SNI does not match an explicit certificate SAN
    /// instead of falling back to the default certificate (Traefik `sniStrict: true`).
    pub sni_strict: bool,
    /// Optional ALPN protocol list (e.g. `["h2", "http/1.1"]` or `["http/1.1"]`).
    /// When empty, defaults to `["h2", "http/1.1"]`. `acme-tls/1` is always stripped here.
    pub alpn_protocols: Vec<String>,
    /// Optional client-certificate policy (`(ca_entries, require_cert)`) applied when
    /// `tls.options.*.clientAuth` is configured (e.g. Pangolin dynamic/file TLS options).
    /// Each entry is either inline PEM (`-----BEGIN ...`) or a local regular file path.
    pub default_client_auth: Option<(Vec<String>, bool)>,
    /// When `true`, fail closed by rejecting all TLS handshakes governed by this option
    /// (e.g. invalid version range, unknown `tls.options`, or conflicting router policies).
    pub fail_closed: bool,
}

#[cfg(feature = "pangolin")]
impl TlsServerOptions {
    /// Returns `true` when any non-default TLS policy constraint (version range, cipher suites,
    /// curve preferences, strict SNI, ALPN, or fail-closed) is configured.
    pub fn has_non_default_policy(&self) -> bool {
        self.min_tls13
            || self.max_tls12
            || self.sni_strict
            || self.fail_closed
            || !self.cipher_suites.is_empty()
            || !self.curve_preferences.is_empty()
            || !self.alpn_protocols.is_empty()
    }
}

/// Parse a Traefik or YAML TLS minimum version string (`"VersionTLS13"`, `"1.3"`,
/// `"VersionTLS12"`, `"1.2"`). Returns `Ok(true)` for TLS 1.3 only, `Ok(false)` for TLS 1.2+.
pub fn parse_tls_min_version_is_13(raw: &str) -> Result<bool, String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "versiontls13" | "tls13" | "tls1.3" | "1.3" => Ok(true),
        "versiontls12" | "tls12" | "tls1.2" | "1.2" | "" => Ok(false),
        other => Err(format!(
            "unsupported TLS min_version '{other}' (expected VersionTLS12/1.2 or VersionTLS13/1.3)"
        )),
    }
}

/// Parse a Traefik or YAML TLS maximum version string (`"VersionTLS13"`, `"1.3"`,
/// `"VersionTLS12"`, `"1.2"`). Returns `Ok(true)` for TLS 1.2 max, `Ok(false)` for TLS 1.3 max.
pub fn parse_tls_max_version_is_12(raw: &str) -> Result<bool, String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "versiontls12" | "tls12" | "tls1.2" | "1.2" => Ok(true),
        "versiontls13" | "tls13" | "tls1.3" | "1.3" | "" => Ok(false),
        other => Err(format!(
            "unsupported TLS max_version '{other}' (expected VersionTLS12/1.2 or VersionTLS13/1.3)"
        )),
    }
}

/// Resolve a Traefik / IANA cipher suite name to an `aws-lc-rs` `SupportedCipherSuite`.
pub fn resolve_cipher_suite(name: &str) -> Option<rustls::SupportedCipherSuite> {
    use rustls::crypto::aws_lc_rs::cipher_suite;
    match name.trim().to_ascii_uppercase().as_str() {
        "TLS_AES_256_GCM_SHA384" | "TLS13_AES_256_GCM_SHA384" => {
            Some(cipher_suite::TLS13_AES_256_GCM_SHA384)
        }
        "TLS_AES_128_GCM_SHA256" | "TLS13_AES_128_GCM_SHA256" => {
            Some(cipher_suite::TLS13_AES_128_GCM_SHA256)
        }
        "TLS_CHACHA20_POLY1305_SHA256" | "TLS13_CHACHA20_POLY1305_SHA256" => {
            Some(cipher_suite::TLS13_CHACHA20_POLY1305_SHA256)
        }
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
            Some(cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
        }
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
            Some(cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        | "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305" => {
            Some(cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
            Some(cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
            Some(cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" | "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305" => {
            Some(cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        _ => None,
    }
}

fn effective_alpn_protocols(opts: &TlsServerOptions) -> Vec<Vec<u8>> {
    if opts.alpn_protocols.is_empty() {
        return vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    let filtered: Vec<Vec<u8>> = opts
        .alpn_protocols
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("acme-tls/1"))
        .map(|s| s.as_bytes().to_vec())
        .collect();
    if filtered.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        filtered
    }
}

/// Returns `true` when `name` matches a TLS key-exchange curve or post-quantum hybrid group
/// supported by Axle's `aws-lc-rs` provider.
pub fn is_supported_kx_group(name: &str) -> bool {
    resolve_kx_group(name).is_some()
}

fn resolve_kx_group(name: &str) -> Option<&'static dyn rustls::crypto::SupportedKxGroup> {
    use rustls::crypto::aws_lc_rs::kx_group;
    match name.trim().to_ascii_lowercase().as_str() {
        "x25519mlkem768" => Some(kx_group::X25519MLKEM768),
        "secp256r1mlkem768" | "p256mlkem768" => Some(kx_group::SECP256R1MLKEM768),
        "mlkem768" => Some(kx_group::MLKEM768),
        "mlkem1024" => Some(kx_group::MLKEM1024),
        "x25519" => Some(kx_group::X25519),
        "curvep256" | "p256" | "secp256r1" => Some(kx_group::SECP256R1),
        "curvep384" | "p384" | "secp384r1" => Some(kx_group::SECP384R1),
        _ => None,
    }
}

fn build_server_config_builder(
    opts: &TlsServerOptions,
) -> io::Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>> {
    ensure_crypto_provider();
    if opts.min_tls13 && opts.max_tls12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TLS version range: minVersion (1.3) exceeds maxVersion (1.2)",
        ));
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !opts.cipher_suites.is_empty() {
        let mut suites = Vec::with_capacity(opts.cipher_suites.len() + 3);
        let mut has_tls13_suite = false;
        for raw in &opts.cipher_suites {
            if let Some(cs) = resolve_cipher_suite(raw) {
                if matches!(cs, rustls::SupportedCipherSuite::Tls13(_)) {
                    has_tls13_suite = true;
                }
                if !suites.contains(&cs) {
                    suites.push(cs);
                }
            } else {
                tracing::debug!(
                    cipher_suite = %raw,
                    "skipping unsupported TLS cipherSuite not provided by rustls/aws-lc-rs"
                );
            }
        }
        if suites.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "none of the configured TLS cipherSuites are supported by rustls/aws-lc-rs",
            ));
        }
        // Match Go/Traefik semantics: `cipherSuites` typically constrains TLS 1.2 suites while
        // keeping standard TLS 1.3 suites enabled unless `maxVersion: VersionTLS12` is set or
        // TLS 1.3 suites were explicitly restricted.
        if !opts.max_tls12 && !has_tls13_suite {
            use rustls::crypto::aws_lc_rs::cipher_suite;
            for cs in [
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS13_AES_128_GCM_SHA256,
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ] {
                if !suites.contains(&cs) {
                    suites.push(cs);
                }
            }
        }
        provider.cipher_suites = suites;
    }
    if !opts.curve_preferences.is_empty() {
        let mut kx_groups = Vec::with_capacity(opts.curve_preferences.len());
        for raw in &opts.curve_preferences {
            if let Some(grp) = resolve_kx_group(raw) {
                if !kx_groups
                    .iter()
                    .any(|g: &&dyn rustls::crypto::SupportedKxGroup| g.name() == grp.name())
                {
                    kx_groups.push(grp);
                }
            } else {
                tracing::debug!(
                    curve = %raw,
                    "skipping unsupported TLS curvePreference not provided by rustls/aws-lc-rs"
                );
            }
        }
        if !kx_groups.is_empty() {
            provider.kx_groups = kx_groups;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "none of the configured TLS curve_preferences are supported by rustls/aws-lc-rs",
            ));
        }
    }
    let versions: &[&'static rustls::SupportedProtocolVersion] = if opts.min_tls13 {
        &[&rustls::version::TLS13]
    } else if opts.max_tls12 {
        &[&rustls::version::TLS12]
    } else {
        rustls::ALL_VERSIONS
    };
    rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed to configure TLS protocol versions: {e}"),
            )
        })
}

/// Append one or more PEM-encoded CA certificates from raw bytes into `root_store`.
fn append_root_certs_from_bytes(
    root_store: &mut rustls::RootCertStore,
    pem_bytes: &[u8],
    source: &str,
    label: &str,
) -> io::Result<usize> {
    let mut added = 0usize;
    for cert_res in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = cert_res.map_err(|e| {
            let io_err = pem_to_io(e);
            io::Error::new(
                io_err.kind(),
                format!("failed to parse PEM certs in {label} '{source}': {io_err}"),
            )
        })?;
        root_store.add(cert).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid CA cert in {label} '{source}': {e}"),
            )
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no CA certificates found in {label} '{source}'"),
        ));
    }
    Ok(added)
}

/// Parse one or more PEM-encoded CA certificates from raw bytes into a `RootCertStore`.
pub(crate) fn load_root_cert_store_from_bytes(
    pem_bytes: &[u8],
    path: &str,
    label: &str,
) -> io::Result<rustls::RootCertStore> {
    let mut root_store = rustls::RootCertStore::empty();
    append_root_certs_from_bytes(&mut root_store, pem_bytes, path, label)?;
    Ok(root_store)
}

/// Load one or more PEM-encoded CA certificates from `path` into a `RootCertStore`.
#[cfg(feature = "pangolin")]
pub(crate) fn load_root_cert_store(path: &str, label: &str) -> io::Result<rustls::RootCertStore> {
    let bytes = read_bounded_tls_file(path, label, MAX_TLS_FILE_BYTES)?;
    load_root_cert_store_from_bytes(&bytes, path, label)
}

/// Load PEM-encoded CA certificates from any combination of `ca_file`, `ca_files`, and inline
/// `ca_pems` into a single `RootCertStore`.
pub(crate) fn load_root_cert_store_from_sources(
    ca_file: Option<&str>,
    ca_files: &[String],
    ca_pems: &[String],
    label: &str,
) -> io::Result<rustls::RootCertStore> {
    let mut root_store = rustls::RootCertStore::empty();
    let mut total = 0usize;
    if let Some(path) = ca_file {
        let bytes = read_bounded_tls_file(path, label, MAX_TLS_FILE_BYTES)?;
        total += append_root_certs_from_bytes(&mut root_store, &bytes, path, label)?;
    }
    for path in ca_files {
        let bytes = read_bounded_tls_file(path, label, MAX_TLS_FILE_BYTES)?;
        total += append_root_certs_from_bytes(&mut root_store, &bytes, path, label)?;
    }
    for (idx, pem) in ca_pems.iter().enumerate() {
        let source = format!("inline[{idx}]");
        total += append_root_certs_from_bytes(&mut root_store, pem.as_bytes(), &source, label)?;
    }
    if total == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no CA certificates found in {label}"),
        ));
    }
    Ok(root_store)
}

fn pem_to_io(e: pem::Error) -> io::Error {
    match e {
        pem::Error::Io(io_err) => io_err,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

/// In-memory TLS certificate entry (used by both file-based config and dynamic K8s Secret loaders).
///
/// Redacts `key_pem` in `Debug` output and scrubs private key bytes via volatile writes on drop.
#[derive(Clone)]
pub struct PemCertEntry {
    pub hosts: Vec<String>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub default: bool,
}

impl std::fmt::Debug for PemCertEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PemCertEntry")
            .field("hosts", &self.hosts)
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .field("default", &self.default)
            .finish()
    }
}

impl Drop for PemCertEntry {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key_pem);
    }
}

/// Multi-certificate SNI resolver supporting exact hostnames, RFC 6125 single-label wildcard
/// domains (`*.example.com`), and an optional default fallback certificate.
#[derive(Debug)]
pub struct SniCertResolver {
    exact: HashMap<String, Arc<CertifiedKey>>,
    /// Keyed by lowercase suffix after `*.` (e.g. `"example.com"` for `"*.example.com"`).
    wildcards: HashMap<String, Arc<CertifiedKey>>,
    default_cert: Option<Arc<CertifiedKey>>,
}

impl SniCertResolver {
    /// Construct an empty SNI resolver (rejects TLS handshakes until certificates are loaded).
    /// Useful for starting an HTTPS listener in Kubernetes controller mode before the first
    /// TLS `Secret` is synced without ever downgrading the HTTPS port to cleartext HTTP.
    pub fn empty() -> Self {
        ensure_crypto_provider();
        Self {
            exact: HashMap::new(),
            wildcards: HashMap::new(),
            default_cert: None,
        }
    }

    /// Build a resolver from in-memory PEM certificate/key entries.
    pub fn from_pem_entries(entries: &[PemCertEntry]) -> io::Result<Self> {
        ensure_crypto_provider();

        let mut parsed = Vec::with_capacity(entries.len());
        for (idx, entry) in entries.iter().enumerate() {
            let ck = Arc::new(parse_certified_key_from_pem(
                &entry.cert_pem,
                &entry.key_pem,
                &format!("certificates[{idx}]"),
            )?);
            parsed.push((entry.hosts.as_slice(), entry.default, ck));
        }
        Self::from_certified_keys(&parsed)
    }

    pub(crate) fn from_certified_keys(
        entries: &[(&[String], bool, Arc<CertifiedKey>)],
    ) -> io::Result<Self> {
        let mut exact: HashMap<String, Arc<CertifiedKey>> = HashMap::new();
        let mut wildcards: HashMap<String, Arc<CertifiedKey>> = HashMap::new();
        let mut default_cert: Option<Arc<CertifiedKey>> = None;

        for (idx, (hosts, is_default, ck)) in entries.iter().enumerate() {
            if *is_default || (hosts.is_empty() && entries.len() == 1) {
                if default_cert.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "multiple default TLS certificates configured",
                    ));
                }
                default_cert = Some(Arc::clone(ck));
            } else if hosts.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("certificates[{idx}] with empty hosts must set default: true"),
                ));
            }

            for raw_host in *hosts {
                let norm = normalize_route_host(raw_host).map_err(|msg| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid TLS SNI host '{raw_host}': {msg}"),
                    )
                })?;
                if norm.starts_with('[') || norm.parse::<std::net::IpAddr>().is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("TLS SNI does not support IP literal '{raw_host}'"),
                    ));
                }
                if let Some(suffix) = norm.strip_prefix("*.") {
                    if wildcards
                        .insert(suffix.to_string(), Arc::clone(ck))
                        .is_some()
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("duplicate wildcard TLS SNI host '{raw_host}'"),
                        ));
                    }
                } else if exact.insert(norm, Arc::clone(ck)).is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("duplicate TLS SNI host '{raw_host}'"),
                    ));
                }
            }
        }

        if exact.is_empty() && wildcards.is_empty() && default_cert.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no TLS certificates configured",
            ));
        }

        Ok(Self {
            exact,
            wildcards,
            default_cert,
        })
    }

    /// Resolve the best matching certificate for an incoming SNI server name.
    pub fn resolve_name(&self, server_name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        if let Some(raw) = server_name {
            let trimmed = raw.strip_suffix('.').unwrap_or(raw);
            if !trimmed.is_empty() && trimmed.len() <= 253 {
                let mut has_upper = false;
                for b in trimmed.bytes() {
                    if b == b'*' || b <= 0x20 || b == 0x7f {
                        return self.default_cert.as_ref().map(Arc::clone);
                    }
                    if b.is_ascii_uppercase() {
                        has_upper = true;
                    }
                }
                if has_upper {
                    return self.resolve_name_uppercase(trimmed);
                }
                return self.lookup_lower(trimmed);
            }
        }
        self.default_cert.as_ref().map(Arc::clone)
    }

    /// Resolve the best matching certificate for an incoming SNI server name,
    /// returning `None` (no fallback to `default_cert`) for `sniStrict: true`.
    pub fn resolve_name_strict(&self, server_name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        let raw = server_name?;
        let trimmed = raw.strip_suffix('.').unwrap_or(raw);
        if trimmed.is_empty()
            || trimmed.len() > 253
            || trimmed.bytes().any(|b| b == b'*' || b <= 0x20 || b == 0x7f)
        {
            return None;
        }
        with_ascii_lowercased_253(trimmed, |lower| self.lookup_lower_strict(lower)).flatten()
    }

    #[inline]
    fn lookup_lower_strict(&self, lower: &str) -> Option<Arc<CertifiedKey>> {
        lookup_exact_or_wildcard(&self.exact, &self.wildcards, lower).map(Arc::clone)
    }

    #[inline]
    fn lookup_lower(&self, lower: &str) -> Option<Arc<CertifiedKey>> {
        self.lookup_lower_strict(lower)
            .or_else(|| self.default_cert.as_ref().map(Arc::clone))
    }

    #[cold]
    #[inline(never)]
    fn resolve_name_uppercase(&self, trimmed: &str) -> Option<Arc<CertifiedKey>> {
        with_ascii_lowercased_253(trimmed, |lower| self.lookup_lower(lower)).flatten()
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve_name(client_hello.server_name())
    }
}

/// Wrapper enforcing Traefik `sniStrict: true` (rejects unknown/missing SNI instead of serving
/// the default certificate).
#[derive(Debug)]
struct StrictSniCertResolver(Arc<SniCertResolver>);

impl ResolvesServerCert for StrictSniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.resolve_name_strict(client_hello.server_name())
    }
}

/// Fail-closed certificate resolver that rejects every TLS handshake.
#[derive(Debug)]
struct RejectAllCertResolver;

impl ResolvesServerCert for RejectAllCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

#[cfg(feature = "pangolin")]
#[derive(Debug)]
struct SingleCertResolver(Arc<CertifiedKey>);

#[cfg(feature = "pangolin")]
impl ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// ALPN protocol identifier for ACME TLS-ALPN-01 (RFC 8737).
#[cfg(feature = "pangolin")]
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Build a dedicated `rustls::ServerConfig` that advertises ONLY `acme-tls/1` and serves the
/// single RFC 8737 validation certificate (never routes HTTP traffic).
#[cfg(feature = "pangolin")]
pub fn build_acme_tls_alpn_server_config(
    cert: Arc<CertifiedKey>,
) -> io::Result<Arc<rustls::ServerConfig>> {
    ensure_crypto_provider();
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertResolver(cert)));
    cfg.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

pub(crate) fn parse_certified_key_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    label: &str,
) -> io::Result<CertifiedKey> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(pem_to_io)?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no certificates found in '{label}'"),
        ));
    }

    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| match e {
        pem::Error::NoItemsFound => io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no private key found in '{label}'"),
        ),
        other => pem_to_io(other),
    })?;

    let signing_key = any_supported_type(&key).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported private key in '{label}': {e}"),
        )
    })?;

    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("certificate and private key mismatch in '{label}': {e}"),
        )
    })?;
    Ok(ck)
}

/// Build a `TlsAcceptor` from a `TlsConfig` (supports both legacy single cert and multi-cert SNI).
pub fn build_tls_acceptor(tls: &TlsConfig) -> io::Result<TlsAcceptor> {
    ensure_crypto_provider();

    let has_legacy = !tls.cert_path.trim().is_empty() && !tls.key_path.trim().is_empty();
    let mut parsed: Vec<(&[String], bool, Arc<CertifiedKey>)> =
        Vec::with_capacity(tls.certificates.len() + usize::from(has_legacy));

    if has_legacy {
        let cert_pem = read_bounded_tls_file(&tls.cert_path, "tls.cert_path", MAX_TLS_FILE_BYTES)?;
        let key_pem =
            read_bounded_private_key_file(&tls.key_path, "tls.key_path", MAX_TLS_FILE_BYTES)?;
        let ck = Arc::new(parse_certified_key_from_pem(
            &cert_pem,
            &key_pem,
            &tls.cert_path,
        )?);
        parsed.push((&[], true, ck));
    }

    for cert in &tls.certificates {
        let cert_pem = read_bounded_tls_file(
            &cert.cert_path,
            "tls.certificates.cert_path",
            MAX_TLS_FILE_BYTES,
        )?;
        let key_pem = read_bounded_private_key_file(
            &cert.key_path,
            "tls.certificates.key_path",
            MAX_TLS_FILE_BYTES,
        )?;
        let ck = Arc::new(parse_certified_key_from_pem(
            &cert_pem,
            &key_pem,
            &cert.cert_path,
        )?);
        parsed.push((cert.hosts.as_slice(), cert.default, ck));
    }

    let resolver = Arc::new(SniCertResolver::from_certified_keys(&parsed)?);
    let min_tls13 = match tls.min_version.as_deref() {
        Some(v) => parse_tls_min_version_is_13(v)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
        None => false,
    };
    let tls_opts = TlsServerOptions {
        min_tls13,
        curve_preferences: tls.curve_preferences.clone(),
        ..Default::default()
    };
    build_tls_acceptor_with_resolver_and_options(resolver, tls.client_auth.as_ref(), &tls_opts)
}

/// Build a `TlsAcceptor` from an already-constructed `SniCertResolver` and optional client mTLS config.
pub fn build_tls_acceptor_with_resolver(
    resolver: Arc<SniCertResolver>,
    client_auth: Option<&crate::config::ClientAuthConfig>,
) -> io::Result<TlsAcceptor> {
    build_tls_acceptor_with_resolver_and_options(
        resolver,
        client_auth,
        &TlsServerOptions::default(),
    )
}

type CaFileContents = Result<Arc<Vec<u8>>, String>;

/// Contents of local client CA files. Each file is read once, on first use, so a change check and
/// the verifiers built after it always see the same contents.
#[derive(Default)]
#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
pub(crate) struct ClientCaFiles<'a> {
    read: std::cell::RefCell<HashMap<String, CaFileContents>>,
    /// Used for files whose storage does not answer.
    last_known: HashMap<String, Arc<Vec<u8>>>,
    /// Used instead of reading any file.
    loaded: Option<&'a HashMap<String, CaFileContents>>,
}

#[cfg(feature = "pangolin")]
impl ClientCaFiles<'_> {
    /// Read the files again, but go on with `last_known` contents where the storage does not answer.
    pub(crate) fn with_last_known(last_known: HashMap<String, Arc<Vec<u8>>>) -> Self {
        Self {
            last_known,
            ..Default::default()
        }
    }

    fn read(&self, path: &str) -> CaFileContents {
        if let Some(loaded) = self.loaded {
            let unknown = || Err(format!("mTLS CA file '{path}' could not be read"));
            return loaded.get(path).cloned().unwrap_or_else(unknown);
        }
        if let Some(contents) = self.read.borrow().get(path) {
            return contents.clone();
        }
        let contents = match read_bounded_tls_file(path, "mTLS CA file", MAX_TLS_FILE_BYTES) {
            Ok(contents) => Ok(Arc::new(contents)),
            Err(e) => match self.last_known.get(path) {
                Some(contents) if e.kind() == io::ErrorKind::TimedOut => Ok(Arc::clone(contents)),
                _ => Err(e.to_string()),
            },
        };
        self.read
            .borrow_mut()
            .insert(path.to_string(), contents.clone());
        contents
    }

    /// A file's contents, `None` when it cannot be read.
    pub(crate) fn contents(&self, path: &str) -> Option<Arc<Vec<u8>>> {
        self.read(path).ok()
    }

    /// The contents of `paths` and, for routes that are about to be replaced, of the files that were
    /// known before.
    pub(crate) fn all<'p>(
        &self,
        paths: impl Iterator<Item = &'p String>,
    ) -> HashMap<String, CaFileContents> {
        let known = self.last_known.iter();
        let known = known.map(|(path, contents)| (path.clone(), Ok(Arc::clone(contents))));
        known
            .chain(paths.map(|path| (path.clone(), self.read(path))))
            .collect()
    }
}

/// One generation of the TLS state of a gateway. TCP routes build theirs from it when they get their
/// first connection. The client CAs are part of it, so that they are the same as for HTTPS.
#[cfg(feature = "pangolin")]
#[derive(Default)]
pub struct TlsGeneration {
    pub number: u64,
    /// Contents of the client CA files, or why they could not be read.
    pub(crate) client_cas: HashMap<String, CaFileContents>,
}

#[cfg(feature = "pangolin")]
impl TlsGeneration {
    pub(crate) fn client_ca(&self, path: &str) -> Option<Arc<Vec<u8>>> {
        self.client_cas.get(path)?.as_ref().ok().cloned()
    }
}

/// Build a `TlsAcceptor` with explicit `TlsServerOptions` (`minVersion`, `maxVersion`,
/// `cipherSuites`, `curvePreferences`, `sniStrict`, `alpnProtocols`).
pub fn build_tls_acceptor_with_resolver_and_options(
    resolver: Arc<SniCertResolver>,
    client_auth: Option<&crate::config::ClientAuthConfig>,
    opts: &TlsServerOptions,
) -> io::Result<TlsAcceptor> {
    build_tls_acceptor_with_client_cas(resolver, client_auth, opts, &ClientCaFiles::default())
}

/// Like [`build_tls_acceptor_with_resolver_and_options`], taking local client CAs from `ca_files`.
#[cfg_attr(not(feature = "pangolin"), allow(unused_variables))]
pub(crate) fn build_tls_acceptor_with_client_cas(
    resolver: Arc<SniCertResolver>,
    client_auth: Option<&crate::config::ClientAuthConfig>,
    opts: &TlsServerOptions,
    ca_files: &ClientCaFiles<'_>,
) -> io::Result<TlsAcceptor> {
    let effective_resolver: Arc<dyn ResolvesServerCert> = if opts.fail_closed {
        Arc::new(RejectAllCertResolver)
    } else if opts.sni_strict {
        Arc::new(StrictSniCertResolver(resolver))
    } else {
        resolver
    };
    let builder = match build_server_config_builder(opts) {
        Ok(b) => b,
        Err(e) if opts.fail_closed => {
            tracing::warn!(error = %e, "TLS options fail-closed; rejecting handshakes");
            rustls::ServerConfig::builder()
        }
        Err(e) => return Err(e),
    };

    let mut policy_hash: u64 = 0;
    #[allow(unused_mut)]
    let mut default_mtls_policy_hash: u64 = 0;
    let mut accepted_clients = ClientAuth::None;
    let mut server_cfg = match client_auth {
        Some(ca) if ca.mode != ClientAuthMode::None => {
            let ca_bytes =
                read_bounded_tls_file(&ca.ca_file, "client_auth.ca_file", MAX_TLS_FILE_BYTES)?;
            let root_store =
                load_root_cert_store_from_bytes(&ca_bytes, &ca.ca_file, "client_auth.ca_file")?;

            let mut verifier_builder =
                rustls::server::WebPkiClientVerifier::builder(Arc::new(root_store));

            let crl_bytes = if let Some(crl_path) = &ca.crl_file {
                let bytes =
                    read_bounded_tls_file(crl_path, "client_auth.crl_file", MAX_TLS_FILE_BYTES)?;
                let crls: Vec<_> = CertificateRevocationListDer::pem_slice_iter(&bytes)
                    .collect::<Result<_, _>>()
                    .map_err(pem_to_io)?;
                if crls.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("no CRLs found in '{crl_path}'"),
                    ));
                }
                verifier_builder = verifier_builder.with_crls(crls);
                Some(bytes)
            } else {
                None
            };

            policy_hash = compute_listener_mtls_policy_hash_from_bytes(
                ca.mode,
                &ca.ca_file,
                &ca_bytes,
                ca.crl_file.as_deref(),
                crl_bytes.as_deref(),
            );

            if ca.mode == ClientAuthMode::Optional {
                verifier_builder = verifier_builder.allow_unauthenticated();
            }

            let verifier = verifier_builder.build().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("failed to build client certificate verifier: {e}"),
                )
            })?;

            accepted_clients = ClientAuth::Verify(Arc::clone(&verifier) as _);
            builder
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(effective_resolver)
        }
        _ => {
            #[cfg(feature = "pangolin")]
            if opts.fail_closed {
                default_mtls_policy_hash = REJECT_ALL_MTLS_POLICY_HASH;
                accepted_clients = ClientAuth::Unavailable;
                builder
                    .with_client_cert_verifier(Arc::new(RejectAllClientCertVerifier))
                    .with_cert_resolver(effective_resolver)
            } else if let Some((ca_entries, require_cert)) = &opts.default_client_auth {
                // Keep standalone `policy_hash = 0` here: Pangolin dynamic `default` policy
                // rotation is enforced via `PerHostTlsConfig` (`handshake_mtls_policy`), not
                // standalone `server.tls.client_auth` (`listener_mtls_policy_hash == 0` in Pangolin).
                if !*require_cert && ca_entries.is_empty() {
                    default_mtls_policy_hash = compute_default_policy_hash(opts, None);
                    builder
                        .with_no_client_auth()
                        .with_cert_resolver(effective_resolver)
                } else {
                    let (verifier, ph) =
                        build_ca_entries_verifier(ca_entries, *require_cert, "default", ca_files);
                    accepted_clients = client_auth_of(&verifier, ph);
                    default_mtls_policy_hash = if ph == REJECT_ALL_MTLS_POLICY_HASH {
                        REJECT_ALL_MTLS_POLICY_HASH
                    } else {
                        compute_default_policy_hash(opts, Some(ph))
                    };
                    builder
                        .with_client_cert_verifier(verifier)
                        .with_cert_resolver(effective_resolver)
                }
            } else {
                default_mtls_policy_hash = compute_default_policy_hash(opts, None);
                builder
                    .with_no_client_auth()
                    .with_cert_resolver(effective_resolver)
            }
            #[cfg(not(feature = "pangolin"))]
            {
                builder
                    .with_no_client_auth()
                    .with_cert_resolver(effective_resolver)
            }
        }
    };

    server_cfg.alpn_protocols = effective_alpn_protocols(opts);
    let arc_cfg = Arc::new(server_cfg);
    register_tls_policy(
        &arc_cfg,
        policy_hash,
        default_mtls_policy_hash,
        accepted_clients,
    );
    Ok(TlsAcceptor::from(arc_cfg))
}

/// A `TlsAcceptor` that rejects every handshake, for options that cannot be honored.
#[cfg(feature = "pangolin")]
pub(crate) fn build_rejecting_tls_acceptor(opts: &TlsServerOptions) -> TlsAcceptor {
    ensure_crypto_provider();
    let cfg = Arc::new(build_reject_all_server_config(effective_alpn_protocols(
        opts,
    )));
    register_tls_policy(
        &cfg,
        0,
        REJECT_ALL_MTLS_POLICY_HASH,
        ClientAuth::Unavailable,
    );
    TlsAcceptor::from(cfg)
}

/// Tunable QUIC transport parameters derived from `ServerConfig`.
#[derive(Debug, Clone, Copy)]
pub struct QuicTransportSettings {
    pub idle_timeout: std::time::Duration,
    pub keep_alive_interval: Option<std::time::Duration>,
    pub max_concurrent_bidi_streams: u32,
    pub max_concurrent_uni_streams: u32,
    pub receive_window: u32,
    pub stream_receive_window: u32,
}

impl QuicTransportSettings {
    pub fn from_server_config(cfg: &crate::config::ServerConfig) -> Self {
        let keep_alive_interval = cfg
            .http3_keep_alive_interval
            .filter(|d| !d.is_zero() && *d < cfg.idle_timeout);
        Self {
            idle_timeout: cfg.idle_timeout,
            keep_alive_interval,
            max_concurrent_bidi_streams: cfg.http3_max_concurrent_bidi_streams.max(1),
            max_concurrent_uni_streams: cfg.http3_max_concurrent_uni_streams.max(3),
            receive_window: cfg.http3_receive_window.max(64 * 1024),
            stream_receive_window: cfg.http3_stream_receive_window.max(16 * 1024),
        }
    }
}

/// Lock-free weak-referenced table mapping live `Arc<rustls::ServerConfig>` instances to their
/// exact listener & default mTLS policy hashes computed when building the acceptor.
///
/// Readers (`listener_mtls_policy_hash_for_config`, `default_mtls_policy_hash_for_config`) use
/// `ArcSwap::load()` (wait-free on the hot accept path, zero mutex contention across `SO_REUSEPORT`
/// workers) and compare `Weak::as_ptr` directly against `Arc::as_ptr` (safe against ABA because
/// holding a `Weak` keeps `ArcInner`'s heap address reserved until `weak_count == 0`, and avoids
/// atomic refcount RMWs on the shared `ServerConfig`).
type TlsPolicyEntry = (Weak<rustls::ServerConfig>, u64, u64, ClientAuth);
static TLS_POLICY_HASHES: OnceLock<arc_swap::ArcSwap<Vec<TlsPolicyEntry>>> = OnceLock::new();
static TLS_POLICY_WRITE_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

fn register_tls_policy(
    cfg: &Arc<rustls::ServerConfig>,
    listener_policy_hash: u64,
    default_mtls_policy_hash: u64,
    client_auth: ClientAuth,
) {
    let table = TLS_POLICY_HASHES.get_or_init(|| arc_swap::ArcSwap::from_pointee(Vec::new()));
    let _write_guard = TLS_POLICY_WRITE_LOCK.lock();
    let cur = table.load();
    let mut next: Vec<TlsPolicyEntry> = cur
        .iter()
        .filter(|(w, _, _, _)| w.strong_count() > 0)
        .cloned()
        .collect();
    next.push((
        Arc::downgrade(cfg),
        listener_policy_hash,
        default_mtls_policy_hash,
        client_auth,
    ));
    table.store(Arc::new(next));
}

/// Look up the exact standalone listener mTLS policy hash recorded for `cfg` when it was built.
/// Returns `0` when no standalone `server.tls.client_auth` is active on `cfg`.
pub fn listener_mtls_policy_hash_for_config(cfg: &Arc<rustls::ServerConfig>) -> u64 {
    let Some(table) = TLS_POLICY_HASHES.get() else {
        return 0;
    };
    let target = Arc::as_ptr(cfg);
    let entries = table.load();
    for (w, h, _, _) in entries.iter().rev() {
        if std::ptr::eq(Weak::as_ptr(w), target) {
            return *h;
        }
    }
    0
}

/// What `cfg` wants from client certificates.
pub(crate) fn client_auth_for_config(cfg: &Arc<rustls::ServerConfig>) -> ClientAuth {
    let Some(table) = TLS_POLICY_HASHES.get() else {
        return ClientAuth::None;
    };
    let entries = table.load();
    let mut entries = entries.iter().rev();
    entries
        .find(|(w, ..)| std::ptr::eq(Weak::as_ptr(w), Arc::as_ptr(cfg)))
        .map_or(ClientAuth::None, |(.., client_auth)| client_auth.clone())
}

/// Look up the Pangolin `tls.options.default.clientAuth` policy hash recorded for `cfg` when it
/// was built (used by HTTP/3 connections to match `PerHostTlsConfig::default_policy_hash()` and
/// trigger `421 Misdirected Request` across live default-CA rotations).
#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub fn default_mtls_policy_hash_for_config(cfg: &Arc<rustls::ServerConfig>) -> u64 {
    let Some(table) = TLS_POLICY_HASHES.get() else {
        return DEFAULT_MTLS_POLICY_HASH;
    };
    let target = Arc::as_ptr(cfg);
    let entries = table.load();
    for (w, _, def_h, _) in entries.iter().rev() {
        if std::ptr::eq(Weak::as_ptr(w), target) {
            return *def_h;
        }
    }
    DEFAULT_MTLS_POLICY_HASH
}

fn compute_listener_mtls_policy_hash_from_bytes(
    mode: ClientAuthMode,
    ca_file: &str,
    ca_bytes: &[u8],
    crl_file: Option<&str>,
    crl_bytes: Option<&[u8]>,
) -> u64 {
    use sha2::{Digest as _, Sha256};
    if mode == ClientAuthMode::None {
        return 0;
    }
    let mut h = Sha256::new();
    let mode_byte: u8 = match mode {
        ClientAuthMode::None => 0,
        ClientAuthMode::Optional => 1,
        ClientAuthMode::Required => 2,
    };
    h.update([mode_byte]);
    h.update(ca_file.as_bytes());
    h.update([0]);
    h.update((ca_bytes.len() as u64).to_be_bytes());
    h.update(ca_bytes);
    h.update([0]);
    if let Some(crl) = crl_file {
        h.update(crl.as_bytes());
        h.update([0]);
        if let Some(bytes) = crl_bytes {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        }
    }
    let digest = h.finalize();
    let hash = sha256_prefix_u64(&digest);
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Compute a stable 64-bit policy fingerprint for standalone listener `server.tls.client_auth`
/// covering `mode`, CA bundle bytes, and optional CRL bytes. Returns `0` when client auth is disabled.
/// Used to reject persistent HTTP/1.1, HTTP/2, and HTTP/3 connections across `SIGHUP` mTLS rotations
/// (e.g., CRL revocation or `optional` -> `required` upgrades) with `421 Misdirected Request`.
pub fn compute_listener_mtls_policy_hash(
    client_auth: Option<&crate::config::ClientAuthConfig>,
) -> u64 {
    let Some(ca) = client_auth.filter(|c| c.mode != ClientAuthMode::None) else {
        return 0;
    };
    let ca_bytes = read_bounded_tls_file(&ca.ca_file, "client_auth.ca_file", MAX_TLS_FILE_BYTES)
        .unwrap_or_default();
    let crl_bytes = ca.crl_file.as_deref().and_then(|crl| {
        read_bounded_tls_file(crl, "client_auth.crl_file", MAX_TLS_FILE_BYTES).ok()
    });
    compute_listener_mtls_policy_hash_from_bytes(
        ca.mode,
        &ca.ca_file,
        &ca_bytes,
        ca.crl_file.as_deref(),
        crl_bytes.as_deref(),
    )
}

/// Generate a persistent QUIC `HandshakeTokenKey` shared across all `SO_REUSEPORT` workers and
/// retained across TLS certificate rotations so Retry tokens and `NEW_TOKEN`s stay valid.
pub fn generate_quic_token_key() -> io::Result<Arc<dyn quinn::crypto::HandshakeTokenKey>> {
    use aws_lc_rs::hkdf;
    use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
    let mut master_key = [0u8; 64];
    SystemRandom::new()
        .fill(&mut master_key)
        .map_err(|_| io::Error::other("OS CSPRNG failed for QUIC token key"))?;
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(&master_key);
    zeroize_bytes(&mut master_key);
    Ok(Arc::new(prk))
}

/// Derive a QUIC (`quinn::ServerConfig`) for HTTP/3 from an existing `rustls::ServerConfig`
/// (reusing its exact `SniCertResolver` and optional client mTLS verifier while setting ALPN to `h3`
/// and disabling 0-RTT early data to prevent replay attacks on non-idempotent requests).
pub fn build_quinn_server_config_from_rustls(
    base: &rustls::ServerConfig,
    settings: QuicTransportSettings,
) -> io::Result<Arc<quinn::ServerConfig>> {
    build_quinn_server_config_with_token_key(base, settings, None)
}

/// Like [`build_quinn_server_config_from_rustls`], optionally installing a persistent
/// `HandshakeTokenKey` so TLS rotations never invalidate in-flight QUIC Retry/`NEW_TOKEN` tokens.
pub fn build_quinn_server_config_with_token_key(
    base: &rustls::ServerConfig,
    settings: QuicTransportSettings,
    token_key: Option<Arc<dyn quinn::crypto::HandshakeTokenKey>>,
) -> io::Result<Arc<quinn::ServerConfig>> {
    ensure_crypto_provider();
    let mut quic_tls = base.clone();
    quic_tls.max_early_data_size = 0;
    quic_tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(quic_tls))
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("failed to build QUIC TLS config: {e}"),
            )
        })?;

    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = quinn::IdleTimeout::try_from(settings.idle_timeout) {
        transport.max_idle_timeout(Some(idle));
    }
    // Keep server-side keep-alive disabled by default so idle connections expire via max_idle_timeout.
    transport.keep_alive_interval(settings.keep_alive_interval);
    transport.max_concurrent_bidi_streams(settings.max_concurrent_bidi_streams.into());
    transport.max_concurrent_uni_streams(settings.max_concurrent_uni_streams.into());
    transport.receive_window(settings.receive_window.into());
    transport.stream_receive_window(settings.stream_receive_window.into());
    transport.datagram_receive_buffer_size(None);

    let mut server_cfg = match token_key {
        Some(tk) => {
            let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
            cfg.token_key(tk);
            cfg
        }
        None => quinn::ServerConfig::with_crypto(Arc::new(quic_crypto)),
    };
    server_cfg.transport_config(Arc::new(transport));
    Ok(Arc::new(server_cfg))
}

/// Fail-closed client certificate verifier used when a `RequireAndVerifyClientCert` mTLS host
/// has an unreadable or invalid CA bundle: rejects every handshake for that host while keeping
/// all other valid mTLS hosts operational.
#[cfg(feature = "pangolin")]
#[derive(Debug)]
struct RejectAllClientCertVerifier;

#[cfg(feature = "pangolin")]
impl rustls::server::danger::ClientCertVerifier for RejectAllClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Err(rustls::Error::General(
            "mTLS CA bundle for this host is invalid; failing closed".to_string(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "mTLS CA bundle for this host is invalid; failing closed".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "mTLS CA bundle for this host is invalid; failing closed".to_string(),
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Per-SNI-host TLS `ServerConfig` selector for dynamic per-resource mTLS (Pangolin `tls.options`).
/// Policy hash sentinel for `default_config` (no per-host mTLS verification).
#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub const DEFAULT_MTLS_POLICY_HASH: u64 = 0;

/// Policy hash sentinel for `RejectAllClientCertVerifier` (fail-closed broken/missing CA).
#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(crate) const REJECT_ALL_MTLS_POLICY_HASH: u64 = 1;

#[cfg(feature = "pangolin")]
fn compute_mtls_policy_hash(cert_ders: &[Vec<u8>], require_cert: bool) -> u64 {
    use sha2::{Digest, Sha256};

    let mut sorted: Vec<&[u8]> = cert_ders.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update([u8::from(require_cert)]);
    for der in sorted {
        hasher.update((der.len() as u64).to_be_bytes());
        hasher.update(der);
    }
    let digest = hasher.finalize();
    let h = sha256_prefix_u64(&digest);
    // Reserve 0 (default/no-mTLS) and 1 (reject-all) so valid CA policies never collide.
    if h <= 1 {
        h + 2
    } else {
        h
    }
}

#[cfg(feature = "pangolin")]
fn is_inline_pem(ca_entry: &str) -> bool {
    ca_entry.contains("-----BEGIN ")
}

/// Local files among the client CA entries of `opts`.
#[cfg(feature = "pangolin")]
pub(crate) fn local_client_ca_files(opts: &TlsServerOptions) -> impl Iterator<Item = &String> {
    opts.default_client_auth
        .iter()
        .flat_map(|(entries, _)| entries)
        .filter(|entry| !is_inline_pem(entry))
}

#[cfg(feature = "pangolin")]
type SharedClientCertVerifier = Arc<dyn rustls::server::danger::ClientCertVerifier>;

/// Build a verifier and its policy hash from inline PEM and local files.
#[cfg(feature = "pangolin")]
fn load_client_ca_verifier(
    ca_entries: &[String],
    require_cert: bool,
    ca_files: &ClientCaFiles<'_>,
) -> Result<(SharedClientCertVerifier, u64), String> {
    let mut root_store = rustls::RootCertStore::empty();
    let mut cert_ders = Vec::new();
    for entry in ca_entries {
        let from_file;
        let pem_bytes = if is_inline_pem(entry) {
            entry.as_bytes()
        } else {
            from_file = ca_files.read(entry)?;
            from_file.as_slice()
        };
        for cert_res in CertificateDer::pem_slice_iter(pem_bytes) {
            let cert = cert_res.map_err(|e| format!("invalid PEM in mTLS CA: {e}"))?;
            cert_ders.push(cert.as_ref().to_vec());
            root_store
                .add(cert)
                .map_err(|e| format!("invalid mTLS CA cert: {e}"))?;
        }
    }
    if cert_ders.is_empty() {
        return Err("no CA certificates loaded".to_string());
    }
    let policy_hash = compute_mtls_policy_hash(&cert_ders, require_cert);
    let mut vb = rustls::server::WebPkiClientVerifier::builder(Arc::new(root_store));
    if !require_cert {
        vb = vb.allow_unauthenticated();
    }
    let verifier = vb
        .build()
        .map_err(|e| format!("failed to build WebPkiClientVerifier: {e}"))?;
    Ok((verifier, policy_hash))
}

/// `verifier` as built by [`build_ca_entries_verifier`].
#[cfg(feature = "pangolin")]
fn client_auth_of(verifier: &SharedClientCertVerifier, policy_hash: u64) -> ClientAuth {
    if policy_hash == REJECT_ALL_MTLS_POLICY_HASH {
        ClientAuth::Unavailable
    } else {
        ClientAuth::Verify(Arc::clone(verifier))
    }
}

#[cfg(feature = "pangolin")]
fn build_ca_entries_verifier(
    ca_entries: &[String],
    require_cert: bool,
    host_label: &str,
    ca_files: &ClientCaFiles<'_>,
) -> (SharedClientCertVerifier, u64) {
    load_client_ca_verifier(ca_entries, require_cert, ca_files).unwrap_or_else(|e| {
        tracing::warn!(
            host = %host_label,
            require = require_cert,
            error = %&e[..e.floor_char_boundary(256)],
            "mTLS CA bundle invalid; installing fail-closed verifier"
        );
        (
            Arc::new(RejectAllClientCertVerifier),
            REJECT_ALL_MTLS_POLICY_HASH,
        )
    })
}

/// Per-SNI host entry for named Traefik `tls.options` (covering mTLS `clientAuth`, `minVersion`,
/// `maxVersion`, `cipherSuites`, `curvePreferences`, `sniStrict`, `alpnProtocols`, and fail-closed).
#[cfg(feature = "pangolin")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerHostTlsEntry {
    pub host: String,
    /// Shared by every host that uses the same named option.
    pub options: Arc<TlsServerOptions>,
}

/// Equality of two entry lists, comparing each distinct pair of shared options only once.
#[cfg(feature = "pangolin")]
pub(crate) fn same_host_tls_entries(a: &[PerHostTlsEntry], b: &[PerHostTlsEntry]) -> bool {
    let mut shared = crate::util::SharedEq::default();
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, PerHostTlsEntry { host, options })| {
                a.host == *host && shared.eq(&a.options, options)
            })
}

#[cfg(feature = "pangolin")]
fn compute_default_policy_hash(opts: &TlsServerOptions, mtls_hash: Option<u64>) -> u64 {
    if opts.fail_closed {
        return REJECT_ALL_MTLS_POLICY_HASH;
    }
    if opts.has_non_default_policy() {
        compute_per_host_options_policy_hash(opts, mtls_hash)
    } else {
        mtls_hash.unwrap_or(DEFAULT_MTLS_POLICY_HASH)
    }
}

#[cfg(feature = "pangolin")]
fn compute_per_host_options_policy_hash(opts: &TlsServerOptions, mtls_hash: Option<u64>) -> u64 {
    use sha2::{Digest, Sha256};

    let mut h = Sha256::new();
    h.update([
        u8::from(opts.min_tls13),
        u8::from(opts.max_tls12),
        u8::from(opts.sni_strict),
        u8::from(opts.fail_closed),
    ]);
    for cs in &opts.cipher_suites {
        h.update(cs.to_ascii_uppercase().as_bytes());
        h.update([0]);
    }
    h.update([1]);
    for cp in &opts.curve_preferences {
        h.update(cp.to_ascii_lowercase().as_bytes());
        h.update([0]);
    }
    h.update([2]);
    for alpn in &opts.alpn_protocols {
        h.update(alpn.as_bytes());
        h.update([0]);
    }
    h.update([3]);
    h.update(mtls_hash.unwrap_or(0).to_be_bytes());
    let digest = h.finalize();
    let val = sha256_prefix_u64(&digest);
    if val <= 1 {
        val + 2
    } else {
        val
    }
}

/// Per-SNI TLS configuration table supporting Pangolin per-resource mTLS and named `tls.options`.
///
/// Hosts listed in `exact_mtls` / `wildcard_mtls` negotiate TLS using their resource-specific
/// `TlsServerOptions` (`clientAuth`, `minVersion`, `maxVersion`, `cipherSuites`, `curvePreferences`,
/// `sniStrict`, `alpnProtocols`); all other hosts fall back to `default_config`.
/// Each entry also stores a deterministic `u64` policy fingerprint so persistent keep-alive / H2
/// connections are forced to re-handshake (`421`) if a host's TLS policy changes live,
/// while surviving unrelated ACME server-certificate renewals.
#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub struct PerHostTlsConfig {
    default: HostTls,
    exact_mtls: HashMap<String, HostTls>,
    wildcard_mtls: HashMap<String, HostTls>,
    /// Wildcards that also stand for more than one label, if there are any.
    wide_wildcards: Option<HashMap<String, HostTls>>,
    /// Policy of handshakes over HTTP/3, where hosts have none of their own.
    quic_policy_hash: u64,
}

/// TLS configuration of a host.
#[cfg(any(feature = "k8s", feature = "pangolin"))]
#[derive(Clone)]
pub(crate) struct HostTls {
    pub(crate) config: Arc<rustls::ServerConfig>,
    pub(crate) policy_hash: u64,
    pub(crate) client_auth: ClientAuth,
}

#[cfg(feature = "pangolin")]
impl PerHostTlsConfig {
    /// Build a per-host mTLS config map sharing the same `SniCertResolver`, isolating errors per
    /// host so a single broken CA bundle fails closed for that host without disabling mTLS on
    /// other healthy hosts.
    pub fn build_fail_closed(
        resolver: Arc<SniCertResolver>,
        host_mtls: &[(String, Vec<String>, bool)],
    ) -> Self {
        Self::build_fail_closed_with_options(resolver, host_mtls, &TlsServerOptions::default())
    }

    pub fn build_fail_closed_with_options(
        resolver: Arc<SniCertResolver>,
        host_mtls: &[(String, Vec<String>, bool)],
        tls_opts: &TlsServerOptions,
    ) -> Self {
        let entries: Vec<PerHostTlsEntry> = host_mtls
            .iter()
            .map(|(host, cas, req)| {
                let mut opts = tls_opts.clone();
                opts.default_client_auth = Some((cas.clone(), *req));
                PerHostTlsEntry {
                    host: host.clone(),
                    options: Arc::new(opts),
                }
            })
            .collect();
        Self::build_with_per_host_options(resolver, &entries, tls_opts)
    }

    /// Build a per-SNI TLS configuration map applying full named `tls.options` per host
    /// (`clientAuth`, `minVersion`, `maxVersion`, `cipherSuites`, `curvePreferences`,
    /// `sniStrict`, `alpnProtocols`) with fail-closed error isolation per host. Options shared by
    /// several hosts are compiled once, so their CA bundles are read and parsed only once.
    pub fn build_with_per_host_options(
        resolver: Arc<SniCertResolver>,
        host_entries: &[PerHostTlsEntry],
        default_opts: &TlsServerOptions,
    ) -> Self {
        let ca_files = ClientCaFiles::default();
        Self::build_with_client_cas(resolver, host_entries, default_opts, &ca_files)
    }

    /// Like [`Self::build_with_per_host_options`], taking local client CAs from `ca_files`.
    pub(crate) fn build_with_client_cas(
        resolver: Arc<SniCertResolver>,
        host_entries: &[PerHostTlsEntry],
        default_opts: &TlsServerOptions,
        ca_files: &ClientCaFiles<'_>,
    ) -> Self {
        ensure_crypto_provider();

        let make_resolver = |opts: &TlsServerOptions| -> Arc<dyn ResolvesServerCert> {
            if opts.fail_closed {
                Arc::new(RejectAllCertResolver)
            } else if opts.sni_strict {
                Arc::new(StrictSniCertResolver(Arc::clone(&resolver)))
            } else {
                Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>
            }
        };

        let (default_builder, default_builder_failed) = if default_opts.fail_closed {
            (rustls::ServerConfig::builder(), true)
        } else {
            match build_server_config_builder(default_opts) {
                Ok(b) => (b, false),
                Err(e) => {
                    tracing::warn!(error = %e, "invalid default TLS options; failing closed");
                    (rustls::ServerConfig::builder(), true)
                }
            }
        };
        let default_res: Arc<dyn ResolvesServerCert> = if default_builder_failed {
            Arc::new(RejectAllCertResolver)
        } else {
            make_resolver(default_opts)
        };

        let (mut default_cfg, default_policy_hash, default_client_auth) = if default_builder_failed
        {
            (
                default_builder
                    .with_client_cert_verifier(Arc::new(RejectAllClientCertVerifier))
                    .with_cert_resolver(default_res),
                REJECT_ALL_MTLS_POLICY_HASH,
                ClientAuth::Unavailable,
            )
        } else if let Some((ca_entries, require_cert)) = &default_opts.default_client_auth {
            if !*require_cert && ca_entries.is_empty() {
                (
                    default_builder
                        .with_no_client_auth()
                        .with_cert_resolver(default_res),
                    compute_default_policy_hash(default_opts, None),
                    ClientAuth::None,
                )
            } else {
                let (verifier, ph) =
                    build_ca_entries_verifier(ca_entries, *require_cert, "default", ca_files);
                let client_auth = client_auth_of(&verifier, ph);
                let effective_ph = if ph == REJECT_ALL_MTLS_POLICY_HASH {
                    REJECT_ALL_MTLS_POLICY_HASH
                } else {
                    compute_default_policy_hash(default_opts, Some(ph))
                };
                (
                    default_builder
                        .with_client_cert_verifier(verifier)
                        .with_cert_resolver(default_res),
                    effective_ph,
                    client_auth,
                )
            }
        } else {
            (
                default_builder
                    .with_no_client_auth()
                    .with_cert_resolver(default_res),
                compute_default_policy_hash(default_opts, None),
                ClientAuth::None,
            )
        };
        default_cfg.alpn_protocols = effective_alpn_protocols(default_opts);
        let default = HostTls {
            config: Arc::new(default_cfg),
            policy_hash: default_policy_hash,
            client_auth: default_client_auth,
        };

        let mut exact_mtls = HashMap::new();
        let mut wildcard_mtls = HashMap::new();

        type Compiled = (rustls::ServerConfig, u64, ClientAuth);
        let compile_options = |entry: &PerHostTlsEntry| -> Option<Compiled> {
            let opts = &*entry.options;
            Some(if opts.fail_closed {
                (
                    build_reject_all_server_config(effective_alpn_protocols(opts)),
                    REJECT_ALL_MTLS_POLICY_HASH,
                    ClientAuth::Unavailable,
                )
            } else {
                match build_server_config_builder(opts) {
                    Err(e) => {
                        tracing::warn!(
                            host = %entry.host,
                            error = %e,
                            "per-host tls.options invalid; installing fail-closed TLS config"
                        );
                        (
                            build_reject_all_server_config(effective_alpn_protocols(opts)),
                            REJECT_ALL_MTLS_POLICY_HASH,
                            ClientAuth::Unavailable,
                        )
                    }
                    Ok(host_builder) => {
                        let host_res = make_resolver(opts);
                        let has_non_ca_override = opts.min_tls13 != default_opts.min_tls13
                            || opts.max_tls12 != default_opts.max_tls12
                            || opts.cipher_suites != default_opts.cipher_suites
                            || opts.curve_preferences != default_opts.curve_preferences
                            || opts.sni_strict != default_opts.sni_strict
                            || opts.alpn_protocols != default_opts.alpn_protocols;

                        let (mut host_cfg, ph, client_auth) =
                            if let Some((ca_entries, require_cert)) = &opts.default_client_auth {
                                if !*require_cert && ca_entries.is_empty() {
                                    // Only skip installing a per-host entry if it neither overrides
                                    // non-CA TLS policy nor overrides a default mTLS policy.
                                    if !has_non_ca_override
                                        && default_opts.default_client_auth.is_none()
                                    {
                                        return None;
                                    }
                                    (
                                        host_builder
                                            .with_no_client_auth()
                                            .with_cert_resolver(host_res),
                                        compute_per_host_options_policy_hash(opts, None),
                                        ClientAuth::None,
                                    )
                                } else {
                                    let (verifier, mtls_ph) = build_ca_entries_verifier(
                                        ca_entries,
                                        *require_cert,
                                        &entry.host,
                                        ca_files,
                                    );
                                    let client_auth = client_auth_of(&verifier, mtls_ph);
                                    let final_ph = if mtls_ph == REJECT_ALL_MTLS_POLICY_HASH {
                                        REJECT_ALL_MTLS_POLICY_HASH
                                    } else {
                                        // Always hash non-default TLS policy fields (not merely
                                        // diffs from `default_opts`) so upgrading BOTH `default`
                                        // and per-host together to TLS 1.3 still rotates `final_ph`
                                        // and evicts stale TLS 1.2 persistent connections with 421.
                                        compute_default_policy_hash(opts, Some(mtls_ph))
                                    };
                                    (
                                        host_builder
                                            .with_client_cert_verifier(verifier)
                                            .with_cert_resolver(host_res),
                                        final_ph,
                                        client_auth,
                                    )
                                }
                            } else {
                                (
                                    host_builder
                                        .with_no_client_auth()
                                        .with_cert_resolver(host_res),
                                    compute_per_host_options_policy_hash(opts, None),
                                    ClientAuth::None,
                                )
                            };
                        host_cfg.alpn_protocols = effective_alpn_protocols(opts);
                        (host_cfg, ph, client_auth)
                    }
                }
            })
        };

        let mut compiled: HashMap<*const TlsServerOptions, Option<Compiled>> = HashMap::new();
        for entry in host_entries {
            let norm = entry.host.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                continue;
            }
            let Some((shared_cfg, policy_hash, client_auth)) = compiled
                .entry(Arc::as_ptr(&entry.options))
                .or_insert_with(|| compile_options(entry))
            else {
                continue;
            };
            let mut host_cfg = shared_cfg.clone();
            host_cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
            let host_tls = HostTls {
                config: Arc::new(host_cfg),
                policy_hash: *policy_hash,
                client_auth: client_auth.clone(),
            };

            if let Some(suffix) = norm.strip_prefix("*.") {
                wildcard_mtls.insert(suffix.to_string(), host_tls);
            } else {
                exact_mtls.insert(norm, host_tls);
            }
        }

        Self {
            quic_policy_hash: default.policy_hash,
            default,
            exact_mtls,
            wildcard_mtls,
            wide_wildcards: None,
        }
    }
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
impl PerHostTlsConfig {
    #[inline]
    fn lookup_lower_ref(&self, lower: &str) -> &HostTls {
        lookup_exact_or_wildcard(&self.exact_mtls, &self.wildcard_mtls, lower)
            .or_else(|| self.lookup_wide(lower))
            .unwrap_or(&self.default)
    }

    fn lookup_wide(&self, lower: &str) -> Option<&HostTls> {
        let wildcards = self.wide_wildcards.as_ref()?;
        // Those for one label are looked up before.
        let (_, mut rest) = lower.split_once('.')?;
        while let Some((_, suffix)) = rest.split_once('.') {
            if let Some(found) = wildcards.get(suffix) {
                return Some(found);
            }
            rest = suffix;
        }
        None
    }

    /// The configuration for a TLS handshake or request for this host.
    #[inline]
    pub(crate) fn lookup_ref(&self, sni_or_host: Option<&str>) -> &HostTls {
        if let Some(raw) = sni_or_host {
            let trimmed = crate::util::strip_host_port(raw);
            if !trimmed.is_empty()
                && trimmed.len() <= 253
                && !trimmed.bytes().any(|b| b == b'*' || b <= 0x20 || b == 0x7f)
            {
                if let Some(found) =
                    with_ascii_lowercased_253(trimmed, |lower| self.lookup_lower_ref(lower))
                {
                    return found;
                }
            }
        }
        &self.default
    }

    pub fn resolve_server_config(&self, sni_or_host: Option<&str>) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.lookup_ref(sni_or_host).config)
    }

    /// What a host wants from client certificates.
    pub(crate) fn client_auth_policy(&self, sni: Option<&str>) -> ClientAuthPolicy {
        let host = self.lookup_ref(sni);
        (host.policy_hash, host.client_auth.clone())
    }

    #[inline]
    pub fn policy_hash_for_host(&self, sni_or_host: Option<&str>) -> u64 {
        self.lookup_ref(sni_or_host).policy_hash
    }

    #[inline]
    pub fn default_policy_hash(&self) -> u64 {
        self.default.policy_hash
    }

    /// Whether a host can be served over HTTP/3, which has one policy for all of them.
    #[inline]
    pub(crate) fn allows_quic(&self, host: Option<&str>) -> bool {
        self.policy_hash_for_host(host) == self.quic_policy_hash
    }

    /// Returns `true` if `negotiated_sni` and HTTP `req_host` resolve to the exact same TLS
    /// `ServerConfig` (prevents SNI/Host domain-fronting and cross-tenant mTLS CA bypasses).
    #[inline]
    pub fn configs_match(&self, negotiated_sni: Option<&str>, req_host: Option<&str>) -> bool {
        let a = self.lookup_ref(negotiated_sni);
        let b = self.lookup_ref(req_host);
        Arc::ptr_eq(&a.config, &b.config)
    }

    /// Zero-allocation combined check verifying both SNI/Host config identity and handshake mTLS
    /// policy match on the HTTPS request hot path.
    #[inline]
    pub fn verify_host_policy(
        &self,
        negotiated_sni: Option<&str>,
        req_host: Option<&str>,
        handshake_policy: u64,
    ) -> bool {
        let sni = self.lookup_ref(negotiated_sni);
        let host = self.lookup_ref(req_host);
        Arc::ptr_eq(&sni.config, &host.config) && host.policy_hash == handshake_policy
    }

    pub fn has_mtls_hosts(&self) -> bool {
        !self.exact_mtls.is_empty()
            || !self.wildcard_mtls.is_empty()
            || self.wide_wildcards.is_some()
            || self.default.policy_hash != DEFAULT_MTLS_POLICY_HASH
    }
}

/// The certificates that clients of a hostname are verified with, for a control plane.
#[cfg(feature = "k8s")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientValidation {
    pub roots: crate::net::trusted_roots::TrustedRoots,
    /// Whether clients without a valid certificate are refused. Otherwise they are served like clients
    /// without one.
    pub is_required: bool,
}

/// Who may connect to a hostname.
#[cfg(feature = "k8s")]
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum HostClients {
    #[default]
    Any,
    Verified(ClientValidation),
    /// Nobody, as they should be verified, but it is not known how.
    Refused,
}

/// What [`PerHostTlsConfig::for_patterns`] is made of.
#[cfg(feature = "k8s")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientPolicies {
    /// For all other names.
    pub default: HostClients,
    /// By hostname, which can be a wildcard. The flag is for one that only stands for one label.
    pub hosts: std::collections::BTreeMap<String, (HostClients, bool)>,
}

#[cfg(feature = "k8s")]
impl ClientPolicies {
    /// Whether everybody may connect to all hostnames, and no certificate is asked for.
    pub fn is_empty(&self) -> bool {
        self.default == HostClients::Any && self.hosts.is_empty()
    }
}

/// Accepts all certificates. Whoever uses the identity in one has to verify it again.
#[cfg(feature = "k8s")]
#[derive(Debug)]
struct AcceptAnyClientCert(Arc<dyn rustls::server::danger::ClientCertVerifier>);

#[cfg(feature = "k8s")]
impl rustls::server::danger::ClientCertVerifier for AcceptAnyClientCert {
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        /// They stay in memory as long as the connection.
        const MAX_BYTES: usize = 16 * 1024;
        let intermediates: usize = intermediates.iter().map(|cert| cert.len()).sum();
        if end_entity.len() + intermediates > MAX_BYTES {
            let reason = "client certificates of more than 16 KiB";
            return Err(rustls::Error::General(reason.into()));
        }
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[cfg(feature = "k8s")]
impl HostTls {
    fn for_clients(
        resolver: &Arc<dyn ResolvesServerCert>,
        clients: &HostClients,
    ) -> io::Result<Self> {
        let options = TlsServerOptions::default();
        let builder = build_server_config_builder(&options)?;
        let without_verifier = |resolver: Arc<dyn ResolvesServerCert>, policy_hash, client_auth| {
            let mut config = builder
                .clone()
                .with_no_client_auth()
                .with_cert_resolver(resolver);
            config.alpn_protocols = effective_alpn_protocols(&options);
            Self {
                config: Arc::new(config),
                policy_hash,
                client_auth,
            }
        };
        let ClientValidation { roots, is_required } = match clients {
            HostClients::Verified(validation) => validation,
            HostClients::Any => {
                let resolver = Arc::clone(resolver);
                let (hash, auth) = (DEFAULT_MTLS_POLICY_HASH, ClientAuth::None);
                return Ok(without_verifier(resolver, hash, auth));
            }
            HostClients::Refused => {
                let resolver = Arc::new(RejectAllCertResolver);
                let (hash, auth) = (REJECT_ALL_MTLS_POLICY_HASH, ClientAuth::Nobody);
                return Ok(without_verifier(resolver, hash, auth));
            }
        };
        /// Of the names of all CAs together, which TLS limits to 64 KiB.
        const MAX_HINT_BYTES: usize = 16 * 1024;
        let names = roots.store().roots.iter().map(|root| root.subject.len());
        let mut verifier = rustls::server::WebPkiClientVerifier::builder(Arc::clone(roots.store()));
        if names.sum::<usize>() > MAX_HINT_BYTES {
            verifier = verifier.clear_root_hint_subjects();
        }
        let verifier = verifier.build().map_err(|e| {
            let reason = format!("failed to build client certificate verifier: {e}");
            io::Error::new(io::ErrorKind::InvalidInput, reason)
        })?;
        let (used, client_auth): (Arc<dyn rustls::server::danger::ClientCertVerifier>, _) =
            match is_required {
                true => (Arc::clone(&verifier), ClientAuth::Verify(verifier)),
                false => (
                    Arc::new(AcceptAnyClientCert(Arc::clone(&verifier))),
                    ClientAuth::Unverified(verifier),
                ),
            };
        let mut config = builder
            .with_client_cert_verifier(used)
            .with_cert_resolver(Arc::clone(resolver));
        config.alpn_protocols = effective_alpn_protocols(&options);
        // Sessions would hold the certificates of clients, for each of many configurations.
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        let mut digest = *roots.digest();
        digest[0] ^= u8::from(*is_required);
        Ok(Self {
            config: Arc::new(config),
            policy_hash: sha256_prefix_u64(&digest).max(REJECT_ALL_MTLS_POLICY_HASH + 1),
            client_auth,
        })
    }
}

#[cfg(feature = "k8s")]
impl PerHostTlsConfig {
    /// Hostnames with the same clients share a configuration, so that a connection for one of them can be
    /// used for the others.
    pub fn for_patterns(
        resolver: Arc<dyn ResolvesServerCert>,
        policies: &ClientPolicies,
    ) -> io::Result<Self> {
        let mut known: HashMap<&HostClients, HostTls> = HashMap::new();
        let clients = policies.hosts.values().map(|(clients, _)| clients);
        for clients in clients.chain([&policies.default]) {
            if !known.contains_key(clients) {
                known.insert(clients, HostTls::for_clients(&resolver, clients)?);
            }
        }
        let default = known[&policies.default].clone();
        let (mut exact, mut wildcards) = (HashMap::new(), HashMap::new());
        let mut wide = HashMap::new();
        for (pattern, (clients, is_one_label)) in &policies.hosts {
            let tls = known[clients].clone();
            let Some(suffix) = pattern.strip_prefix("*.") else {
                exact.insert(pattern.clone(), tls);
                continue;
            };
            if !is_one_label {
                wide.insert(suffix.to_string(), tls.clone());
            }
            wildcards.insert(suffix.to_string(), tls);
        }
        Ok(Self {
            default,
            exact_mtls: exact,
            wildcard_mtls: wildcards,
            wide_wildcards: Some(wide),
            quic_policy_hash: DEFAULT_MTLS_POLICY_HASH,
        })
    }
}

/// Live-swappable SNI certificate resolver for per-route raw TCP TLS termination so ACME cert
/// renewals and static cert reloads propagate immediately without rebuilding per-route acceptors.
#[cfg(any(feature = "k8s", feature = "pangolin"))]
#[derive(Debug)]
pub struct DynamicSniCertResolver(pub Arc<arc_swap::ArcSwap<SniCertResolver>>);

#[cfg(any(feature = "k8s", feature = "pangolin"))]
impl ResolvesServerCert for DynamicSniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.load().resolve_name(client_hello.server_name())
    }
}

/// Verifier parsed from one CA bundle, shared by the TCP routes that use the bundle and replaced
/// when the TLS generation changes.
#[cfg(feature = "pangolin")]
pub struct CaVerifierCell {
    loaded: parking_lot::Mutex<Option<LoadedClientCas>>,
    warn_throttle: crate::util::LogThrottle,
}

#[cfg(feature = "pangolin")]
#[derive(Clone)]
struct LoadedClientCas {
    tls_gen: u64,
    verifier: SharedClientCertVerifier,
    policy_hash: u64,
}

#[cfg(feature = "pangolin")]
impl Default for CaVerifierCell {
    fn default() -> Self {
        Self {
            loaded: Default::default(),
            warn_throttle: crate::util::LogThrottle::new(30),
        }
    }
}

#[cfg(feature = "pangolin")]
impl CaVerifierCell {
    fn get_or_load(
        &self,
        tls: &TlsGeneration,
        ca_entries: &[String],
        require: bool,
        label: &str,
    ) -> LoadedClientCas {
        let mut loaded = self.loaded.lock();
        if let Some(current) = loaded.as_ref().filter(|c| c.tls_gen >= tls.number) {
            return current.clone();
        }
        let ca_files = ClientCaFiles {
            loaded: Some(&tls.client_cas),
            ..Default::default()
        };
        let (verifier, policy_hash): (SharedClientCertVerifier, _) =
            load_client_ca_verifier(ca_entries, require, &ca_files).unwrap_or_else(|e| {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    tracing::warn!(
                        tls = label,
                        error = %&e[..e.floor_char_boundary(256)],
                        suppressed,
                        "mTLS CA bundle invalid; rejecting TLS handshakes"
                    );
                }
                let reject_all = Arc::new(RejectAllClientCertVerifier);
                (reject_all, REJECT_ALL_MTLS_POLICY_HASH)
            });
        loaded
            .insert(LoadedClientCas {
                tls_gen: tls.number,
                verifier,
                policy_hash,
            })
            .clone()
    }
}

#[cfg(feature = "pangolin")]
impl std::fmt::Debug for CaVerifierCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CaVerifierCell")
    }
}

/// Per-route client certificate authentication policy for L4 TCP TLS termination (`passthrough: false`).
/// Bound directly to the matched `TcpRoute` so `HostSNI(*)` and `ClientIP`-matched routes enforce
/// mTLS cleanly without polluting L7 `:443` `PerHostTlsConfig`.
#[cfg(feature = "pangolin")]
#[derive(Debug, Clone, Default)]
pub enum TcpRouteTlsAuth {
    /// Inherit `tls.options.default.clientAuth` (if configured) or no client auth.
    #[default]
    InheritDefault,
    /// Explicitly disable client certificate verification (`NoClientCert` or non-mTLS `tls.options`).
    NoClientAuth,
    /// Enforce route-specific client certificate verification against `ca_entries`.
    ClientAuth {
        ca_entries: Arc<[String]>,
        require: bool,
        verifier: Arc<CaVerifierCell>,
    },
    /// Fail-closed sentinel (unknown `tls.options`, invalid `clientAuthType`, empty required `caFiles`,
    /// or remote `@http` local filesystem path in `caFiles`).
    FailClosed,
}

#[cfg(feature = "pangolin")]
impl TcpRouteTlsAuth {
    pub(crate) fn same_policy(&self, other: &Self, shared: &mut crate::util::SharedEq) -> bool {
        match (self, other) {
            (Self::InheritDefault, Self::InheritDefault)
            | (Self::NoClientAuth, Self::NoClientAuth)
            | (Self::FailClosed, Self::FailClosed) => true,
            (
                Self::ClientAuth {
                    ca_entries: a,
                    require: a_req,
                    verifier: _,
                },
                Self::ClientAuth {
                    ca_entries: b,
                    require: b_req,
                    verifier: _,
                },
            ) => a_req == b_req && shared.eq(a, b),
            (
                Self::InheritDefault
                | Self::NoClientAuth
                | Self::ClientAuth { .. }
                | Self::FailClosed,
                _,
            ) => false,
        }
    }
}

/// Wrapper applying `sniStrict: true` to any `DynamicSniCertResolver` for L4 raw TCP TLS.
#[cfg(feature = "pangolin")]
#[derive(Debug)]
pub struct StrictDynamicSniCertResolver(pub Arc<arc_swap::ArcSwap<SniCertResolver>>);

#[cfg(feature = "pangolin")]
impl ResolvesServerCert for StrictDynamicSniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0
            .load()
            .resolve_name_strict(client_hello.server_name())
    }
}

/// Build a `TlsAcceptor` for L4 raw TCP TLS termination (`passthrough: false`).
/// Uses `default_opts` (versions, cipher suites, curves, `sniStrict`, `fail_closed`) and fails
/// closed if `default_opts.fail_closed` is set or building the TLS provider fails.
/// `default_cas` holds the parsed `tls.options.default` CA bundle.
/// Also returns what is wanted from client certificates.
#[cfg(feature = "pangolin")]
pub(crate) fn build_raw_tcp_tls_acceptor(
    resolver: Arc<dyn ResolvesServerCert>,
    auth: &TcpRouteTlsAuth,
    default_opts: &TlsServerOptions,
    default_cas: &CaVerifierCell,
    tls: &TlsGeneration,
) -> (TlsAcceptor, ClientAuthPolicy) {
    ensure_crypto_provider();
    let reject_all = || {
        let config = build_reject_all_server_config(Vec::new());
        let policy = (REJECT_ALL_MTLS_POLICY_HASH, ClientAuth::Unavailable);
        (TlsAcceptor::from(Arc::new(config)), policy)
    };
    let builder = if default_opts.fail_closed {
        tracing::warn!(
            "raw TCP TLS default options are marked fail_closed; rejecting TLS handshakes"
        );
        return reject_all();
    } else {
        match build_server_config_builder(default_opts) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "invalid raw TCP TLS options; failing closed and rejecting TLS handshakes"
                );
                return reject_all();
            }
        }
    };
    let (loaded, client_auth) = load_tcp_client_auth(auth, default_opts, default_cas, tls);
    let resolver: Arc<dyn ResolvesServerCert> = match auth {
        TcpRouteTlsAuth::FailClosed => Arc::new(RejectAllCertResolver),
        _ => resolver,
    };
    let mut cfg = match (loaded, &client_auth.1) {
        (Some(loaded), _) => builder.with_client_cert_verifier(loaded.verifier),
        (None, ClientAuth::None) => builder.with_no_client_auth(),
        (None, _) => builder.with_client_cert_verifier(Arc::new(RejectAllClientCertVerifier)),
    }
    .with_cert_resolver(resolver);
    cfg.alpn_protocols = default_opts
        .alpn_protocols
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("acme-tls/1"))
        .map(|s| s.as_bytes().to_vec())
        .collect();
    (TlsAcceptor::from(Arc::new(cfg)), client_auth)
}

/// Where the CAs of a TCP route are, with their entries, whether a certificate is required, and a label.
#[cfg(feature = "pangolin")]
type TcpClientCas<'a> = (&'a CaVerifierCell, &'a [String], bool, &'static str);

/// The client CAs of a TCP route, or its policy if that does not need any.
#[cfg(feature = "pangolin")]
fn tcp_client_cas<'a>(
    auth: &'a TcpRouteTlsAuth,
    options: &'a TlsServerOptions,
    default_cas: &'a CaVerifierCell,
) -> Result<TcpClientCas<'a>, ClientAuthPolicy> {
    let none = Err((0, ClientAuth::None));
    let (cell, ca_entries, require, label) = match auth {
        TcpRouteTlsAuth::NoClientAuth => return none,
        TcpRouteTlsAuth::FailClosed => {
            return Err((REJECT_ALL_MTLS_POLICY_HASH, ClientAuth::Unavailable));
        }
        TcpRouteTlsAuth::ClientAuth {
            ca_entries,
            require,
            verifier,
        } => (&**verifier, &**ca_entries, *require, "tcp-route"),
        TcpRouteTlsAuth::InheritDefault => match &options.default_client_auth {
            Some((ca_entries, require)) => {
                (default_cas, ca_entries.as_slice(), *require, "tcp-default")
            }
            None => return none,
        },
    };
    if !require && ca_entries.is_empty() {
        return none;
    }
    Ok((cell, ca_entries, require, label))
}

/// The client authentication of a TCP route, with the loaded CAs if it has any.
#[cfg(feature = "pangolin")]
fn load_tcp_client_auth(
    auth: &TcpRouteTlsAuth,
    options: &TlsServerOptions,
    default_cas: &CaVerifierCell,
    tls: &TlsGeneration,
) -> (Option<LoadedClientCas>, ClientAuthPolicy) {
    let (cell, ca_entries, require, label) = match tcp_client_cas(auth, options, default_cas) {
        Ok(cas) => cas,
        Err(policy) => return (None, policy),
    };
    let loaded = cell.get_or_load(tls, ca_entries, require, label);
    let policy = (
        loaded.policy_hash,
        client_auth_of(&loaded.verifier, loaded.policy_hash),
    );
    (Some(loaded), policy)
}

/// What a TCP route wants from client certificates.
#[cfg(feature = "pangolin")]
pub(crate) fn tcp_client_auth_policy(
    auth: &TcpRouteTlsAuth,
    options: &TlsServerOptions,
    default_cas: &CaVerifierCell,
    tls: &TlsGeneration,
) -> ClientAuthPolicy {
    if options.fail_closed {
        return (REJECT_ALL_MTLS_POLICY_HASH, ClientAuth::Unavailable);
    }
    load_tcp_client_auth(auth, options, default_cas, tls).1
}

/// The hash of [`tcp_client_auth_policy`], or `None` if the CAs have not been parsed yet.
#[cfg(feature = "pangolin")]
pub(crate) fn tcp_client_auth_hash(
    auth: &TcpRouteTlsAuth,
    options: &TlsServerOptions,
    default_cas: &CaVerifierCell,
    tls: &TlsGeneration,
) -> Option<u64> {
    if options.fail_closed {
        return Some(REJECT_ALL_MTLS_POLICY_HASH);
    }
    match tcp_client_cas(auth, options, default_cas) {
        Ok((cell, ..)) => {
            // Another thread may be parsing them right now.
            let loaded = cell.loaded.try_lock()?;
            let loaded = loaded.as_ref().filter(|c| c.tls_gen >= tls.number)?;
            Some(loaded.policy_hash)
        }
        Err((hash, _)) => Some(hash),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_self_signed(host: &str) -> (Vec<u8>, Vec<u8>) {
        let ck = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
        (
            ck.cert.pem().into_bytes(),
            ck.signing_key.serialize_pem().into_bytes(),
        )
    }

    #[cfg(feature = "k8s")]
    #[test]
    fn clients_without_a_valid_certificate_cannot_bring_large_ones() {
        use rustls::server::danger::ClientCertVerifier as _;
        ensure_crypto_provider();
        let ca = rcgen::generate_simple_self_signed(vec!["ca".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots));
        let any = AcceptAnyClientCert(verifier.build().unwrap());
        let cert = |bytes: usize| CertificateDer::from(vec![0; bytes]);
        let now = rustls::pki_types::UnixTime::now();
        let accepts = |own, others: &[_]| any.verify_client_cert(&cert(own), others, now).is_ok();
        assert!(accepts(1000, &[cert(4000), cert(4000)]));
        assert!(!accepts(1000, &[cert(16 * 1024)]));
        assert!(!accepts(17 * 1024, &[]));
    }

    #[test]
    fn sni_resolver_matches_exact_wildcard_longest_suffix_and_default() {
        let (default_c, default_k) = make_self_signed("default.local");
        let (exact_c, exact_k) = make_self_signed("api.example.com");
        let (wild_c, wild_k) = make_self_signed("*.example.com");
        let (deep_c, deep_k) = make_self_signed("*.eu.example.com");

        let resolver = SniCertResolver::from_pem_entries(&[
            PemCertEntry {
                hosts: vec![],
                cert_pem: default_c.clone(),
                key_pem: default_k,
                default: true,
            },
            PemCertEntry {
                hosts: vec!["api.example.com".into()],
                cert_pem: exact_c.clone(),
                key_pem: exact_k,
                default: false,
            },
            PemCertEntry {
                hosts: vec!["*.example.com".into()],
                cert_pem: wild_c.clone(),
                key_pem: wild_k,
                default: false,
            },
            PemCertEntry {
                hosts: vec!["*.eu.example.com".into()],
                cert_pem: deep_c.clone(),
                key_pem: deep_k,
                default: false,
            },
        ])
        .unwrap();

        let exact_der = CertificateDer::pem_slice_iter(&exact_c)
            .next()
            .unwrap()
            .unwrap();
        let wild_der = CertificateDer::pem_slice_iter(&wild_c)
            .next()
            .unwrap()
            .unwrap();
        let deep_der = CertificateDer::pem_slice_iter(&deep_c)
            .next()
            .unwrap()
            .unwrap();
        let default_der = CertificateDer::pem_slice_iter(&default_c)
            .next()
            .unwrap()
            .unwrap();

        assert_eq!(
            resolver
                .resolve_name(Some("API.EXAMPLE.COM."))
                .unwrap()
                .cert[0],
            exact_der
        );
        assert_eq!(
            resolver.resolve_name(Some("app.example.com")).unwrap().cert[0],
            wild_der
        );
        assert_eq!(
            resolver
                .resolve_name(Some("app.eu.example.com"))
                .unwrap()
                .cert[0],
            deep_der
        );
        // RFC 6125 single-label wildcard: a.b.example.com does NOT match *.example.com -> default
        assert_eq!(
            resolver.resolve_name(Some("a.b.example.com")).unwrap().cert[0],
            default_der
        );
        assert_eq!(
            resolver.resolve_name(Some("other.org")).unwrap().cert[0],
            default_der
        );
        assert_eq!(resolver.resolve_name(None).unwrap().cert[0], default_der);
        // Literal '*' in SNI must fall back to default (never match wildcard key)
        assert_eq!(
            resolver.resolve_name(Some("*.example.com")).unwrap().cert[0],
            default_der
        );
        // Mixed-case wildcard & multi-byte UTF-8 label match via outlined uppercase stack path
        assert_eq!(
            resolver.resolve_name(Some("APP.EXAMPLE.COM")).unwrap().cert[0],
            wild_der
        );
        assert_eq!(
            resolver
                .resolve_name(Some("CAFÉ.EXAMPLE.COM"))
                .unwrap()
                .cert[0],
            wild_der
        );
        // Control chars, whitespace, >253B length, and non-matching UTF-8 fall back safely to default
        for bad_sni in [
            "api.example.com\0",
            "api.example.com\r",
            "api.example.com\x7f",
            "api.example.com ",
            "CAFÉ.other.org",
            &"a".repeat(254),
        ] {
            assert_eq!(
                resolver.resolve_name(Some(bad_sni)).unwrap().cert[0],
                default_der,
                "expected default cert fallback for SNI {bad_sni:?}"
            );
        }
        // Exact 253-byte name stays within bounds and falls back cleanly
        let len_253 = format!("{}.other", "A".repeat(247));
        assert_eq!(len_253.len(), 253);
        assert_eq!(
            resolver.resolve_name(Some(&len_253)).unwrap().cert[0],
            default_der
        );

        // Cert / private key mismatch must be rejected eagerly
        let (c1, _k1) = make_self_signed("one.local");
        let (_c2, k2) = make_self_signed("two.local");
        assert!(SniCertResolver::from_pem_entries(&[PemCertEntry {
            hosts: vec!["one.local".into()],
            cert_pem: c1,
            key_pem: k2,
            default: true,
        }])
        .is_err());

        // IP literal in from_pem_entries must be rejected
        let (ip_c, ip_k) = make_self_signed("localhost");
        assert!(SniCertResolver::from_pem_entries(&[PemCertEntry {
            hosts: vec!["127.0.0.1".into()],
            cert_pem: ip_c,
            key_pem: ip_k,
            default: false,
        }])
        .is_err());

        // PemCertEntry Debug must redact private key PEM bytes
        let (dc, dk) = make_self_signed("redact.example.com");
        let entry = PemCertEntry {
            hosts: vec!["redact.example.com".into()],
            cert_pem: dc,
            key_pem: dk,
            default: true,
        };
        let dbg = format!("{entry:?}");
        assert!(
            !dbg.contains("PRIVATE KEY"),
            "key_pem leaked in Debug: {dbg}"
        );
        assert!(dbg.contains("<redacted>"));

        // Unsupported curve_preferences must fail closed (not silently fall back to defaults)
        let bad_curves = TlsServerOptions {
            curve_preferences: vec!["NotACurve".to_string()],
            ..Default::default()
        };
        assert!(build_server_config_builder(&bad_curves).is_err());
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn pangolin_tls_policy_hash_broken_optional_ca_and_raw_tcp_alpn_filter() {
        let (c, k) = make_self_signed("tls.example.com");
        let resolver = Arc::new(
            SniCertResolver::from_pem_entries(&[PemCertEntry {
                hosts: vec!["tls.example.com".into()],
                cert_pem: c,
                key_pem: k,
                default: true,
            }])
            .unwrap(),
        );

        // 1. Default non-mTLS policy upgrade (min_tls13 = true) must produce a non-zero
        //    default_policy_hash matching `default_mtls_policy_hash_for_config`.
        let tls13_opts = TlsServerOptions {
            min_tls13: true,
            ..Default::default()
        };
        let acc =
            build_tls_acceptor_with_resolver_and_options(Arc::clone(&resolver), None, &tls13_opts)
                .unwrap();
        let per_host =
            PerHostTlsConfig::build_with_per_host_options(Arc::clone(&resolver), &[], &tls13_opts);
        assert_ne!(per_host.default_policy_hash(), DEFAULT_MTLS_POLICY_HASH);
        assert_eq!(
            default_mtls_policy_hash_for_config(acc.config()),
            per_host.default_policy_hash()
        );
        assert!(per_host.has_mtls_hosts());

        // 2. Optional mTLS (`require_cert = false`) with explicit corrupt CA must fail closed
        //    (REJECT_ALL_MTLS_POLICY_HASH), NOT degrade to `with_no_client_auth()`.
        let broken_opt_mtls = TlsServerOptions {
            default_client_auth: Some((
                vec!["-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----".into()],
                false,
            )),
            ..Default::default()
        };
        let ph_broken = PerHostTlsConfig::build_with_per_host_options(
            Arc::clone(&resolver),
            &[],
            &broken_opt_mtls,
        );
        assert_eq!(ph_broken.default_policy_hash(), REJECT_ALL_MTLS_POLICY_HASH);

        // 3. Raw TCP TLS acceptor must filter out `acme-tls/1` and empty ALPN entries.
        let alpn_opts = TlsServerOptions {
            alpn_protocols: vec![
                "acme-tls/1".into(),
                " ".into(),
                "h2".into(),
                "http/1.1".into(),
            ],
            ..Default::default()
        };
        let (tcp_acc, ..) = build_raw_tcp_tls_acceptor(
            Arc::clone(&resolver) as Arc<dyn rustls::server::ResolvesServerCert>,
            &TcpRouteTlsAuth::NoClientAuth,
            &alpn_opts,
            &CaVerifierCell::default(),
            &TlsGeneration::default(),
        );
        assert_eq!(
            tcp_acc.config().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        // 4. Upgrading BOTH `default` and a per-host mTLS entry together from TLS 1.2 to
        //    `min_tls13 = true` must change the per-host policy hash so stale TLS 1.2 sessions
        //    are evicted with 421, AND an explicit optional empty-CA per-host override must NOT
        //    be skipped when `default_opts` requires mTLS.
        let (ca_c, _ca_k) = make_self_signed("ca.example.com");
        let ca_pem = String::from_utf8(ca_c).unwrap();
        let entry_v12 = PerHostTlsEntry {
            host: "mtls.example.com".into(),
            options: Arc::new(TlsServerOptions {
                min_tls13: false,
                default_client_auth: Some((vec![ca_pem.clone()], true)),
                ..Default::default()
            }),
        };
        let ph_v12 = PerHostTlsConfig::build_with_per_host_options(
            Arc::clone(&resolver),
            &[entry_v12],
            &TlsServerOptions::default(),
        );
        let entry_v13 = PerHostTlsEntry {
            host: "mtls.example.com".into(),
            options: Arc::new(TlsServerOptions {
                min_tls13: true,
                default_client_auth: Some((vec![ca_pem.clone()], true)),
                ..Default::default()
            }),
        };
        let entry_no_mtls = PerHostTlsEntry {
            host: "public.example.com".into(),
            options: Arc::new(TlsServerOptions {
                min_tls13: true,
                default_client_auth: Some((Vec::new(), false)),
                ..Default::default()
            }),
        };
        let def_v13_mtls = TlsServerOptions {
            min_tls13: true,
            default_client_auth: Some((vec![ca_pem], true)),
            ..Default::default()
        };
        let ph_v13 = PerHostTlsConfig::build_with_per_host_options(
            resolver,
            &[entry_v13, entry_no_mtls],
            &def_v13_mtls,
        );
        assert_ne!(
            ph_v12.policy_hash_for_host(Some("mtls.example.com")),
            ph_v13.policy_hash_for_host(Some("mtls.example.com")),
            "upgrading both default and per-host to TLS 1.3 must rotate per-host policy hash"
        );
        assert_ne!(
            ph_v13.policy_hash_for_host(Some("public.example.com")),
            ph_v13.default_policy_hash(),
            "explicit empty-CA optional override must not inherit default required mTLS"
        );
    }

    /// Remembers only the latest session and offers it to every server, whatever its name.
    #[cfg(feature = "pangolin")]
    #[derive(Debug, Default)]
    struct PromiscuousSessions(
        parking_lot::Mutex<(
            Option<rustls::client::Tls12ClientSessionValue>,
            Option<rustls::client::Tls13ClientSessionValue>,
        )>,
    );

    #[cfg(feature = "pangolin")]
    impl rustls::client::ClientSessionStore for PromiscuousSessions {
        fn set_kx_hint(&self, _: rustls::pki_types::ServerName<'static>, _: rustls::NamedGroup) {}
        fn kx_hint(&self, _: &rustls::pki_types::ServerName<'_>) -> Option<rustls::NamedGroup> {
            None
        }
        fn set_tls12_session(
            &self,
            _: rustls::pki_types::ServerName<'static>,
            value: rustls::client::Tls12ClientSessionValue,
        ) {
            self.0.lock().0 = Some(value);
        }
        fn tls12_session(
            &self,
            _: &rustls::pki_types::ServerName<'_>,
        ) -> Option<rustls::client::Tls12ClientSessionValue> {
            self.0.lock().0.clone()
        }
        fn remove_tls12_session(&self, _: &rustls::pki_types::ServerName<'static>) {
            self.0.lock().0 = None;
        }
        fn insert_tls13_ticket(
            &self,
            _: rustls::pki_types::ServerName<'static>,
            value: rustls::client::Tls13ClientSessionValue,
        ) {
            self.0.lock().1 = Some(value);
        }
        fn take_tls13_ticket(
            &self,
            _: &rustls::pki_types::ServerName<'static>,
        ) -> Option<rustls::client::Tls13ClientSessionValue> {
            self.0.lock().1.take()
        }
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn sessions_are_bound_to_the_host_name() {
        // rustls refuses this by itself, whether or not the hosts share a session cache. That they
        // do not is checked by `hosts_sharing_tls_options_parse_them_once_but_stay_separate`.
        use rustls::HandshakeKind;
        let hosts = ["a.example.com", "b.example.com"];
        let (cert_pem, key_pem) = make_self_signed("*.example.com");
        let resolver = Arc::new(
            SniCertResolver::from_pem_entries(&[PemCertEntry {
                hosts: vec!["*.example.com".into()],
                cert_pem,
                key_pem,
                default: true,
            }])
            .unwrap(),
        );
        for max_tls12 in [false, true] {
            let options = Arc::new(TlsServerOptions {
                max_tls12,
                min_tls13: !max_tls12,
                ..Default::default()
            });
            let entries = hosts.map(|host| PerHostTlsEntry {
                host: host.into(),
                options: Arc::clone(&options),
            });
            let per_host = PerHostTlsConfig::build_with_per_host_options(
                Arc::clone(&resolver),
                &entries,
                &TlsServerOptions::default(),
            );
            let mut client_cfg = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
                .with_no_client_auth();
            client_cfg.resumption =
                rustls::client::Resumption::store(Arc::new(PromiscuousSessions::default()));
            let client_cfg = Arc::new(client_cfg);
            let handshake = |host: &'static str| {
                let mut server =
                    rustls::ServerConnection::new(per_host.resolve_server_config(Some(host)))
                        .unwrap();
                let name = rustls::pki_types::ServerName::try_from(host).unwrap();
                let mut client =
                    rustls::ClientConnection::new(Arc::clone(&client_cfg), name).unwrap();
                for _ in 0..8 {
                    let mut wire = Vec::new();
                    while client.wants_write() {
                        client.write_tls(&mut wire).unwrap();
                    }
                    let mut input = &wire[..];
                    while !input.is_empty() {
                        server.read_tls(&mut input).unwrap();
                        server.process_new_packets().unwrap();
                    }
                    let mut wire = Vec::new();
                    while server.wants_write() {
                        server.write_tls(&mut wire).unwrap();
                    }
                    let mut input = &wire[..];
                    while !input.is_empty() {
                        client.read_tls(&mut input).unwrap();
                        client.process_new_packets().unwrap();
                    }
                }
                assert!(!server.is_handshaking() && !client.is_handshaking());
                server.handshake_kind().unwrap()
            };
            assert_ne!(handshake(hosts[0]), HandshakeKind::Resumed);
            assert_eq!(handshake(hosts[0]), HandshakeKind::Resumed);
            assert_ne!(handshake(hosts[1]), HandshakeKind::Resumed);
            assert_eq!(handshake(hosts[1]), HandshakeKind::Resumed);
        }
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn hosts_sharing_tls_options_parse_them_once_but_stay_separate() {
        let ca_pem = String::from_utf8(make_self_signed("ca.example.com").0).unwrap();
        let per_host = {
            let options = Arc::new(TlsServerOptions {
                default_client_auth: Some((vec![ca_pem.clone()], true)),
                ..Default::default()
            });
            let entries: Vec<PerHostTlsEntry> = ["a.example.com", "b.example.com"]
                .map(|host| PerHostTlsEntry {
                    host: host.into(),
                    options: Arc::clone(&options),
                })
                .into();
            PerHostTlsConfig::build_with_per_host_options(
                Arc::new(SniCertResolver::empty()),
                &entries,
                &TlsServerOptions::default(),
            )
        };
        let (a, b) = (Some("a.example.com"), Some("b.example.com"));
        let resolve = |host| {
            let config = per_host.resolve_server_config(host);
            (config, per_host.policy_hash_for_host(host))
        };
        let ((a_cfg, a_policy), (b_cfg, b_policy)) = (resolve(a), resolve(b));
        assert!(Arc::ptr_eq(
            a_cfg.crypto_provider(),
            b_cfg.crypto_provider()
        ));
        assert!(!Arc::ptr_eq(&a_cfg.session_storage, &b_cfg.session_storage));
        assert_eq!(a_policy, b_policy);
        assert!(per_host.configs_match(a, a) && !per_host.configs_match(a, b));
        assert!(per_host.verify_host_policy(a, a, a_policy));
        assert!(!per_host.verify_host_policy(a, b, a_policy));
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn tcp_client_ca_bundle_is_parsed_once_per_tls_generation() {
        let cell = CaVerifierCell::default();
        let load = |cell: &CaVerifierCell, number, cas: &[String], files: &[(&str, &str)]| {
            let contents = |(path, pem): &(&str, &str)| {
                (path.to_string(), Ok(Arc::new(pem.as_bytes().to_vec())))
            };
            let tls = TlsGeneration {
                number,
                client_cas: files.iter().map(contents).collect(),
            };
            cell.get_or_load(&tls, cas, true, "test")
        };
        let same = |a: &LoadedClientCas, b: &LoadedClientCas| Arc::ptr_eq(&a.verifier, &b.verifier);
        let valid = [String::from_utf8(make_self_signed("ca.example.com").0).unwrap()];
        let first = load(&cell, 1, &valid, &[]);
        assert!(same(&first, &load(&cell, 1, &valid, &[])));
        let second = load(&cell, 2, &valid, &[]);
        assert!(!same(&first, &second));
        assert!(same(&second, &load(&cell, 1, &valid, &[])), "outdated");

        let cell = CaVerifierCell::default();
        let entry = ["/ca.pem".to_string()];
        let rejects = |loaded: &LoadedClientCas| loaded.policy_hash == REJECT_ALL_MTLS_POLICY_HASH;
        let failed = load(&cell, 1, &entry, &[("/other.pem", &valid[0])]);
        assert!(rejects(&failed));
        assert!(same(
            &failed,
            &load(&cell, 1, &entry, &[("/ca.pem", &valid[0])])
        ));
        assert!(!rejects(&load(&cell, 2, &entry, &[("/ca.pem", &valid[0])])));
        assert!(rejects(&load(&cell, 3, &entry, &[("/ca.pem", "broken")])));
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn the_client_auth_hash_of_a_tcp_route_is_known_once_its_cas_are_parsed() {
        let auth = TcpRouteTlsAuth::ClientAuth {
            ca_entries: [String::from_utf8(make_self_signed("ca.example.com").0).unwrap()].into(),
            require: true,
            verifier: Arc::default(),
        };
        let (options, default_cas) = (TlsServerOptions::default(), CaVerifierCell::default());
        for number in 1..=2 {
            let tls = TlsGeneration {
                number,
                ..Default::default()
            };
            let hash = || tcp_client_auth_hash(&auth, &options, &default_cas, &tls);
            assert_eq!(hash(), None);
            let (expected, _) = tcp_client_auth_policy(&auth, &options, &default_cas, &tls);
            assert_eq!(hash(), Some(expected));
        }
        let tls = TlsGeneration::default();
        for (auth, hash) in [
            (TcpRouteTlsAuth::NoClientAuth, 0),
            (TcpRouteTlsAuth::InheritDefault, 0),
            (TcpRouteTlsAuth::FailClosed, REJECT_ALL_MTLS_POLICY_HASH),
        ] {
            let known = tcp_client_auth_hash(&auth, &options, &default_cas, &tls);
            assert_eq!(known, Some(hash));
        }
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn checking_and_loading_client_ca_files_see_the_same_contents() {
        let path = std::env::temp_dir().join(format!("axle_ca_files_{}.pem", std::process::id()));
        let entry = path.to_str().unwrap().to_string();
        std::fs::write(&path, make_self_signed("ca.example.com").0).unwrap();
        let files = ClientCaFiles::default();
        assert!(files.contents(&entry).is_some());
        std::fs::remove_file(&path).unwrap();
        assert!(load_client_ca_verifier(std::slice::from_ref(&entry), true, &files).is_ok());

        let files = ClientCaFiles::default();
        assert!(files.contents(&entry).is_none());
        std::fs::write(&path, make_self_signed("ca.example.com").0).unwrap();
        assert!(load_client_ca_verifier(std::slice::from_ref(&entry), true, &files).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn client_auth_of_a_host_is_that_of_the_most_specific_match() {
        let ca = |name| String::from_utf8(make_self_signed(name).0).unwrap();
        let options = |ca: String| TlsServerOptions {
            default_client_auth: Some((vec![ca], true)),
            ..Default::default()
        };
        let (exact, wildcard, default) = (ca("exact"), ca("wildcard"), ca("default"));
        let policy = |hosts: &[(&str, &String)], host: &str| {
            let entry = |(host, ca): &(&str, &String)| PerHostTlsEntry {
                host: host.to_string(),
                options: Arc::new(options(ca.to_string())),
            };
            let entries: Vec<_> = hosts.iter().map(entry).collect();
            let tls = PerHostTlsConfig::build_with_per_host_options(
                Arc::new(SniCertResolver::empty()),
                &entries,
                &options(default.clone()),
            );
            tls.client_auth_policy(Some(host)).0
        };
        let all = [("a.example.com", &exact), ("*.example.com", &wildcard)];
        let hashes = ["a.example.com", "b.example.com", "example.org"].map(|h| policy(&all, h));
        assert!(hashes[0] != hashes[1] && hashes[1] != hashes[2] && hashes[0] != hashes[2]);
        // A host that is removed gets the policy of what matches then.
        assert_eq!(policy(&all[1..], "a.example.com"), hashes[1]);
        assert_eq!(policy(&[], "a.example.com"), hashes[2]);
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn host_tls_entry_comparison_notices_every_change() {
        let entry = |host: &str, min_tls13| PerHostTlsEntry {
            host: host.into(),
            options: Arc::new(TlsServerOptions {
                min_tls13,
                ..Default::default()
            }),
        };
        let entries = || vec![entry("a.example.com", false), entry("b.example.com", false)];
        assert!(same_host_tls_entries(&entries(), &entries()));
        let changed = |change: &dyn Fn(&mut Vec<PerHostTlsEntry>)| {
            let mut other = entries();
            change(&mut other);
            !same_host_tls_entries(&entries(), &other) && !same_host_tls_entries(&other, &entries())
        };
        assert!(changed(&|e| e[1].host = "c.example.com".into()), "host");
        assert!(changed(&|e| e[1] = entry("b.example.com", true)), "options");
        assert!(changed(&|e| e.truncate(1)), "length");
    }
}
