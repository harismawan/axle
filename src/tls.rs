use crate::config::{normalize_route_host, ClientAuthMode, TlsConfig};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::sync::{Arc, Once};
use tokio_rustls::TlsAcceptor;

static INIT_TLS_CRYPTO: Once = Once::new();

/// Install the process-wide `rustls` ring `CryptoProvider` once (idempotent).
pub(crate) fn ensure_crypto_provider() {
    #[allow(deprecated)]
    INIT_TLS_CRYPTO.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Load one or more PEM-encoded CA certificates from `path` into a `RootCertStore`.
pub(crate) fn load_root_cert_store(path: &str, label: &str) -> io::Result<rustls::RootCertStore> {
    let ca_file = File::open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("failed to open {label} '{path}': {e}")))?;
    let mut root_store = rustls::RootCertStore::empty();
    let mut added = 0usize;
    for cert_res in CertificateDer::pem_reader_iter(ca_file) {
        let cert = cert_res.map_err(|e| {
            let io_err = pem_to_io(e);
            io::Error::new(
                io_err.kind(),
                format!("failed to parse PEM certs in {label} '{path}': {io_err}"),
            )
        })?;
        root_store.add(cert).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid CA cert in {label} '{path}': {e}"),
            )
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no CA certificates found in {label} '{path}'"),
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
#[derive(Debug, Clone)]
pub struct PemCertEntry {
    pub hosts: Vec<String>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub default: bool,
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

    fn from_certified_keys(entries: &[(&[String], bool, Arc<CertifiedKey>)]) -> io::Result<Self> {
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

    #[inline]
    fn lookup_lower(&self, lower: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(ck) = self.exact.get(lower) {
            return Some(Arc::clone(ck));
        }
        if !self.wildcards.is_empty() {
            // RFC 6125 §6.4.3 / Kubernetes TLS single-label wildcard matching:
            // `*.example.com` matches `a.example.com`, NOT `a.b.example.com`
            // (which requires `*.b.example.com` or falls back to default).
            if let Some(dot) = lower.find('.') {
                if dot > 0 {
                    let suffix = &lower[dot + 1..];
                    if let Some(ck) = self.wildcards.get(suffix) {
                        return Some(Arc::clone(ck));
                    }
                }
            }
        }
        self.default_cert.as_ref().map(Arc::clone)
    }

    #[cold]
    #[inline(never)]
    fn resolve_name_uppercase(&self, trimmed: &str) -> Option<Arc<CertifiedKey>> {
        let mut stack_buf = [0u8; 253];
        for (dst, src) in stack_buf.iter_mut().zip(trimmed.bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        // `trimmed` is valid UTF-8 and `to_ascii_lowercase` only modifies ASCII bytes.
        let lower = std::str::from_utf8(&stack_buf[..trimmed.len()]).unwrap_or(trimmed);
        self.lookup_lower(lower)
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.resolve_name(client_hello.server_name())
    }
}

fn parse_certified_key_from_pem(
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
        let cert_pem = std::fs::read(&tls.cert_path)?;
        let key_pem = std::fs::read(&tls.key_path)?;
        let ck = Arc::new(parse_certified_key_from_pem(
            &cert_pem,
            &key_pem,
            &tls.cert_path,
        )?);
        parsed.push((&[], true, ck));
    }

    for cert in &tls.certificates {
        let cert_pem = std::fs::read(&cert.cert_path)?;
        let key_pem = std::fs::read(&cert.key_path)?;
        let ck = Arc::new(parse_certified_key_from_pem(
            &cert_pem,
            &key_pem,
            &cert.cert_path,
        )?);
        parsed.push((cert.hosts.as_slice(), cert.default, ck));
    }

    let resolver = Arc::new(SniCertResolver::from_certified_keys(&parsed)?);
    build_tls_acceptor_with_resolver(resolver, tls.client_auth.as_ref())
}

/// Build a `TlsAcceptor` from an already-constructed `SniCertResolver` and optional client mTLS config.
pub fn build_tls_acceptor_with_resolver(
    resolver: Arc<SniCertResolver>,
    client_auth: Option<&crate::config::ClientAuthConfig>,
) -> io::Result<TlsAcceptor> {
    ensure_crypto_provider();

    let mut server_cfg = match client_auth {
        Some(ca) if ca.mode != ClientAuthMode::None => {
            let root_store = load_root_cert_store(&ca.ca_file, "client_auth.ca_file")?;

            let mut verifier_builder =
                rustls::server::WebPkiClientVerifier::builder(Arc::new(root_store));

            if let Some(crl_path) = &ca.crl_file {
                let crl_file = File::open(crl_path).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("failed to open client_auth.crl_file '{crl_path}': {e}"),
                    )
                })?;
                let crls: Vec<_> = CertificateRevocationListDer::pem_reader_iter(crl_file)
                    .collect::<Result<_, _>>()
                    .map_err(pem_to_io)?;
                if crls.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("no CRLs found in '{crl_path}'"),
                    ));
                }
                verifier_builder = verifier_builder.with_crls(crls);
            }

            if ca.mode == ClientAuthMode::Optional {
                verifier_builder = verifier_builder.allow_unauthenticated();
            }

            let verifier = verifier_builder.build().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("failed to build client certificate verifier: {e}"),
                )
            })?;

            rustls::ServerConfig::builder()
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(resolver)
        }
        _ => rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    };

    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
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
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Per-SNI-host TLS `ServerConfig` selector for dynamic per-resource mTLS (Pangolin `tls.options`).
/// Policy hash sentinel for `default_config` (no per-host mTLS verification).
#[cfg(feature = "pangolin")]
pub const DEFAULT_MTLS_POLICY_HASH: u64 = 0;

/// Policy hash sentinel for `RejectAllClientCertVerifier` (fail-closed broken/missing CA).
#[cfg(feature = "pangolin")]
const REJECT_ALL_MTLS_POLICY_HASH: u64 = 1;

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
    let h = u64::from_be_bytes(digest[..8].try_into().unwrap());
    // Reserve 0 (default/no-mTLS) and 1 (reject-all) so valid CA policies never collide.
    if h <= 1 {
        h + 2
    } else {
        h
    }
}

/// Per-SNI TLS configuration table supporting Pangolin per-resource mTLS (`tls.options`).
///
/// Hosts listed in `exact_mtls` / `wildcard_mtls` negotiate client certificates against their
/// resource-specific CA bundle; all other hosts fall back to `default_config` (no client auth).
/// Each entry also stores a deterministic `u64` policy fingerprint so persistent keep-alive / H2
/// connections are forced to re-handshake (`421`) if a host's mTLS CA or policy changes live,
/// while surviving unrelated ACME server-certificate renewals.
#[cfg(feature = "pangolin")]
pub struct PerHostTlsConfig {
    default_config: Arc<rustls::ServerConfig>,
    exact_mtls: HashMap<String, (Arc<rustls::ServerConfig>, u64)>,
    wildcard_mtls: HashMap<String, (Arc<rustls::ServerConfig>, u64)>,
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
        ensure_crypto_provider();

        let resolver_dyn: Arc<dyn ResolvesServerCert> = resolver;
        let mut default_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&resolver_dyn));
        default_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let default_config = Arc::new(default_cfg);

        let mut exact_mtls = HashMap::new();
        let mut wildcard_mtls = HashMap::new();

        for (host_pat, ca_entries, require_cert) in host_mtls {
            let norm = host_pat.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                continue;
            }

            let verifier_res: Result<
                (Arc<dyn rustls::server::danger::ClientCertVerifier>, u64),
                String,
            > = (|| {
                let mut root_store = rustls::RootCertStore::empty();
                let mut cert_ders = Vec::new();
                for entry in ca_entries {
                    let pem_bytes = if entry.contains("-----BEGIN ") {
                        entry.as_bytes().to_vec()
                    } else {
                        std::fs::read(entry)
                            .map_err(|e| format!("failed to read mTLS CA file '{entry}': {e}"))?
                    };
                    for cert_res in CertificateDer::pem_slice_iter(&pem_bytes) {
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
                let policy_hash = compute_mtls_policy_hash(&cert_ders, *require_cert);
                let mut vb = rustls::server::WebPkiClientVerifier::builder(Arc::new(root_store));
                if !require_cert {
                    vb = vb.allow_unauthenticated();
                }
                let verifier = vb
                    .build()
                    .map_err(|e| format!("failed to build WebPkiClientVerifier: {e}"))?;
                Ok((verifier, policy_hash))
            })();

            let (verifier, policy_hash): (
                Arc<dyn rustls::server::danger::ClientCertVerifier>,
                u64,
            ) = match verifier_res {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(
                        host = %host_pat,
                        require = *require_cert,
                        error = %e,
                        "mTLS CA bundle invalid for host; installing fail-closed verifier"
                    );
                    if *require_cert {
                        (
                            Arc::new(RejectAllClientCertVerifier),
                            REJECT_ALL_MTLS_POLICY_HASH,
                        )
                    } else {
                        continue;
                    }
                }
            };

            let mut host_cfg = rustls::ServerConfig::builder()
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(Arc::clone(&resolver_dyn));
            host_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let arc_cfg = Arc::new(host_cfg);

            if let Some(suffix) = norm.strip_prefix("*.") {
                wildcard_mtls.insert(suffix.to_string(), (arc_cfg, policy_hash));
            } else {
                exact_mtls.insert(norm, (arc_cfg, policy_hash));
            }
        }

        Self {
            default_config,
            exact_mtls,
            wildcard_mtls,
        }
    }

    pub fn resolve_server_config_with_policy(
        &self,
        sni_or_host: Option<&str>,
    ) -> (Arc<rustls::ServerConfig>, u64) {
        if let Some(raw) = sni_or_host {
            // Strip optional `:port` (when called with HTTP Host header) before trailing FQDN dot.
            let stripped = if raw.starts_with('[') {
                raw.find(']').map(|i| &raw[..=i]).unwrap_or(raw)
            } else {
                raw.rsplit_once(':').map(|(h, _)| h).unwrap_or(raw)
            };
            let lower = stripped.trim().trim_end_matches('.').to_ascii_lowercase();
            if let Some((cfg, policy)) = self.exact_mtls.get(&lower) {
                return (Arc::clone(cfg), *policy);
            }
            if !self.wildcard_mtls.is_empty() {
                if let Some(dot) = lower.find('.') {
                    if dot > 0 {
                        let suffix = &lower[dot + 1..];
                        if let Some((cfg, policy)) = self.wildcard_mtls.get(suffix) {
                            return (Arc::clone(cfg), *policy);
                        }
                    }
                }
            }
        }
        (Arc::clone(&self.default_config), DEFAULT_MTLS_POLICY_HASH)
    }

    pub fn resolve_server_config(&self, sni_or_host: Option<&str>) -> Arc<rustls::ServerConfig> {
        self.resolve_server_config_with_policy(sni_or_host).0
    }

    pub fn policy_hash_for_host(&self, sni_or_host: Option<&str>) -> u64 {
        self.resolve_server_config_with_policy(sni_or_host).1
    }

    /// Returns `true` if `negotiated_sni` and HTTP `req_host` resolve to the exact same TLS
    /// `ServerConfig` (prevents SNI/Host domain-fronting and cross-tenant mTLS CA bypasses).
    pub fn configs_match(&self, negotiated_sni: Option<&str>, req_host: Option<&str>) -> bool {
        let a = self.resolve_server_config(negotiated_sni);
        let b = self.resolve_server_config(req_host);
        Arc::ptr_eq(&a, &b)
    }

    pub fn has_mtls_hosts(&self) -> bool {
        !self.exact_mtls.is_empty() || !self.wildcard_mtls.is_empty()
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
    }
}
