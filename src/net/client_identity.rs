//! Client certificates that Axle presents to upstream servers.

use crate::tls::{
    parse_certified_key_from_pem, read_bounded_private_key_file, read_bounded_tls_file,
    MAX_TLS_FILE_BYTES,
};
use parking_lot::Mutex;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::SignatureScheme;
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tracing::{info, warn};

/// A client certificate with its key, compared by a digest of their files. The PEM text of the key is
/// cleared after parsing; the parsed key is in the memory of the crypto library, which clears it when
/// it is freed.
#[derive(Clone)]
pub(crate) struct ClientIdentity {
    key: Arc<CertifiedKey>,
    digest: [u8; 32],
}

impl ClientIdentity {
    pub(crate) fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

impl PartialEq for ClientIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest
    }
}

impl Eq for ClientIdentity {}

impl std::hash::Hash for ClientIdentity {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.digest.hash(state);
    }
}

impl std::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientIdentity")
    }
}

impl ResolvesClientCert for ClientIdentity {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Why there is no usable client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdentityError {
    /// A file is missing or invalid.
    Unloadable(String),
    /// Both files are fine, but do not belong together.
    Mismatch(String),
}

impl IdentityError {
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Unloadable(message) | Self::Mismatch(message) => message,
        }
    }
}

fn load(cert_path: &str, key_path: &str) -> Result<ClientIdentity, IdentityError> {
    // Inline PEM would otherwise be echoed as a "path" by file errors.
    if cert_path.contains("-----BEGIN") || key_path.contains("-----BEGIN") {
        let message = "serversTransport certFile/keyFile must be file paths, not inline PEM";
        return Err(IdentityError::Unloadable(message.into()));
    }
    let unloadable = |e: std::io::Error| IdentityError::Unloadable(e.to_string());
    let label = "serversTransport.certificates.certFile";
    let cert_pem =
        read_bounded_tls_file(cert_path, label, MAX_TLS_FILE_BYTES).map_err(unloadable)?;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| {
            IdentityError::Unloadable(format!("failed to parse PEM cert '{cert_path}': {e}"))
        })?;
    if certs.is_empty() {
        let message = format!("no certificates found in '{cert_path}'");
        return Err(IdentityError::Unloadable(message));
    }
    let label = "serversTransport.certificates.keyFile";
    let key_pem =
        read_bounded_private_key_file(key_path, label, MAX_TLS_FILE_BYTES).map_err(unloadable)?;
    PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| {
        IdentityError::Unloadable(format!("failed to parse PEM private key '{key_path}': {e}"))
    })?;
    let key = parse_certified_key_from_pem(&cert_pem, &key_pem, cert_path)
        .map_err(|e| IdentityError::Mismatch(e.to_string()))?;
    let digest = Sha256::new()
        .chain_update((cert_pem.len() as u64).to_be_bytes())
        .chain_update(&cert_pem)
        .chain_update(&*key_pem);
    Ok(ClientIdentity {
        key: Arc::new(key),
        digest: digest.finalize().into(),
    })
}

/// The last usable client certificate for each pair of files that the configuration names, so that
/// replacing the files does not interrupt the services that need one.
#[derive(Default)]
pub struct ClientIdentities(Mutex<HashMap<(String, String), Known>>);

struct Known {
    identity: Arc<ClientIdentity>,
    /// Why the files cannot be used at the moment.
    error: Option<IdentityError>,
}

impl ClientIdentities {
    /// Load the certificate and key from these files, or else return those last loaded from them.
    pub(crate) fn load(
        &self,
        cert_path: &str,
        key_path: &str,
    ) -> Result<Arc<ClientIdentity>, IdentityError> {
        let loaded = load(cert_path, key_path);
        let mut known = self.0.lock();
        let paths = (cert_path.to_string(), key_path.to_string());
        match (loaded, known.get_mut(&paths)) {
            (Ok(identity), previous) => {
                if previous.is_some_and(|previous| previous.error.is_some()) {
                    info!(
                        cert = cert_path,
                        "upstream client certificate can be loaded again"
                    );
                }
                let identity = Arc::new(identity);
                let latest = Known {
                    identity: Arc::clone(&identity),
                    error: None,
                };
                known.insert(paths, latest);
                Ok(identity)
            }
            (Err(error), None) => Err(error),
            (Err(error), Some(previous)) => {
                if previous.error.as_ref() != Some(&error) {
                    warn!(
                        cert = cert_path,
                        key = key_path,
                        error = error.message(),
                        "cannot load an upstream client certificate; using the previous one until the files are usable again"
                    );
                    previous.error = Some(error);
                }
                Ok(Arc::clone(&previous.identity))
            }
        }
    }

    /// Forget all certificates but those of `named`, the pairs of files in the configuration.
    pub(crate) fn retain(&self, named: &HashSet<(&str, &str)>) {
        let mut known = self.0.lock();
        known.retain(|(cert, key), _| named.contains(&(cert, key)));
    }
}
