//! Certificate authorities that a control plane read from its objects.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use sha2::{Digest as _, Sha256};
use std::sync::Arc;

/// Most certificates in one bundle. That of all public authorities has about 150.
const MAX_CERTIFICATES: usize = 500;

/// The certificate authorities of a bundle, parsed once for everything that trusts them, and compared by
/// a digest.
#[derive(Clone)]
pub struct TrustedRoots {
    store: Arc<RootCertStore>,
    digest: [u8; 32],
}

impl TrustedRoots {
    /// Fails if any of the certificates cannot be used, or if there is none.
    pub fn from_pem(pem: &[u8]) -> Result<Self, &'static str> {
        let mut store = RootCertStore::empty();
        let mut hasher = Sha256::new();
        for der in CertificateDer::pem_slice_iter(pem) {
            let der = der.map_err(|_| "is not valid PEM")?;
            if store.len() == MAX_CERTIFICATES {
                return Err("has more than 500 certificates");
            }
            hasher.update((der.len() as u64).to_be_bytes());
            hasher.update(&der);
            let added = store.add(der);
            added.map_err(|_| "has a certificate that cannot be used")?;
        }
        if store.is_empty() {
            return Err("has no certificate");
        }
        store.roots.shrink_to_fit();
        Ok(Self {
            store: Arc::new(store),
            digest: hasher.finalize().into(),
        })
    }

    /// The authorities of all bundles together.
    pub fn merged(bundles: &[&Self]) -> Self {
        let mut store = RootCertStore::empty();
        let mut hasher = Sha256::new();
        for bundle in bundles {
            store.roots.extend(bundle.store.roots.iter().cloned());
            hasher.update(bundle.digest);
        }
        store.roots.shrink_to_fit();
        Self {
            store: Arc::new(store),
            digest: hasher.finalize().into(),
        }
    }

    pub fn store(&self) -> &Arc<RootCertStore> {
        &self.store
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// The memory that the certificates take.
    pub fn heap_bytes(&self) -> usize {
        let of_root = |root: &rustls::pki_types::TrustAnchor<'_>| {
            let constraints = root.name_constraints.as_ref();
            let texts = root.subject.len() + root.subject_public_key_info.len();
            texts + constraints.map_or(0, |c| c.len()) + std::mem::size_of_val(root)
        };
        // Each part of a certificate is rounded up.
        const ROUNDING: usize = 48;
        self.store.roots.iter().map(|r| of_root(r) + ROUNDING).sum()
    }
}

impl PartialEq for TrustedRoots {
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest
    }
}

impl Eq for TrustedRoots {}

impl std::hash::Hash for TrustedRoots {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.digest.hash(state);
    }
}

impl std::fmt::Debug for TrustedRoots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TrustedRoots({})", self.store.len())
    }
}
