use parking_lot::RwLock;
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Validate an ACME HTTP-01 / DNS-01 / TLS-ALPN-01 challenge token syntax per RFC 8555 §8.3:
/// base64url characters only (`[A-Za-z0-9_-]`), length `1..=128`.
#[inline]
pub fn is_valid_acme_token_syntax(token: &str) -> bool {
    (1..=128).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validate a server-issued ACME challenge token per RFC 8555 §8.3:
/// base64url characters (`[A-Za-z0-9_-]`), at least 16 chars (128 bits of entropy), at most 128 chars.
#[inline]
pub fn is_valid_acme_token(token: &str) -> bool {
    token.len() >= 16 && is_valid_acme_token_syntax(token)
}

#[inline]
fn normalize_challenge_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// RAII cleanup guard removing an active TLS-ALPN-01 validation certificate on drop.
pub struct TlsAlpnChallengeGuard<'a> {
    store: &'a AcmeChallengeStore,
    domain: String,
    cert: Arc<CertifiedKey>,
}

impl Drop for TlsAlpnChallengeGuard<'_> {
    fn drop(&mut self) {
        self.store.remove_tls_alpn_if_same(&self.domain, &self.cert);
    }
}

/// Thread-safe in-memory store for active ACME HTTP-01 challenge tokens and TLS-ALPN-01 validation
/// certificates, strictly bound to their normalized domain.
///
/// - HTTP-01 tokens are checked on both HTTP and HTTPS requests for
///   `/.well-known/acme-challenge/{token}` before redirects or route matching (supporting RFC 8555
///   §8.3 HTTP->HTTPS redirects and CDNs like Cloudflare SSL Full forwarding to origin port 443)
///   without leaking challenges across unrelated `Host` headers.
/// - TLS-ALPN-01 validation certificates are checked on the TLS accept path ONLY when
///   [`Self::has_tls_alpn_challenges`] is true (single atomic load — zero lock overhead otherwise).
#[derive(Default)]
pub struct AcmeChallengeStore {
    tokens: RwLock<HashMap<(String, String), String>>,
    tls_alpn: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    tls_alpn_count: AtomicUsize,
}

impl std::fmt::Debug for AcmeChallengeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeChallengeStore")
            .field("http01_tokens", &self.tokens.read().len())
            .field(
                "tls_alpn_certs",
                &self.tls_alpn_count.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl AcmeChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a host-agnostic token (primarily for unit/integration tests; real ACME issuances
    /// always use [`Self::insert_for_domain`] so challenges are strictly bound to their domain).
    pub fn insert(&self, token: String, key_authorization: String) {
        self.tokens
            .write()
            .insert((String::new(), token), key_authorization);
    }

    pub fn remove(&self, token: &str) {
        self.tokens
            .write()
            .remove(&(String::new(), token.to_string()));
    }

    pub fn insert_for_domain(&self, domain: &str, token: String, key_authorization: String) {
        let dom = normalize_challenge_domain(domain);
        if dom.is_empty() {
            // Never allow an empty/whitespace/`.` domain to collide with the host-agnostic `""` sentinel.
            return;
        }
        self.tokens.write().insert((dom, token), key_authorization);
    }

    pub fn remove_for_domain(&self, domain: &str, token: &str) {
        let dom = normalize_challenge_domain(domain);
        if dom.is_empty() {
            return;
        }
        self.tokens.write().remove(&(dom, token.to_string()));
    }

    pub fn get_for_domain(&self, domain: &str, token: &str) -> Option<String> {
        let dom = normalize_challenge_domain(domain);
        let guard = self.tokens.read();
        guard
            .get(&(dom, token.to_string()))
            .or_else(|| guard.get(&(String::new(), token.to_string())))
            .cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.read().is_empty() && self.tls_alpn_count.load(Ordering::Acquire) == 0
    }

    /// Lock-free check for whether any TLS-ALPN-01 validation certificate is currently active.
    #[inline]
    pub fn has_tls_alpn_challenges(&self) -> bool {
        self.tls_alpn_count.load(Ordering::Acquire) > 0
    }

    /// Register an active TLS-ALPN-01 validation certificate for `domain` (normalized lowercase SNI).
    pub fn insert_tls_alpn(&self, domain: &str, cert: Arc<CertifiedKey>) {
        let dom = normalize_challenge_domain(domain);
        if dom.is_empty() || dom.starts_with("*.") {
            return;
        }
        let mut guard = self.tls_alpn.write();
        guard.insert(dom, cert);
        self.tls_alpn_count.store(guard.len(), Ordering::Release);
    }

    /// Register an active TLS-ALPN-01 validation certificate and return an RAII cleanup guard
    /// that guarantees removal when the challenge completes, fails, or is cancelled.
    pub fn insert_tls_alpn_guarded(
        &self,
        domain: &str,
        cert: Arc<CertifiedKey>,
    ) -> TlsAlpnChallengeGuard<'_> {
        self.insert_tls_alpn(domain, Arc::clone(&cert));
        TlsAlpnChallengeGuard {
            store: self,
            domain: domain.to_string(),
            cert,
        }
    }

    /// Remove any active TLS-ALPN-01 validation certificate for `domain`.
    pub fn remove_tls_alpn(&self, domain: &str) {
        let dom = normalize_challenge_domain(domain);
        if dom.is_empty() {
            return;
        }
        let mut guard = self.tls_alpn.write();
        guard.remove(&dom);
        self.tls_alpn_count.store(guard.len(), Ordering::Release);
    }

    fn remove_tls_alpn_if_same(&self, domain: &str, expected: &Arc<CertifiedKey>) {
        let dom = normalize_challenge_domain(domain);
        if dom.is_empty() {
            return;
        }
        let mut guard = self.tls_alpn.write();
        if guard
            .get(&dom)
            .is_some_and(|cur| Arc::ptr_eq(cur, expected))
        {
            guard.remove(&dom);
            self.tls_alpn_count.store(guard.len(), Ordering::Release);
        }
    }

    /// Look up the active TLS-ALPN-01 validation certificate for incoming TLS SNI `server_name`.
    pub fn get_tls_alpn(&self, server_name: &str) -> Option<Arc<CertifiedKey>> {
        if !self.has_tls_alpn_challenges() {
            return None;
        }
        let dom = normalize_challenge_domain(server_name);
        if dom.is_empty() {
            return None;
        }
        self.tls_alpn.read().get(&dom).cloned()
    }
}
