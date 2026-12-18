use parking_lot::RwLock;
use std::collections::HashMap;

/// Validate an ACME HTTP-01 / DNS-01 challenge token syntax per RFC 8555 §8.3:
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

/// Thread-safe in-memory store for active ACME HTTP-01 challenge tokens, bound to `(domain, token)`.
///
/// Checked on both HTTP and HTTPS requests for `/.well-known/acme-challenge/{token}` before
/// redirects or route matching so Let's Encrypt validation (including RFC 8555 §8.3 HTTP->HTTPS
/// redirects and CDNs like Cloudflare SSL Full forwarding to origin port 443) succeeds without
/// leaking challenges across unrelated `Host` headers.
#[derive(Debug, Default)]
pub struct AcmeChallengeStore {
    tokens: RwLock<HashMap<(String, String), String>>,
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
        self.tokens.read().is_empty()
    }
}
