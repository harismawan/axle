use parking_lot::RwLock;
use std::collections::HashMap;

/// Thread-safe in-memory store for active ACME HTTP-01 challenge tokens.
///
/// Checked on plain-HTTP port 80 requests for `/.well-known/acme-challenge/{token}` before
/// HTTPS redirects or route matching so Let's Encrypt validation always succeeds.
#[derive(Debug, Default)]
pub struct AcmeChallengeStore {
    tokens: RwLock<HashMap<String, String>>,
}

impl AcmeChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, token: String, key_authorization: String) {
        self.tokens.write().insert(token, key_authorization);
    }

    pub fn remove(&self, token: &str) {
        self.tokens.write().remove(token);
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens.read().get(token).cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.read().is_empty()
    }
}
