//! Native Traefik `digestAuth` HTTP middleware supporting RFC 2617 (MD5) and RFC 7616 (SHA-256)
//! `htdigest` credentials (`user:realm:ha1`) with HMAC-signed stateless nonces and constant-time
//! response verification.

use super::{
    bytes_to_lower_hex, constant_time_eq, escape_quoted_header_param, md5_digest,
    parse_safe_header_name,
};
use crate::pangolin::traefik_types::TraefikDigestAuth;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const NONCE_TTL_SECS: u64 = 300;
const NONCE_FUTURE_SKEW_SECS: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DigestAlg {
    Md5,
    Sha256,
}

impl DigestAlg {
    fn as_header_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha256 => "SHA-256",
        }
    }

    fn hash_hex(self, data: &[u8]) -> String {
        match self {
            Self::Md5 => bytes_to_lower_hex(&md5_digest(data)),
            Self::Sha256 => crate::util::sha256_hex(data),
        }
    }
}

#[derive(Clone)]
struct DigestUser {
    username: String,
    realm: String,
    ha1_lower: String,
    alg: DigestAlg,
}

const MAX_TRACKED_NONCES: usize = 65_536;

/// Bounded per-nonce RFC 7616 sliding-window `nc` replay tracker.
///
/// Tracks a 64-request sliding bitmap per active nonce so concurrent/multiplexed browser
/// requests arriving out-of-order succeed while exact or aged replays are rejected. Expiry
/// cleanup uses a min-heap ordered by `(expires_at, issued_at)` so newer nonces used out-of-order
/// never head-of-line block expired entries, and `min_valid_issued_at` + monotonic `last_now`
/// prevent replay across capacity eviction, TTL expiry boundaries, and backward clock steps.
#[derive(Default)]
struct NonceReplayState {
    /// nonce -> (max_nc, 64-bit sliding seen bitmap where bit 0 == max_nc, issued_at, expires_at)
    seen: HashMap<String, (u32, u64, u64, u64)>,
    /// Min-heap ordered by `(expires_at, issued_at)` for O(log N) earliest-expiry eviction.
    evict_heap: BinaryHeap<Reverse<(u64, u64, String)>>,
    min_valid_issued_at: u64,
    last_now: u64,
}

impl NonceReplayState {
    fn check_and_record(
        &mut self,
        nonce: &str,
        nc: u32,
        now: u64,
        issued_at: u64,
        expires_at: u64,
    ) -> bool {
        // Clamp wall-clock monotonically so a backward NTP step cannot resurrect expired/evicted nonces.
        let now = now.max(self.last_now);
        self.last_now = now;
        if nc == 0 || now >= expires_at || issued_at < self.min_valid_issued_at {
            return false;
        }
        // Check existing nonce first so updates never trigger capacity cleanup.
        if let Some((max_nc, mask, _, _)) = self.seen.get_mut(nonce) {
            if nc > *max_nc {
                let delta = nc - *max_nc;
                *mask = if delta >= 64 {
                    1u64
                } else {
                    (*mask << delta) | 1u64
                };
                *max_nc = nc;
                return true;
            }
            let diff = *max_nc - nc;
            if diff >= 64 || (*mask & (1u64 << diff)) != 0 {
                return false;
            }
            *mask |= 1u64 << diff;
            return true;
        }
        // Evict all truly expired entries from the min-heap root first.
        while let Some(Reverse((exp, _, _))) = self.evict_heap.peek() {
            if *exp <= now {
                if let Some(Reverse((_, _, k))) = self.evict_heap.pop() {
                    self.seen.remove(&k);
                }
            } else {
                break;
            }
        }
        // If still at capacity, evict the earliest-expiring/oldest-issued unexpired entry and
        // advance the watermark minimally so no evicted unexpired nonce can ever be replayed.
        while self.seen.len() >= MAX_TRACKED_NONCES {
            let Some(Reverse((old_exp, old_issued_at, old_key))) = self.evict_heap.pop() else {
                break;
            };
            if self.seen.remove(&old_key).is_some() && old_exp > now {
                self.min_valid_issued_at = self
                    .min_valid_issued_at
                    .max(old_issued_at.saturating_add(1));
            }
        }
        if issued_at < self.min_valid_issued_at {
            return false;
        }
        let owned = nonce.to_string();
        self.evict_heap
            .push(Reverse((expires_at, issued_at, owned.clone())));
        self.seen.insert(owned, (nc, 1u64, issued_at, expires_at));
        true
    }
}

#[derive(Clone)]
pub struct CompiledDigestAuth {
    users: Arc<[DigestUser]>,
    realm: Arc<str>,
    escaped_realm: Arc<str>,
    nonce_key: hmac::Key,
    nonce_fallback_seq: Arc<std::sync::atomic::AtomicU64>,
    nonce_replay: Arc<parking_lot::Mutex<NonceReplayState>>,
    has_md5: bool,
    has_sha256: bool,
    remove_header: bool,
    header_field: Option<HeaderName>,
}

impl std::fmt::Debug for CompiledDigestAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledDigestAuth")
            .field("user_count", &self.users.len())
            .field("realm", &self.realm)
            .field("remove_header", &self.remove_header)
            .field("header_field", &self.header_field)
            .finish()
    }
}

pub enum DigestAuthResult {
    Authenticated {
        username: String,
        remove_authorization: bool,
        header_field: Option<HeaderName>,
    },
    Challenge {
        www_authenticate: Vec<HeaderValue>,
    },
}

fn new_nonce_key() -> Result<hmac::Key, &'static str> {
    let mut key_bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut key_bytes)
        .map_err(|_| "CSPRNG failure initializing digestAuth nonce key")?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
    crate::util::zeroize_bytes(&mut key_bytes);
    Ok(key)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl CompiledDigestAuth {
    pub fn compile(cfg: &TraefikDigestAuth, allow_users_file: bool) -> Result<Self, String> {
        let raw_entries = crate::middleware::traefik_http::load_users_entries(
            &cfg.users,
            cfg.users_file.as_deref(),
            allow_users_file,
            "digestAuth",
        )?;

        let mut users = Vec::with_capacity(raw_entries.len());
        let mut has_md5 = false;
        let mut has_sha256 = false;
        for entry in raw_entries {
            let mut parts = entry.splitn(3, ':');
            let user = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "malformed digestAuth entry (missing username)".to_string())?;
            let user_realm = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "malformed digestAuth entry (missing realm)".to_string())?;
            let ha1 = parts
                .next()
                .map(str::trim)
                .ok_or_else(|| "malformed digestAuth entry (missing ha1)".to_string())?;
            if user.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("digestAuth username contains control characters".to_string());
            }
            if !ha1.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("digestAuth ha1 must be hexadecimal".to_string());
            }
            let alg = match ha1.len() {
                32 => {
                    has_md5 = true;
                    DigestAlg::Md5
                }
                64 => {
                    has_sha256 = true;
                    DigestAlg::Sha256
                }
                _ => {
                    return Err(
                        "digestAuth ha1 must be 32 hex chars (MD5) or 64 hex chars (SHA-256)"
                            .to_string(),
                    );
                }
            };
            users.push(DigestUser {
                username: user.to_string(),
                realm: user_realm.to_string(),
                ha1_lower: ha1.to_ascii_lowercase(),
                alg,
            });
        }

        let realm = cfg
            .realm
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| {
                users
                    .first()
                    .map(|u| u.realm.clone())
                    .unwrap_or_else(|| "traefik".to_string())
            });
        let escaped_realm = escape_quoted_header_param(&realm)?;

        let header_field = match cfg
            .header_field
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hf) => Some(parse_safe_header_name(hf, "digestAuth.headerField")?),
            None => None,
        };

        Ok(Self {
            users: users.into(),
            realm: realm.into(),
            escaped_realm: escaped_realm.into(),
            nonce_key: new_nonce_key()?,
            nonce_fallback_seq: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            nonce_replay: Arc::default(),
            has_md5,
            has_sha256,
            remove_header: cfg.remove_header.unwrap_or(false),
            header_field,
        })
    }

    /// The same credentials with separate nonces and replay tracking, for another router.
    pub(crate) fn with_own_state(&self) -> Result<Self, &'static str> {
        Ok(Self {
            nonce_key: new_nonce_key()?,
            nonce_fallback_seq: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            nonce_replay: Arc::default(),
            ..self.clone()
        })
    }

    #[inline]
    pub fn header_field(&self) -> Option<&HeaderName> {
        self.header_field.as_ref()
    }

    fn issue_nonce(&self) -> String {
        let now = unix_now_secs();
        let mut salt = [0u8; 16];
        if aws_lc_rs::rand::fill(&mut salt).is_err() {
            // Fall back to a keyed PRF derived from the startup CSPRNG `nonce_key` so a transient
            // OS CSPRNG error never panics the worker or produces a predictable nonce.
            let seq = self
                .nonce_fallback_seq
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut input = [0u8; 24];
            input[..8].copy_from_slice(b"dgstsalt");
            input[8..16].copy_from_slice(&now.to_be_bytes());
            input[16..24].copy_from_slice(&seq.to_be_bytes());
            let derived = hmac::sign(&self.nonce_key, &input);
            salt.copy_from_slice(&derived.as_ref()[..16]);
        }
        let payload = format!("{now:016x}.{}", bytes_to_lower_hex(&salt));
        let tag = hmac::sign(&self.nonce_key, payload.as_bytes());
        let mac_hex = bytes_to_lower_hex(&tag.as_ref()[..16]);
        format!("{payload}.{mac_hex}")
    }

    fn verify_nonce(&self, nonce: &str) -> NonceCheck {
        let mut parts = nonce.split('.');
        let (Some(ts_hex), Some(salt_hex), Some(mac_hex), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return NonceCheck::Invalid;
        };
        if ts_hex.len() != 16 || salt_hex.len() != 32 || mac_hex.len() != 32 {
            return NonceCheck::Invalid;
        }
        let Ok(issued_at) = u64::from_str_radix(ts_hex, 16) else {
            return NonceCheck::Invalid;
        };
        if !salt_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return NonceCheck::Invalid;
        }
        let payload_len = ts_hex.len() + 1 + salt_hex.len();
        let payload = &nonce[..payload_len];
        let expected_tag = hmac::sign(&self.nonce_key, payload.as_bytes());
        let expected_mac_hex = bytes_to_lower_hex(&expected_tag.as_ref()[..16]);
        // Require exact lowercase hex matching what `issue_nonce()` emitted so an authenticated
        // client cannot craft ~2^20 mixed-case variants of one challenge to flood `NonceReplayState`.
        if !constant_time_eq(mac_hex.as_bytes(), expected_mac_hex.as_bytes()) {
            return NonceCheck::Invalid;
        }
        let now = unix_now_secs();
        if issued_at > now.saturating_add(NONCE_FUTURE_SKEW_SECS) {
            return NonceCheck::Invalid;
        }
        if now.saturating_sub(issued_at) >= NONCE_TTL_SECS {
            return NonceCheck::Stale;
        }
        NonceCheck::Valid {
            issued_at,
            expires_at: issued_at.saturating_add(NONCE_TTL_SECS),
        }
    }

    fn build_challenges(&self, stale: bool) -> Vec<HeaderValue> {
        let nonce = self.issue_nonce();
        let stale_suffix = if stale { ", stale=true" } else { "" };
        let mut out = Vec::new();
        if self.has_sha256 {
            let hdr = format!(
                "Digest realm=\"{}\", nonce=\"{nonce}\", qop=\"auth\", algorithm={}{stale_suffix}",
                self.escaped_realm,
                DigestAlg::Sha256.as_header_str()
            );
            if let Ok(hv) = HeaderValue::from_str(&hdr) {
                out.push(hv);
            }
        }
        if self.has_md5 || out.is_empty() {
            let hdr = format!(
                "Digest realm=\"{}\", nonce=\"{nonce}\", qop=\"auth\", algorithm={}{stale_suffix}",
                self.escaped_realm,
                DigestAlg::Md5.as_header_str()
            );
            if let Ok(hv) = HeaderValue::from_str(&hdr) {
                out.push(hv);
            }
        }
        out
    }

    pub fn authenticate(
        &self,
        method: &str,
        req_uri_pq: &str,
        headers: &HeaderMap,
    ) -> DigestAuthResult {
        let mut auth_iter = headers.get_all(AUTHORIZATION).iter();
        let Some(first_hdr) = auth_iter.next().and_then(|v| v.to_str().ok()) else {
            return DigestAuthResult::Challenge {
                www_authenticate: self.build_challenges(false),
            };
        };
        if auth_iter.next().is_some() {
            return DigestAuthResult::Challenge {
                www_authenticate: self.build_challenges(false),
            };
        }
        let trimmed = first_hdr.trim();
        if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("digest ") {
            return DigestAuthResult::Challenge {
                www_authenticate: self.build_challenges(false),
            };
        }
        let params = parse_digest_params(&trimmed[7..]);

        let (Some(username), Some(realm), Some(nonce), Some(uri), Some(client_resp)) = (
            params.get("username"),
            params.get("realm"),
            params.get("nonce"),
            params.get("uri"),
            params.get("response"),
        ) else {
            return DigestAuthResult::Challenge {
                www_authenticate: self.build_challenges(false),
            };
        };

        let (nonce_issued_at, nonce_expires_at) = match self.verify_nonce(nonce) {
            NonceCheck::Valid {
                issued_at,
                expires_at,
            } => (issued_at, expires_at),
            NonceCheck::Stale => {
                return DigestAuthResult::Challenge {
                    www_authenticate: self.build_challenges(true),
                };
            }
            NonceCheck::Invalid => {
                return DigestAuthResult::Challenge {
                    www_authenticate: self.build_challenges(false),
                };
            }
        };

        if realm.as_str() != &*self.realm {
            return DigestAuthResult::Challenge {
                www_authenticate: self.build_challenges(false),
            };
        }

        // Digest URI must match the exact incoming request target path+query (prevents query-string tampering/replay).
        if uri != req_uri_pq {
            return DigestAuthResult::Challenge {
                www_authenticate: self.build_challenges(false),
            };
        }

        let requested_alg = match params.get("algorithm").map(|s| s.to_ascii_uppercase()) {
            None => DigestAlg::Md5,
            Some(ref a) if a == "MD5" => DigestAlg::Md5,
            Some(ref a) if a == "SHA-256" => DigestAlg::Sha256,
            _ => {
                return DigestAuthResult::Challenge {
                    www_authenticate: self.build_challenges(false),
                };
            }
        };

        // Scan all configured entries without early return to reduce username timing variance.
        let mut matched_user: Option<&DigestUser> = None;
        for u in self.users.iter() {
            let user_eq = constant_time_eq(u.username.as_bytes(), username.as_bytes());
            if u.alg == requested_alg && u.realm == *realm && user_eq && matched_user.is_none() {
                matched_user = Some(u);
            }
        }
        let Some(user) = matched_user else {
            return DigestAuthResult::Challenge {
                www_authenticate: self.build_challenges(false),
            };
        };

        let ha2 = requested_alg.hash_hex(format!("{method}:{uri}").as_bytes());
        // Require `qop="auth"` (reject RFC 2069 downgrade omitting `qop`/`nc`/`cnonce`).
        let (expected, nc_val) = match params.get("qop").map(String::as_str) {
            Some("auth") => {
                let (Some(nc), Some(cnonce)) = (params.get("nc"), params.get("cnonce")) else {
                    return DigestAuthResult::Challenge {
                        www_authenticate: self.build_challenges(false),
                    };
                };
                if nc.len() != 8 || !nc.bytes().all(|b| b.is_ascii_hexdigit()) || cnonce.is_empty()
                {
                    return DigestAuthResult::Challenge {
                        www_authenticate: self.build_challenges(false),
                    };
                }
                let Ok(nc_num) = u32::from_str_radix(nc, 16) else {
                    return DigestAuthResult::Challenge {
                        www_authenticate: self.build_challenges(false),
                    };
                };
                if nc_num == 0 {
                    return DigestAuthResult::Challenge {
                        www_authenticate: self.build_challenges(false),
                    };
                }
                (
                    requested_alg.hash_hex(
                        format!("{}:{nonce}:{nc}:{cnonce}:auth:{ha2}", user.ha1_lower).as_bytes(),
                    ),
                    nc_num,
                )
            }
            _ => {
                return DigestAuthResult::Challenge {
                    www_authenticate: self.build_challenges(false),
                };
            }
        };

        let client_resp_lower = client_resp.to_ascii_lowercase();
        if constant_time_eq(expected.as_bytes(), client_resp_lower.as_bytes()) {
            let now = unix_now_secs();
            if !self.nonce_replay.lock().check_and_record(
                nonce,
                nc_val,
                now,
                nonce_issued_at,
                nonce_expires_at,
            ) {
                return DigestAuthResult::Challenge {
                    www_authenticate: self.build_challenges(true),
                };
            }
            DigestAuthResult::Authenticated {
                username: user.username.clone(),
                remove_authorization: self.remove_header,
                header_field: self.header_field.clone(),
            }
        } else {
            DigestAuthResult::Challenge {
                www_authenticate: self.build_challenges(false),
            }
        }
    }
}

enum NonceCheck {
    Valid { issued_at: u64, expires_at: u64 },
    Stale,
    Invalid,
}

fn parse_digest_params(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = input[key_start..i].trim().to_ascii_lowercase();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    s.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    s.push(bytes[i] as char);
                    i += 1;
                }
            }
            s
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            input[val_start..i].trim().to_string()
        };
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_auth_md5_and_sha256_roundtrip() {
        let md5_ha1 = bytes_to_lower_hex(&md5_digest(b"alice:myrealm:secret"));
        let sha256_ha1 = bytes_to_lower_hex(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"bob:myrealm:topsecret")
                .as_ref(),
        );
        let mw = CompiledDigestAuth::compile(
            &TraefikDigestAuth {
                users: vec![
                    format!("alice:myrealm:{md5_ha1}"),
                    format!("bob:myrealm:{sha256_ha1}"),
                ],
                realm: Some("myrealm".into()),
                remove_header: Some(true),
                header_field: Some("X-Digest-User".into()),
                users_file: None,
            },
            false,
        )
        .unwrap();

        // 1. Unauthenticated returns challenges for both SHA-256 and MD5
        let empty = HeaderMap::new();
        let nonce = match mw.authenticate("GET", "/secret", &empty) {
            DigestAuthResult::Challenge { www_authenticate } => {
                assert_eq!(www_authenticate.len(), 2);
                let s = www_authenticate[0].to_str().unwrap();
                let params = parse_digest_params(s.strip_prefix("Digest ").unwrap());
                params["nonce"].clone()
            }
            _ => panic!("expected challenge"),
        };

        // 2. Valid MD5 response succeeds
        let ha2_md5 = bytes_to_lower_hex(&md5_digest(b"GET:/secret"));
        let resp_md5 = bytes_to_lower_hex(&md5_digest(
            format!("{md5_ha1}:{nonce}:00000001:cnonce1:auth:{ha2_md5}").as_bytes(),
        ));
        let mut h_md5 = HeaderMap::new();
        h_md5.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Digest username=\"alice\", realm=\"myrealm\", nonce=\"{nonce}\", uri=\"/secret\", qop=auth, nc=00000001, cnonce=\"cnonce1\", response=\"{resp_md5}\", algorithm=MD5"
            ))
            .unwrap(),
        );
        match mw.authenticate("GET", "/secret", &h_md5) {
            DigestAuthResult::Authenticated { username, .. } => assert_eq!(username, "alice"),
            _ => panic!("expected MD5 auth success"),
        }

        // 2b. Replaying the exact same nonce + nc must be rejected with a stale challenge
        assert!(matches!(
            mw.authenticate("GET", "/secret", &h_md5),
            DigestAuthResult::Challenge { .. }
        ));

        // 3. Valid SHA-256 response with a fresh nonce succeeds
        let nonce_sha = match mw.authenticate("GET", "/secret", &empty) {
            DigestAuthResult::Challenge { www_authenticate } => {
                let s = www_authenticate[0].to_str().unwrap();
                let params = parse_digest_params(s.strip_prefix("Digest ").unwrap());
                assert_ne!(
                    params["nonce"], nonce,
                    "each challenge must emit a distinct CSPRNG nonce"
                );
                params["nonce"].clone()
            }
            _ => panic!("expected challenge"),
        };
        let ha2_sha = bytes_to_lower_hex(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"GET:/secret").as_ref(),
        );
        let resp_sha = bytes_to_lower_hex(
            aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA256,
                format!("{sha256_ha1}:{nonce_sha}:00000001:cnonce2:auth:{ha2_sha}").as_bytes(),
            )
            .as_ref(),
        );
        let mut h_sha = HeaderMap::new();
        h_sha.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Digest username=\"bob\", realm=\"myrealm\", nonce=\"{nonce_sha}\", uri=\"/secret\", qop=auth, nc=00000001, cnonce=\"cnonce2\", response=\"{resp_sha}\", algorithm=SHA-256"
            ))
            .unwrap(),
        );
        match mw.authenticate("GET", "/secret", &h_sha) {
            DigestAuthResult::Authenticated { username, .. } => assert_eq!(username, "bob"),
            _ => panic!("expected SHA-256 auth success"),
        }

        // 4. Forged nonce fails
        let mut h_bad_nonce = HeaderMap::new();
        h_bad_nonce.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Digest username=\"alice\", realm=\"myrealm\", nonce=\"0000000000000000.deadbeefdeadbeefdeadbeefdeadbeef\", uri=\"/secret\", qop=auth, nc=00000001, cnonce=\"cnonce1\", response=\"{resp_md5}\""
            ))
            .unwrap(),
        );
        assert!(matches!(
            mw.authenticate("GET", "/secret", &h_bad_nonce),
            DigestAuthResult::Challenge { .. }
        ));

        // 5. Query-string tampering: Digest computed for `/secret` must be rejected on `/secret?tampered=1`
        assert!(matches!(
            mw.authenticate("GET", "/secret?tampered=1", &h_md5),
            DigestAuthResult::Challenge { .. }
        ));

        // 6. Malformed nc (must be exactly 8 hex digits) must be rejected
        let resp_bad_nc = bytes_to_lower_hex(&md5_digest(
            format!("{md5_ha1}:{nonce}:1:cnonce1:auth:{ha2_md5}").as_bytes(),
        ));
        let mut h_bad_nc = HeaderMap::new();
        h_bad_nc.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Digest username=\"alice\", realm=\"myrealm\", nonce=\"{nonce}\", uri=\"/secret\", qop=auth, nc=1, cnonce=\"cnonce1\", response=\"{resp_bad_nc}\", algorithm=MD5"
            ))
            .unwrap(),
        );
        assert!(matches!(
            mw.authenticate("GET", "/secret", &h_bad_nc),
            DigestAuthResult::Challenge { .. }
        ));
    }

    #[test]
    fn replay_state_allows_out_of_order_nc_and_blocks_exact_boundary_replay() {
        let mut st = NonceReplayState::default();
        let issued = 1_000;
        let exp = issued + NONCE_TTL_SECS;
        // Out-of-order concurrent requests (nc=3 then nc=2 then nc=1) all succeed
        assert!(st.check_and_record("n1", 3, issued + 1, issued, exp));
        assert!(st.check_and_record("n1", 2, issued + 1, issued, exp));
        assert!(st.check_and_record("n1", 1, issued + 1, issued, exp));
        // Exact replay is rejected
        assert!(!st.check_and_record("n1", 2, issued + 1, issued, exp));
        // Advancing past window rejects aged nc outside 64-request window
        assert!(st.check_and_record("n1", 100, issued + 2, issued, exp));
        assert!(!st.check_and_record("n1", 36, issued + 2, issued, exp));
        assert!(st.check_and_record("n1", 37, issued + 2, issued, exp));
        // At exact expiry boundary (`now == exp`), both replays and fresh nc are rejected,
        // and even after expiry eviction + backward clock step `n1` cannot be resurrected.
        assert!(!st.check_and_record("n1", 101, exp, issued, exp));
        assert!(st.check_and_record("n2", 1, exp, exp, exp + NONCE_TTL_SECS));
        assert!(!st.check_and_record("n1", 1, exp - 1, issued, exp));
    }

    #[test]
    fn verify_nonce_rejects_mixed_case_mac_variants() {
        let cfg = TraefikDigestAuth {
            users: vec![format!("alice:myrealm:{}", "a".repeat(32))],
            realm: Some("myrealm".into()),
            ..Default::default()
        };
        let mw = CompiledDigestAuth::compile(&cfg, false).unwrap();
        // Loop until the random MAC contains at least one ASCII hex letter (`a..=f`) so the
        // mixed-case rejection assertion is guaranteed to execute on every test run.
        let (nonce, upper_mac) = loop {
            let candidate = mw.issue_nonce();
            let (_, mac) = candidate.rsplit_once('.').unwrap();
            let upper: String = mac
                .chars()
                .map(|c| {
                    if c.is_ascii_alphabetic() {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            if upper != mac {
                break (candidate, upper);
            }
        };
        assert!(matches!(mw.verify_nonce(&nonce), NonceCheck::Valid { .. }));

        // Uppercasing the MAC suffix must be rejected so authenticated callers cannot generate
        // ~2^20 accepted case variants from a single challenge to flood `NonceReplayState`.
        let (prefix, _) = nonce.rsplit_once('.').unwrap();
        let mixed_nonce = format!("{prefix}.{upper_mac}");
        assert!(matches!(mw.verify_nonce(&mixed_nonce), NonceCheck::Invalid));
    }

    #[test]
    fn routers_sharing_credentials_keep_their_own_nonces() {
        let a = CompiledDigestAuth::compile(
            &TraefikDigestAuth {
                users: vec!["u:r:0123456789abcdef0123456789abcdef".into()],
                ..Default::default()
            },
            false,
        )
        .unwrap();
        let b = a.with_own_state().unwrap();
        assert!(Arc::ptr_eq(&a.users, &b.users));
        assert!(!Arc::ptr_eq(&a.nonce_replay, &b.nonce_replay));
        let nonce = a.issue_nonce();
        assert!(matches!(a.verify_nonce(&nonce), NonceCheck::Valid { .. }));
        assert!(matches!(b.verify_nonce(&nonce), NonceCheck::Invalid));
    }
}
