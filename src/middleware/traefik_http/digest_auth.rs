//! Native Traefik `digestAuth` HTTP middleware supporting RFC 2617 (MD5) and RFC 7616 (SHA-256)
//! `htdigest` credentials (`user:realm:ha1`) with HMAC-signed stateless nonces and constant-time
//! response verification.

use super::{
    bytes_to_lower_hex, constant_time_eq, escape_quoted_header_param, md5_digest,
    parse_safe_header_name, read_bounded_regular_file, MAX_USERS_FILE_BYTES,
};
use crate::pangolin::traefik_types::TraefikDigestAuth;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use http::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION};
use std::collections::HashMap;
use std::path::Path;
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
            Self::Sha256 => {
                let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
                bytes_to_lower_hex(d.as_ref())
            }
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

#[derive(Clone)]
pub struct CompiledDigestAuth {
    users: Vec<DigestUser>,
    realm: String,
    escaped_realm: String,
    nonce_key: hmac::Key,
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

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl CompiledDigestAuth {
    pub fn compile(cfg: &TraefikDigestAuth, allow_users_file: bool) -> Result<Self, String> {
        let mut raw_entries: Vec<String> = Vec::new();
        for u in &cfg.users {
            let trimmed = u.trim();
            if !trimmed.is_empty() {
                raw_entries.push(trimmed.to_string());
            }
        }
        if let Some(uf) = cfg
            .users_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !allow_users_file {
                return Err(
                    "digestAuth.usersFile is disallowed in remote @http config (only allowed in local @file)"
                        .to_string(),
                );
            }
            let bytes = read_bounded_regular_file(
                Path::new(uf),
                "digestAuth.usersFile",
                MAX_USERS_FILE_BYTES,
            )?;
            let text = String::from_utf8(bytes)
                .map_err(|_| format!("digestAuth.usersFile '{uf}' is not valid UTF-8"))?;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                raw_entries.push(trimmed.to_string());
            }
        }

        if raw_entries.is_empty() {
            return Err("digestAuth requires at least one user entry".to_string());
        }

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

        let mut key_bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut key_bytes)
            .map_err(|_| "CSPRNG failure initializing digestAuth nonce key".to_string())?;
        let nonce_key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);

        Ok(Self {
            users,
            realm,
            escaped_realm,
            nonce_key,
            has_md5,
            has_sha256,
            remove_header: cfg.remove_header.unwrap_or(false),
            header_field,
        })
    }

    #[inline]
    pub fn header_field(&self) -> Option<&HeaderName> {
        self.header_field.as_ref()
    }

    fn issue_nonce(&self) -> String {
        let now = unix_now_secs();
        let ts_hex = format!("{now:016x}");
        let tag = hmac::sign(&self.nonce_key, ts_hex.as_bytes());
        let mac_hex = bytes_to_lower_hex(&tag.as_ref()[..16]);
        format!("{ts_hex}.{mac_hex}")
    }

    fn verify_nonce(&self, nonce: &str) -> NonceCheck {
        let Some((ts_hex, mac_hex)) = nonce.split_once('.') else {
            return NonceCheck::Invalid;
        };
        if ts_hex.len() != 16 || mac_hex.len() != 32 {
            return NonceCheck::Invalid;
        }
        let Ok(issued_at) = u64::from_str_radix(ts_hex, 16) else {
            return NonceCheck::Invalid;
        };
        let expected_tag = hmac::sign(&self.nonce_key, ts_hex.as_bytes());
        let expected_mac_hex = bytes_to_lower_hex(&expected_tag.as_ref()[..16]);
        if !constant_time_eq(
            mac_hex.to_ascii_lowercase().as_bytes(),
            expected_mac_hex.as_bytes(),
        ) {
            return NonceCheck::Invalid;
        }
        let now = unix_now_secs();
        if issued_at > now.saturating_add(NONCE_FUTURE_SKEW_SECS) {
            return NonceCheck::Invalid;
        }
        if now.saturating_sub(issued_at) > NONCE_TTL_SECS {
            return NonceCheck::Stale;
        }
        NonceCheck::Valid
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

        match self.verify_nonce(nonce) {
            NonceCheck::Valid => {}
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
        }

        if realm != &self.realm {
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

        let Some(user) = self.users.iter().find(|u| {
            u.alg == requested_alg
                && u.realm == *realm
                && constant_time_eq(u.username.as_bytes(), username.as_bytes())
        }) else {
            return DigestAuthResult::Challenge {
                www_authenticate: self.build_challenges(false),
            };
        };

        let ha2 = requested_alg.hash_hex(format!("{method}:{uri}").as_bytes());
        let expected = match params.get("qop").map(String::as_str) {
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
                requested_alg.hash_hex(
                    format!("{}:{nonce}:{nc}:{cnonce}:auth:{ha2}", user.ha1_lower).as_bytes(),
                )
            }
            None => requested_alg.hash_hex(format!("{}:{nonce}:{ha2}", user.ha1_lower).as_bytes()),
            Some(_) => {
                return DigestAuthResult::Challenge {
                    www_authenticate: self.build_challenges(false),
                };
            }
        };

        let client_resp_lower = client_resp.to_ascii_lowercase();
        if constant_time_eq(expected.as_bytes(), client_resp_lower.as_bytes()) {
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
    Valid,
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
        i += 1; // skip '='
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

        // 3. Valid SHA-256 response succeeds
        let ha2_sha = bytes_to_lower_hex(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"GET:/secret").as_ref(),
        );
        let resp_sha = bytes_to_lower_hex(
            aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA256,
                format!("{sha256_ha1}:{nonce}:00000001:cnonce2:auth:{ha2_sha}").as_bytes(),
            )
            .as_ref(),
        );
        let mut h_sha = HeaderMap::new();
        h_sha.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Digest username=\"bob\", realm=\"myrealm\", nonce=\"{nonce}\", uri=\"/secret\", qop=auth, nc=00000001, cnonce=\"cnonce2\", response=\"{resp_sha}\", algorithm=SHA-256"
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
}
