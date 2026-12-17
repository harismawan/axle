//! Native Traefik `basicAuth` HTTP middleware supporting `{SHA}`, `{SHA256}`, Apache `$apr1$`,
//! and OpenBSD/Apache `$2a$`/`$2b$`/`$2y$` bcrypt hashes with constant-time verification.

use super::bcrypt::ParsedBcryptHash;
use super::{
    constant_time_eq, escape_quoted_header_param, md5_digest, parse_safe_header_name,
    read_bounded_regular_file, MAX_USERS_FILE_BYTES,
};
use crate::pangolin::traefik_types::TraefikBasicAuth;
use base64::Engine as _;
use http::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION};
use std::path::Path;
use std::sync::Arc;

const APR1_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#[derive(Clone)]
enum PasswordHash {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
    Apr1 { salt: String, expected: [u8; 22] },
    Bcrypt(ParsedBcryptHash),
}

impl std::fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sha1(_) => f.write_str("Sha1(<redacted>)"),
            Self::Sha256(_) => f.write_str("Sha256(<redacted>)"),
            Self::Apr1 { .. } => f.write_str("Apr1(<redacted>)"),
            Self::Bcrypt(b) => write!(f, "Bcrypt(cost={}, <redacted>)", b.cost),
        }
    }
}

impl PasswordHash {
    fn parse(raw: &str) -> Result<Self, String> {
        if let Some(b64) = raw.strip_prefix("{SHA}") {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| "invalid base64 in {SHA} htpasswd hash".to_string())?;
            let arr: [u8; 20] = decoded
                .try_into()
                .map_err(|_| "invalid digest length in {SHA} htpasswd hash".to_string())?;
            return Ok(Self::Sha1(arr));
        }
        if let Some(b64) = raw.strip_prefix("{SHA256}") {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| "invalid base64 in {SHA256} htpasswd hash".to_string())?;
            let arr: [u8; 32] = decoded
                .try_into()
                .map_err(|_| "invalid digest length in {SHA256} htpasswd hash".to_string())?;
            return Ok(Self::Sha256(arr));
        }
        if let Some(rest) = raw.strip_prefix("$apr1$") {
            let (salt, hash_part) = rest
                .split_once('$')
                .ok_or_else(|| "malformed $apr1$ htpasswd hash".to_string())?;
            if salt.is_empty() || salt.len() > 8 {
                return Err("invalid $apr1$ salt length (expected 1..=8)".to_string());
            }
            if hash_part.len() != 22 || !hash_part.bytes().all(|b| APR1_ALPHABET.contains(&b)) {
                return Err("malformed $apr1$ digest encoding".to_string());
            }
            let expected: [u8; 22] = hash_part
                .as_bytes()
                .try_into()
                .map_err(|_| "invalid $apr1$ digest length".to_string())?;
            return Ok(Self::Apr1 {
                salt: salt.to_string(),
                expected,
            });
        }
        if raw.starts_with("$2a$") || raw.starts_with("$2b$") || raw.starts_with("$2y$") {
            return Ok(Self::Bcrypt(ParsedBcryptHash::parse(raw)?));
        }
        Err("unsupported or malformed htpasswd hash format".to_string())
    }

    fn is_expensive(&self) -> bool {
        matches!(self, Self::Apr1 { .. }) || matches!(self, Self::Bcrypt(b) if b.cost >= 7)
    }

    fn verify(&self, password: &[u8]) -> bool {
        match self {
            Self::Sha1(expected) => {
                let actual = aws_lc_rs::digest::digest(
                    &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
                    password,
                );
                constant_time_eq(actual.as_ref(), expected)
            }
            Self::Sha256(expected) => {
                let actual = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, password);
                constant_time_eq(actual.as_ref(), expected)
            }
            Self::Apr1 { salt, expected } => {
                let computed = apr1_hash(password, salt.as_bytes());
                constant_time_eq(&computed, expected)
            }
            Self::Bcrypt(b) => b.verify(password),
        }
    }
}

/// Apache APR MD5-crypt (`$apr1$`) algorithm producing the 22-character encoded digest.
fn apr1_hash(password: &[u8], salt: &[u8]) -> [u8; 22] {
    let salt = &salt[..salt.len().min(8)];

    // Alternate sum: MD5(password || salt || password)
    let mut alt_input = Vec::with_capacity(password.len() * 2 + salt.len());
    alt_input.extend_from_slice(password);
    alt_input.extend_from_slice(salt);
    alt_input.extend_from_slice(password);
    let alt = md5_digest(&alt_input);

    // Initial context: MD5(password || "$apr1$" || salt || ...)
    let mut init_input = Vec::with_capacity(password.len() * 2 + salt.len() + 32);
    init_input.extend_from_slice(password);
    init_input.extend_from_slice(b"$apr1$");
    init_input.extend_from_slice(salt);

    let mut pl = password.len();
    while pl > 0 {
        let take = pl.min(16);
        init_input.extend_from_slice(&alt[..take]);
        pl -= take;
    }

    let mut i = password.len();
    while i != 0 {
        if (i & 1) != 0 {
            init_input.push(0);
        } else {
            init_input.push(password[0]);
        }
        i >>= 1;
    }

    let mut current = md5_digest(&init_input);
    let mut round_buf = Vec::with_capacity(password.len() * 2 + salt.len() + 16);
    for r in 0..1000u32 {
        round_buf.clear();
        if (r & 1) != 0 {
            round_buf.extend_from_slice(password);
        } else {
            round_buf.extend_from_slice(&current);
        }
        if r % 3 != 0 {
            round_buf.extend_from_slice(salt);
        }
        if r % 7 != 0 {
            round_buf.extend_from_slice(password);
        }
        if (r & 1) != 0 {
            round_buf.extend_from_slice(&current);
        } else {
            round_buf.extend_from_slice(password);
        }
        current = md5_digest(&round_buf);
    }

    let mut out = [0u8; 22];
    let mut pos = 0usize;
    let mut push_to64 = |mut v: u32, n: usize| {
        for _ in 0..n {
            out[pos] = APR1_ALPHABET[(v & 0x3f) as usize];
            pos += 1;
            v >>= 6;
        }
    };
    push_to64(
        (u32::from(current[0]) << 16) | (u32::from(current[6]) << 8) | u32::from(current[12]),
        4,
    );
    push_to64(
        (u32::from(current[1]) << 16) | (u32::from(current[7]) << 8) | u32::from(current[13]),
        4,
    );
    push_to64(
        (u32::from(current[2]) << 16) | (u32::from(current[8]) << 8) | u32::from(current[14]),
        4,
    );
    push_to64(
        (u32::from(current[3]) << 16) | (u32::from(current[9]) << 8) | u32::from(current[15]),
        4,
    );
    push_to64(
        (u32::from(current[4]) << 16) | (u32::from(current[10]) << 8) | u32::from(current[5]),
        4,
    );
    push_to64(u32::from(current[11]), 2);
    out
}

#[derive(Clone)]
struct UserEntry {
    username: String,
    hash: PasswordHash,
}

#[derive(Clone)]
pub struct CompiledBasicAuth {
    users: Arc<Vec<UserEntry>>,
    www_authenticate: HeaderValue,
    remove_header: bool,
    header_field: Option<HeaderName>,
}

impl std::fmt::Debug for CompiledBasicAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledBasicAuth")
            .field("user_count", &self.users.len())
            .field("remove_header", &self.remove_header)
            .field("header_field", &self.header_field)
            .finish()
    }
}

pub struct BasicAuthSuccess {
    pub username: String,
    pub remove_authorization: bool,
    pub header_field: Option<HeaderName>,
}

impl CompiledBasicAuth {
    pub fn compile(cfg: &TraefikBasicAuth, allow_users_file: bool) -> Result<Self, String> {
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
                    "basicAuth.usersFile is disallowed in remote @http config (only allowed in local @file)"
                        .to_string(),
                );
            }
            let bytes = read_bounded_regular_file(
                Path::new(uf),
                "basicAuth.usersFile",
                MAX_USERS_FILE_BYTES,
            )?;
            let text = String::from_utf8(bytes)
                .map_err(|_| format!("basicAuth.usersFile '{uf}' is not valid UTF-8"))?;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                raw_entries.push(trimmed.to_string());
            }
        }

        if raw_entries.is_empty() {
            return Err("basicAuth requires at least one user entry".to_string());
        }

        let mut users = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            let (user, hash_raw) = entry
                .split_once(':')
                .ok_or_else(|| "malformed basicAuth user entry (missing ':')".to_string())?;
            if user.is_empty() {
                return Err("basicAuth username must not be empty".to_string());
            }
            if user.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("basicAuth username contains control characters".to_string());
            }
            let hash = PasswordHash::parse(hash_raw)?;
            users.push(UserEntry {
                username: user.to_string(),
                hash,
            });
        }

        let realm_raw = cfg
            .realm
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("traefik");
        let escaped_realm = escape_quoted_header_param(realm_raw)?;
        let www_authenticate = HeaderValue::from_str(&format!("Basic realm=\"{escaped_realm}\""))
            .map_err(|e| format!("invalid basicAuth realm header: {e}"))?;

        let header_field = match cfg
            .header_field
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hf) => Some(parse_safe_header_name(hf, "basicAuth.headerField")?),
            None => None,
        };

        Ok(Self {
            users: Arc::new(users),
            www_authenticate,
            remove_header: cfg.remove_header.unwrap_or(false),
            header_field,
        })
    }

    #[inline]
    pub fn header_field(&self) -> Option<&HeaderName> {
        self.header_field.as_ref()
    }

    #[inline]
    pub fn www_authenticate(&self) -> &HeaderValue {
        &self.www_authenticate
    }

    /// Authenticate request headers asynchronously, offloading expensive bcrypt hashes to
    /// Tokio's blocking pool so reactor worker threads are never stalled.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Option<BasicAuthSuccess> {
        // Fail closed on duplicate Authorization headers.
        let mut auth_iter = headers.get_all(AUTHORIZATION).iter();
        let raw_hdr = auth_iter.next()?.to_str().ok()?;
        if auth_iter.next().is_some() {
            return None;
        }
        let encoded = raw_hdr
            .trim()
            .strip_prefix("Basic ")
            .or_else(|| {
                let t = raw_hdr.trim();
                if t.len() >= 6 && t[..6].eq_ignore_ascii_case("basic ") {
                    Some(&t[6..])
                } else {
                    None
                }
            })?
            .trim();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
        let sep = decoded.iter().position(|&b| b == b':')?;
        let user_bytes = &decoded[..sep];
        let pass_bytes = &decoded[sep + 1..];

        // Find matching user entry using constant-time username comparison.
        let matched_idx = self
            .users
            .iter()
            .position(|u| constant_time_eq(u.username.as_bytes(), user_bytes))?;

        let verified = if self.users[matched_idx].hash.is_expensive() {
            let users = Arc::clone(&self.users);
            let pw = pass_bytes.to_vec();
            tokio::task::spawn_blocking(move || users[matched_idx].hash.verify(&pw))
                .await
                .unwrap_or(false)
        } else {
            self.users[matched_idx].hash.verify(pass_bytes)
        };

        if verified {
            Some(BasicAuthSuccess {
                username: self.users[matched_idx].username.clone(),
                remove_authorization: self.remove_header,
                header_field: self.header_field.clone(),
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verifies_sha1_sha256_apr1_and_bcrypt_hashes() {
        let sha1_b64 = base64::engine::general_purpose::STANDARD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, b"s3cr3t")
                .as_ref(),
        );
        let sha256_b64 = base64::engine::general_purpose::STANDARD
            .encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"sha256pass").as_ref());
        // OpenSSL reference apr1 vectors verified above:
        // openssl passwd -apr1 -salt "abcd1234" "secret123" -> $apr1$abcd1234$G6QdTfBRDUh1G/ll/vAGn0
        // Official OpenBSD bcrypt vector for "abc":
        let cfg = TraefikBasicAuth {
            users: vec![
                format!("alice:{{SHA}}{sha1_b64}"),
                format!("bob:{{SHA256}}{sha256_b64}"),
                "carol:$apr1$abcd1234$G6QdTfBRDUh1G/ll/vAGn0".to_string(),
                "dave:$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i".to_string(),
                "eve:$2y$06$.rCVZVOThsIa97pEDOxvGuRRgzG64bvtJ0938xuqzv18d3ZpQhstC".to_string(),
            ],
            users_file: None,
            realm: Some("Protected".to_string()),
            remove_header: Some(true),
            header_field: Some("X-WebAuth-User".to_string()),
        };
        let mw = CompiledBasicAuth::compile(&cfg, false).unwrap();
        assert_eq!(mw.www_authenticate(), "Basic realm=\"Protected\"");

        let make_hdr = |cred: &str| {
            let mut h = HeaderMap::new();
            let b64 = base64::engine::general_purpose::STANDARD.encode(cred.as_bytes());
            h.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Basic {b64}")).unwrap(),
            );
            h
        };

        assert_eq!(
            mw.authenticate(&make_hdr("alice:s3cr3t"))
                .await
                .unwrap()
                .username,
            "alice"
        );
        assert!(mw.authenticate(&make_hdr("alice:wrong")).await.is_none());
        assert_eq!(
            mw.authenticate(&make_hdr("bob:sha256pass"))
                .await
                .unwrap()
                .username,
            "bob"
        );
        assert_eq!(
            mw.authenticate(&make_hdr("carol:secret123"))
                .await
                .unwrap()
                .username,
            "carol"
        );
        assert!(mw
            .authenticate(&make_hdr("carol:secret124"))
            .await
            .is_none());
        assert_eq!(
            mw.authenticate(&make_hdr("dave:abc"))
                .await
                .unwrap()
                .username,
            "dave"
        );
        assert_eq!(
            mw.authenticate(&make_hdr("eve:abcdefghijklmnopqrstuvwxyz"))
                .await
                .unwrap()
                .username,
            "eve"
        );
        assert!(mw.authenticate(&make_hdr("dave:abcd")).await.is_none());
    }

    #[test]
    fn rejects_remote_users_file_and_malformed_hashes() {
        let remote_cfg = TraefikBasicAuth {
            users: vec![],
            users_file: Some("/etc/passwd".into()),
            ..Default::default()
        };
        assert!(CompiledBasicAuth::compile(&remote_cfg, false).is_err());

        let bad_hash = TraefikBasicAuth {
            users: vec!["alice:plaintext".into()],
            ..Default::default()
        };
        assert!(CompiledBasicAuth::compile(&bad_hash, false).is_err());
    }
}
