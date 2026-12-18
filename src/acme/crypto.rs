//! Constant-time ECDSA P-256 (NIST secp256r1) key generation and ES256 JWS signing backed by
//! `aws-lc-rs`, RFC 7638 JWK thumbprints, RFC 2986 PKCS#10 CSR DER generation, RFC 8737
//! TLS-ALPN-01 validation certificates, and RFC 8555 §7.3.4 EAB HS256 JWS signing.

use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use base64::Engine as _;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

struct ZeroizeBuf(Vec<u8>);

impl Drop for ZeroizeBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

// ---------------------------------------------------------------------------
// ASN.1 DER helpers for CSR & ECDSA DER -> P1363 conversion
// ---------------------------------------------------------------------------

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated ASN.1 DER element".to_string());
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, hdr_len) = if first_len < 0x80 {
        (first_len as usize, 2usize)
    } else {
        let num_bytes = (first_len & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err("invalid ASN.1 DER length".to_string());
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };
    if input.len() < hdr_len.saturating_add(len) {
        return Err("ASN.1 DER value exceeds buffer".to_string());
    }
    Ok((tag, &input[hdr_len..hdr_len + len], &input[hdr_len + len..]))
}

// OIDs (already TLV-encoded with tag 0x06):
// 1.2.840.10045.2.1 (id-ecPublicKey)
const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
// 1.2.840.10045.3.1.7 (prime256v1 / secp256r1)
const OID_PRIME256V1: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
// 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
// 1.2.840.113549.1.9.14 (extensionRequest)
const OID_EXTENSION_REQUEST: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E,
];
// 2.5.4.3 (id-at-commonName)
const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
// 2.5.29.17 (subjectAltName)
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11];
// 1.3.6.1.5.5.7.1.31 (id-pe-acmeIdentifier, RFC 8737 §3)
const OID_ACME_IDENTIFIER: &[u8] = &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1F];

/// Convert Unix epoch seconds to UTC `(year, month, day, hour, minute, second)` using Howard
/// Hinnant's civil-from-days algorithm (zero external date/time dependencies).
pub(crate) fn unix_to_utc_ymdhms(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day, hour, minute, second)
}

fn der_asn1_time(unix_secs: u64) -> Vec<u8> {
    let (year, month, day, hour, minute, second) = unix_to_utc_ymdhms(unix_secs);
    if (1950..=2049).contains(&year) {
        let yy = (year % 100) as u32;
        let s = format!("{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(0x17, s.as_bytes()) // UTCTime
    } else {
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(0x18, s.as_bytes()) // GeneralizedTime
    }
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = BASE64_STD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn read_der_ecdsa_int(slice: &[u8]) -> Result<([u8; 32], &[u8]), String> {
    let (t, mut val, rem) = read_der_tlv(slice)?;
    if t != 0x02 || val.is_empty() {
        return Err("expected ASN.1 INTEGER in ECDSA signature".to_string());
    }
    while val.len() > 32 && val[0] == 0x00 {
        val = &val[1..];
    }
    if val.len() > 32 {
        return Err("ECDSA integer exceeds 32 bytes".to_string());
    }
    let mut out = [0u8; 32];
    out[32 - val.len()..].copy_from_slice(val);
    Ok((out, rem))
}

fn der_ecdsa_to_p1363(der: &[u8]) -> Result<[u8; 64], String> {
    let (tag, body, rest) = read_der_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("invalid DER ECDSA signature".to_string());
    }
    let (r, rem) = read_der_ecdsa_int(body)?;
    let (s, tail) = read_der_ecdsa_int(rem)?;
    if !tail.is_empty() {
        return Err("trailing bytes in DER ECDSA signature".to_string());
    }
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r);
    out[32..].copy_from_slice(&s);
    Ok(out)
}

fn validate_csr_dns_name(domain: &str) -> Result<(), String> {
    let d = domain.strip_prefix("*.").unwrap_or(domain);
    if d.is_empty() || d.len() > 253 {
        return Err(format!("invalid CSR DNS domain '{domain}'"));
    }
    for label in d.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid CSR DNS domain '{domain}'"));
        }
    }
    Ok(())
}

/// Constant-time ECDSA P-256 keypair backed by `aws-lc-rs` for ACME accounts and leaf CSRs.
pub struct P256Key {
    pkcs8_der: ZeroizeBuf,
    pub_x: [u8; 32],
    pub_y: [u8; 32],
    key_pair: EcdsaKeyPair,
}

impl P256Key {
    /// Generate a fresh cryptographically random P-256 keypair using `aws-lc-rs`.
    pub fn generate() -> Result<Self, String> {
        crate::tls::ensure_crypto_provider();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "aws-lc-rs P-256 key generation failed".to_string())?;
        Self::from_pkcs8_der(pkcs8.as_ref().to_vec())
    }

    /// Load an existing PKCS#8 PEM-encoded P-256 private key from disk.
    pub fn from_pkcs8_pem(pem: &[u8]) -> Result<Self, String> {
        crate::tls::ensure_crypto_provider();
        let priv_key = PrivateKeyDer::from_pem_slice(pem)
            .map_err(|e| format!("failed to parse P-256 private key PEM: {e}"))?;
        let der = match priv_key {
            PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
            _ => return Err("expected PKCS#8 private key PEM".to_string()),
        };
        Self::from_pkcs8_der(der)
    }

    fn from_pkcs8_der(pkcs8_der_raw: Vec<u8>) -> Result<Self, String> {
        // Wrap immediately in `ZeroizeBuf` so error paths never leave key material unzeroized.
        let pkcs8_der = ZeroizeBuf(pkcs8_der_raw);
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der.0)
            .map_err(|_| "failed to parse P-256 PKCS#8 private key with aws-lc-rs".to_string())?;
        let pub_bytes = key_pair.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            return Err("unexpected P-256 uncompressed public key length".to_string());
        }
        let mut pub_x = [0u8; 32];
        let mut pub_y = [0u8; 32];
        pub_x.copy_from_slice(&pub_bytes[1..33]);
        pub_y.copy_from_slice(&pub_bytes[33..65]);
        Ok(Self {
            pkcs8_der,
            pub_x,
            pub_y,
            key_pair,
        })
    }

    pub fn to_pkcs8_pem(&self) -> String {
        encode_pem("PRIVATE KEY", &self.pkcs8_der.0)
    }

    /// Sign arbitrary bytes producing ASN.1 DER ECDSA-with-SHA256 signature.
    pub fn sign_der(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let rng = SystemRandom::new();
        let sig = self
            .key_pair
            .sign(&rng, message)
            .map_err(|_| "ECDSA P-256 signing failed".to_string())?;
        Ok(sig.as_ref().to_vec())
    }

    /// Sign arbitrary bytes producing 64-byte IEEE P1363 `r || s` signature for ES256 JWS.
    pub fn sign_es256(&self, message: &[u8]) -> Result<[u8; 64], String> {
        let der = self.sign_der(message)?;
        der_ecdsa_to_p1363(&der)
    }

    /// Canonical RFC 7638 JWK JSON object (exact lexicographical key ordering).
    pub fn jwk_json(&self) -> serde_json::Value {
        serde_json::json!({
            "crv": "P-256",
            "kty": "EC",
            "x": BASE64_URL.encode(self.pub_x),
            "y": BASE64_URL.encode(self.pub_y),
        })
    }

    /// RFC 7638 SHA-256 JWK thumbprint encoded with base64url (no padding).
    pub fn jwk_thumbprint(&self) -> String {
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            BASE64_URL.encode(self.pub_x),
            BASE64_URL.encode(self.pub_y)
        );
        let digest = Sha256::digest(canonical.as_bytes());
        BASE64_URL.encode(digest)
    }

    /// Build a signed RFC 2986 PKCS#10 DER Certificate Signing Request (CSR) for `domains`.
    ///
    /// Uses an empty Subject DN (recommended by RFC 8555 & CA/B Forum BRs) with all DNS names
    /// carried in SubjectAltName (`2.5.29.17`) so domains > 64 bytes never hit RFC 5280
    /// `ub-common-name` rejections from Let's Encrypt.
    pub fn build_csr_der(&self, domains: &[String]) -> Result<Vec<u8>, String> {
        if domains.is_empty() {
            return Err("CSR requires at least one DNS domain".to_string());
        }
        for d in domains {
            validate_csr_dns_name(d)?;
        }

        // Empty Subject DN (all hostnames are encoded in SubjectAltName)
        let subject = der_sequence(&[]);

        let mut pub_uncompressed = [0u8; 65];
        pub_uncompressed[0] = 0x04;
        pub_uncompressed[1..33].copy_from_slice(&self.pub_x);
        pub_uncompressed[33..65].copy_from_slice(&self.pub_y);
        let spki = der_sequence(&[
            der_sequence(&[OID_EC_PUBLIC_KEY.to_vec(), OID_PRIME256V1.to_vec()]),
            der_bit_string(&pub_uncompressed),
        ]);

        let san_entries: Vec<Vec<u8>> = domains
            .iter()
            .map(|d| der_tlv(0x82, d.as_bytes()))
            .collect();
        let san_value = der_sequence(&san_entries);
        let san_ext = der_sequence(&[OID_SUBJECT_ALT_NAME.to_vec(), der_octet_string(&san_value)]);
        let extensions = der_sequence(&[san_ext]);
        let ext_req_attr = der_sequence(&[OID_EXTENSION_REQUEST.to_vec(), der_set(&[extensions])]);
        let attributes = der_tlv(0xA0, &ext_req_attr);

        let cri = der_sequence(&[vec![0x02, 0x01, 0x00], subject, spki, attributes]);

        let sig_der = self.sign_der(&cri)?;
        let sig_alg = der_sequence(&[OID_ECDSA_WITH_SHA256.to_vec()]);
        Ok(der_sequence(&[cri, sig_alg, der_bit_string(&sig_der)]))
    }

    pub(crate) fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der.0
    }
}

/// Generate a pure-Rust RFC 8737 self-signed X.509v3 TLS-ALPN-01 validation certificate DER
/// and matching `CertifiedKey` for `domain` and ACME `key_authorization`.
///
/// The certificate contains:
/// - SubjectAltName (`dNSName`) set to `domain` (wildcards are rejected per RFC 8737 §3)
/// - Critical `id-pe-acmeIdentifier` (`OID 1.3.6.1.5.5.7.1.31`) extension containing an ASN.1
///   OCTET STRING of the 32-byte SHA-256 digest of `key_authorization`
/// - Fresh ECDSA P-256 keypair signed with `ecdsa-with-SHA256` via `aws-lc-rs`.
pub fn generate_tls_alpn01_cert_der(
    domain: &str,
    key_authorization: &str,
) -> Result<(Vec<u8>, Arc<CertifiedKey>), String> {
    let norm_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm_domain.starts_with("*.") {
        return Err(format!(
            "TLS-ALPN-01 does not support wildcard domain '{domain}' (RFC 8737 §3)"
        ));
    }
    validate_csr_dns_name(&norm_domain)?;

    let key = P256Key::generate()?;
    let rng = SystemRandom::new();
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|_| "OS CSPRNG failed generating TLS-ALPN-01 serial number".to_string())?;
    // Ensure positive minimal DER INTEGER (MSB clear, non-zero leading byte).
    serial[0] &= 0x7F;
    if serial[0] == 0 {
        serial[0] = 0x01;
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let not_before = now.saturating_sub(3600);
    let not_after = now.saturating_add(86_400);

    let version = der_tlv(0xA0, &[0x02, 0x01, 0x02]); // v3 (INTEGER 2)
    let serial_der = der_tlv(0x02, &serial);
    let sig_alg = der_sequence(&[OID_ECDSA_WITH_SHA256.to_vec()]);
    let cn_rdn = der_set(&[der_sequence(&[
        OID_COMMON_NAME.to_vec(),
        der_tlv(0x0C, b"axle-acme-tls-alpn-01"),
    ])]);
    let dn = der_sequence(&[cn_rdn]);
    let validity = der_sequence(&[der_asn1_time(not_before), der_asn1_time(not_after)]);

    let mut pub_uncompressed = [0u8; 65];
    pub_uncompressed[0] = 0x04;
    pub_uncompressed[1..33].copy_from_slice(&key.pub_x);
    pub_uncompressed[33..65].copy_from_slice(&key.pub_y);
    let spki = der_sequence(&[
        der_sequence(&[OID_EC_PUBLIC_KEY.to_vec(), OID_PRIME256V1.to_vec()]),
        der_bit_string(&pub_uncompressed),
    ]);

    // Extension 1: SubjectAltName (non-critical) with single dNSName
    let san_value = der_sequence(&[der_tlv(0x82, norm_domain.as_bytes())]);
    let san_ext = der_sequence(&[OID_SUBJECT_ALT_NAME.to_vec(), der_octet_string(&san_value)]);

    // Extension 2: id-pe-acmeIdentifier (CRITICAL) containing OCTET STRING(SHA-256(key_auth))
    let key_auth_digest = Sha256::digest(key_authorization.as_bytes());
    let acme_id_inner = der_octet_string(&key_auth_digest);
    let acme_ext = der_sequence(&[
        OID_ACME_IDENTIFIER.to_vec(),
        vec![0x01, 0x01, 0xFF], // BOOLEAN TRUE (critical)
        der_octet_string(&acme_id_inner),
    ]);

    let extensions = der_tlv(0xA3, &der_sequence(&[san_ext, acme_ext]));
    let tbs = der_sequence(&[
        version,
        serial_der,
        sig_alg.clone(),
        dn.clone(),
        validity,
        dn,
        spki,
        extensions,
    ]);

    let sig_der = key.sign_der(&tbs)?;
    let cert_der = der_sequence(&[tbs, sig_alg, der_bit_string(&sig_der)]);

    let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.pkcs8_der().to_vec()));
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&priv_key)
        .map_err(|e| format!("failed to load TLS-ALPN-01 P-256 signing key: {e}"))?;
    // Note: Do NOT call `CertifiedKey::keys_match()` here — `rustls` validates keys via
    // `webpki::EndEntityCert::try_from`, which intentionally rejects the critical RFC 8737
    // `id-pe-acmeIdentifier` extension (so normal TLS clients never trust a challenge cert).
    let ck = CertifiedKey::new(vec![CertificateDer::from(cert_der.clone())], signing_key);
    Ok((cert_der, Arc::new(ck)))
}

/// Generate a pure-Rust RFC 8737 TLS-ALPN-01 validation [`CertifiedKey`].
pub fn generate_tls_alpn01_cert(
    domain: &str,
    key_authorization: &str,
) -> Result<Arc<CertifiedKey>, String> {
    generate_tls_alpn01_cert_der(domain, key_authorization).map(|(_, ck)| ck)
}

/// ACME External Account Binding (EAB — RFC 8555 §7.3.4) credentials.
///
/// The HMAC key is redacted in `Debug` output and zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct AcmeEabConfig {
    pub kid: String,
    hmac_key: Vec<u8>,
}

impl AcmeEabConfig {
    /// Parse an EAB key identifier (`kid`) and base64url-encoded HMAC key (with or without `=` padding).
    pub fn from_base64url(kid: String, hmac_b64url: &str) -> Result<Self, String> {
        let kid = kid.trim().to_string();
        if kid.is_empty() {
            return Err("ACME EAB kid must not be empty".to_string());
        }
        let raw = hmac_b64url.trim();
        if raw.is_empty() {
            return Err("ACME EAB HMAC key must not be empty".to_string());
        }
        if raw.contains('+') || raw.contains('/') {
            return Err(
                "ACME EAB HMAC key must be base64url encoded (found '+' or '/')".to_string(),
            );
        }
        let unpadded = raw.trim_end_matches('=');
        let hmac_key = BASE64_URL
            .decode(unpadded)
            .map_err(|e| format!("invalid base64url ACME EAB HMAC key: {e}"))?;
        if hmac_key.is_empty() {
            return Err("ACME EAB HMAC key decoded to empty bytes".to_string());
        }
        Ok(Self { kid, hmac_key })
    }

    pub fn hmac_key_bytes(&self) -> &[u8] {
        &self.hmac_key
    }
}

impl std::fmt::Debug for AcmeEabConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeEabConfig")
            .field("kid", &self.kid)
            .field("hmac_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for AcmeEabConfig {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.hmac_key);
    }
}

/// Build an RFC 8555 §7.3.4 `externalAccountBinding` JWS (HS256) binding `account_jwk` to `eab`.
pub fn build_eab_jws(
    eab: &AcmeEabConfig,
    new_account_url: &str,
    account_jwk: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let protected_json = serde_json::json!({
        "alg": "HS256",
        "kid": eab.kid,
        "url": new_account_url,
    });
    let protected_b64 = BASE64_URL.encode(
        serde_json::to_vec(&protected_json)
            .map_err(|e| format!("failed to serialize EAB protected header: {e}"))?,
    );
    let payload_b64 = BASE64_URL.encode(
        serde_json::to_vec(account_jwk)
            .map_err(|e| format!("failed to serialize EAB account JWK: {e}"))?,
    );
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, &eab.hmac_key);
    let tag = hmac::sign(&key, signing_input.as_bytes());
    let sig_b64 = BASE64_URL.encode(tag.as_ref());

    Ok(serde_json::json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_key_roundtrips_minimal_and_full_pkcs8_and_long_domain_csr() {
        let key = P256Key::generate().expect("keygen");
        let pem = key.to_pkcs8_pem();
        let reloaded = P256Key::from_pkcs8_pem(pem.as_bytes()).expect("reload pem");
        assert_eq!(key.jwk_thumbprint(), reloaded.jwk_thumbprint());

        // Minimal PKCS#8 P-256 DER without optional [1] publicKey (scalar d = 2 -> known NIST 2*G)
        let mut d2 = [0u8; 32];
        d2[31] = 2;
        let ec_min = der_sequence(&[vec![0x02, 0x01, 0x01], der_octet_string(&d2)]);
        let alg = der_sequence(&[OID_EC_PUBLIC_KEY.to_vec(), OID_PRIME256V1.to_vec()]);
        let pkcs8_min = der_sequence(&[vec![0x02, 0x01, 0x00], alg, der_octet_string(&ec_min)]);
        let loaded_min = P256Key::from_pkcs8_der(pkcs8_min).expect("minimal pkcs8");
        let expected_x2: [u8; 32] = [
            0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E, 0x8A, 0x52, 0x38, 0x03, 0x04, 0xB5,
            0x1A, 0xC3, 0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35, 0xA6, 0x0B, 0x48, 0xFC,
            0x47, 0x66, 0x99, 0x78,
        ];
        let expected_y2: [u8; 32] = [
            0x07, 0x77, 0x55, 0x10, 0xDB, 0x8E, 0xD0, 0x40, 0x29, 0x3D, 0x9A, 0xC6, 0x9F, 0x74,
            0x30, 0xDB, 0xBA, 0x7D, 0xAD, 0xE6, 0x3C, 0xE9, 0x82, 0x29, 0x9E, 0x04, 0xB7, 0x9D,
            0x22, 0x78, 0x73, 0xD1,
        ];
        assert_eq!(loaded_min.pub_x, expected_x2);
        assert_eq!(loaded_min.pub_y, expected_y2);

        let sig = reloaded.sign_es256(b"hello acme").expect("es256 sign");
        assert_eq!(sig.len(), 64);

        // Domain > 64 bytes succeeds in CSR (empty Subject CN, SAN only)
        let long_domain = format!("{}.sub.example.com", "a".repeat(55));
        assert!(long_domain.len() > 64);
        let csr = reloaded
            .build_csr_der(&[long_domain, "*.example.com".into()])
            .expect("csr");
        assert_eq!(csr[0], 0x30);

        // Invalid CSR DNS name rejected
        assert!(reloaded.build_csr_der(&["bad domain\n".into()]).is_err());
    }

    #[test]
    fn generates_valid_rfc8737_tls_alpn01_cert_with_critical_acme_identifier() {
        use x509_cert::der::oid::ObjectIdentifier;
        use x509_cert::der::Decode;
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::ext::pkix::SubjectAltName;

        let key_auth = "token1234567890abcdef.thumbprintXYZ";
        let (cert_der, ck) =
            generate_tls_alpn01_cert_der("APP.Example.COM.", key_auth).expect("alpn cert");
        assert_eq!(ck.cert.len(), 1);
        assert_eq!(ck.cert[0].as_ref(), cert_der.as_slice());
        // RFC 8737: webpki/normal TLS verifiers MUST reject the critical id-pe-acmeIdentifier extension
        assert!(ck.keys_match().is_err());

        let parsed = x509_cert::Certificate::from_der(&cert_der).expect("valid x509 DER");
        // Verify SAN contains lowercase dNSName without trailing dot
        let (_, san) = parsed
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .expect("san ext")
            .expect("san present");
        let dns_names: Vec<String> = san
            .0
            .iter()
            .filter_map(|gn| match gn {
                GeneralName::DnsName(d) => Some(d.as_str().to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(dns_names, vec!["app.example.com".to_string()]);

        // Verify id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31) is present, critical, and matches SHA-256
        let acme_oid = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.31");
        let exts = parsed
            .tbs_certificate()
            .extensions()
            .expect("extensions present");
        let acme_ext = exts
            .iter()
            .find(|e| e.extn_id == acme_oid)
            .expect("id-pe-acmeIdentifier extension present");
        assert!(
            acme_ext.critical,
            "id-pe-acmeIdentifier extension MUST be critical per RFC 8737"
        );
        let expected_digest = Sha256::digest(key_auth.as_bytes());
        let expected_inner = der_octet_string(&expected_digest);
        assert_eq!(acme_ext.extn_value.as_bytes(), expected_inner.as_slice());

        // Wildcard rejected for TLS-ALPN-01
        assert!(generate_tls_alpn01_cert_der("*.example.com", key_auth).is_err());
    }

    #[test]
    fn builds_and_verifies_rfc8555_eab_hs256_jws() {
        let raw_hmac = b"super-secret-eab-hmac-key-32byte";
        let hmac_b64 = BASE64_URL.encode(raw_hmac);
        let eab =
            AcmeEabConfig::from_base64url("eab-kid-123".to_string(), &hmac_b64).expect("valid eab");
        assert!(!format!("{eab:?}").contains("super-secret"));
        assert!(format!("{eab:?}").contains("[REDACTED]"));

        // Invalid base64url rejected
        assert!(AcmeEabConfig::from_base64url("k".into(), "bad+slash/").is_err());
        assert!(AcmeEabConfig::from_base64url("".into(), &hmac_b64).is_err());

        let acct_key = P256Key::generate().unwrap();
        let jwk = acct_key.jwk_json();
        let url = "https://acme.example.com/new-account";
        let jws = build_eab_jws(&eab, url, &jwk).expect("eab jws");

        let protected_b64 = jws["protected"].as_str().unwrap();
        let payload_b64 = jws["payload"].as_str().unwrap();
        let sig_b64 = jws["signature"].as_str().unwrap();

        let protected: serde_json::Value =
            serde_json::from_slice(&BASE64_URL.decode(protected_b64).unwrap()).unwrap();
        assert_eq!(protected["alg"], "HS256");
        assert_eq!(protected["kid"], "eab-kid-123");
        assert_eq!(protected["url"], url);
        assert!(protected.get("nonce").is_none());

        let payload: serde_json::Value =
            serde_json::from_slice(&BASE64_URL.decode(payload_b64).unwrap()).unwrap();
        assert_eq!(payload, jwk);

        let verify_key = hmac::Key::new(hmac::HMAC_SHA256, raw_hmac);
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig_bytes = BASE64_URL.decode(sig_b64).unwrap();
        hmac::verify(&verify_key, signing_input.as_bytes(), &sig_bytes)
            .expect("HMAC-SHA256 signature must verify");
    }

    #[test]
    fn utc_ymdhms_matches_known_dates() {
        assert_eq!(unix_to_utc_ymdhms(0), (1970, 1, 1, 0, 0, 0));
        // 2024-02-29T23:59:59Z (leap day)
        assert_eq!(unix_to_utc_ymdhms(1_709_251_199), (2024, 2, 29, 23, 59, 59));
        // 2015-08-30T12:36:00Z (AWS SigV4 test vector timestamp)
        assert_eq!(unix_to_utc_ymdhms(1_440_938_160), (2015, 8, 30, 12, 36, 0));
    }
}
