//! Constant-time ECDSA P-256 (NIST secp256r1) key generation and ES256 JWS signing backed by
//! `aws-lc-rs`, RFC 7638 JWK thumbprints, and RFC 2986 PKCS#10 CSR DER generation for ACME v2
//! (RFC 8555).

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use base64::Engine as _;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::PrivateKeyDer;
use sha2::{Digest, Sha256};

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
// 2.5.29.17 (subjectAltName)
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11];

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
        assert!(reloaded
            .build_csr_der(&["bad domain\n".into()])
            .is_err());
    }
}
