//! Zero-dependency pure-Rust ECDSA P-256 (NIST secp256r1) key generation, ES256 JWS signing
//! (delegated to `rustls`'s bundled `ring` ECDSA signer), RFC 7638 JWK thumbprints, and
//! RFC 2986 PKCS#10 CSR DER generation for ACME v2 (RFC 8555).

use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use base64::Engine as _;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::SignatureScheme;
use sha2::{Digest, Sha256};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// NIST P-256 (secp256r1) 256-bit prime field arithmetic & scalar multiplication
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct U256([u64; 4]);

const P256_P: U256 = U256([
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
]);

const P256_N: U256 = U256([
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
]);

const P256_GX: U256 = U256([
    0xF4A1_3945_D898_C296,
    0x7703_7D81_2DEB_33A0,
    0xF8BC_E6E5_63A4_40F2,
    0x6B17_D1F2_E12C_4247,
]);

const P256_GY: U256 = U256([
    0xCBB6_4068_37BF_51F5,
    0x2BCE_3357_6B31_5ECE,
    0x8EE7_EB4A_7C0F_9E16,
    0x4FE3_42E2_FE1A_7F9B,
]);

const P256_P_MINUS_2: U256 = U256([
    0xFFFF_FFFF_FFFF_FFFD,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
]);

const ZERO: U256 = U256([0, 0, 0, 0]);
const ONE: U256 = U256([1, 0, 0, 0]);

impl U256 {
    fn from_be_bytes(b: &[u8; 32]) -> Self {
        Self([
            u64::from_be_bytes(b[24..32].try_into().unwrap()),
            u64::from_be_bytes(b[16..24].try_into().unwrap()),
            u64::from_be_bytes(b[8..16].try_into().unwrap()),
            u64::from_be_bytes(b[0..8].try_into().unwrap()),
        ])
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn cmp_val(self, other: Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn bit(self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }
}

fn add_raw(a: U256, b: U256) -> (U256, u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = (a.0[i] as u128) + (b.0[i] as u128) + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    (U256(out), carry as u64)
}

fn sub_raw(a: U256, b: U256) -> (U256, u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let d = (a.0[i] as i128) - (b.0[i] as i128) - borrow;
        if d < 0 {
            out[i] = (d + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = d as u64;
            borrow = 0;
        }
    }
    (U256(out), borrow as u64)
}

fn fp_add(a: U256, b: U256) -> U256 {
    let (s, c) = add_raw(a, b);
    if c != 0 || s.cmp_val(P256_P) != std::cmp::Ordering::Less {
        sub_raw(s, P256_P).0
    } else {
        s
    }
}

fn fp_sub(a: U256, b: U256) -> U256 {
    let (d, borrow) = sub_raw(a, b);
    if borrow != 0 {
        add_raw(d, P256_P).0
    } else {
        d
    }
}

fn fp_double(a: U256) -> U256 {
    fp_add(a, a)
}

fn fp_mul(a: U256, b: U256) -> U256 {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = (a.0[i] as u128) * (b.0[j] as u128) + (prod[i + j] as u128) + carry;
            prod[i + j] = v as u64;
            carry = v >> 64;
        }
        prod[i + 4] = carry as u64;
    }

    let mut c = [0i64; 16];
    for i in 0..8 {
        c[2 * i] = (prod[i] & 0xFFFF_FFFF) as i64;
        c[2 * i + 1] = (prod[i] >> 32) as i64;
    }

    let mut w = [0i128; 8];
    for i in 0..8 {
        w[i] = c[i] as i128;
    }
    w[3] += 2 * c[11] as i128;
    w[4] += 2 * c[12] as i128;
    w[5] += 2 * c[13] as i128;
    w[6] += 2 * c[14] as i128;
    w[7] += 2 * c[15] as i128;

    w[3] += 2 * c[12] as i128;
    w[4] += 2 * c[13] as i128;
    w[5] += 2 * c[14] as i128;
    w[6] += 2 * c[15] as i128;

    w[0] += c[8] as i128;
    w[1] += c[9] as i128;
    w[2] += c[10] as i128;
    w[6] += c[14] as i128;
    w[7] += c[15] as i128;

    w[0] += c[9] as i128;
    w[1] += c[10] as i128;
    w[2] += c[11] as i128;
    w[3] += c[13] as i128;
    w[4] += c[14] as i128;
    w[5] += c[15] as i128;
    w[6] += c[13] as i128;
    w[7] += c[8] as i128;

    w[0] -= c[11] as i128;
    w[1] -= c[12] as i128;
    w[2] -= c[13] as i128;
    w[6] -= c[8] as i128;
    w[7] -= c[10] as i128;

    w[0] -= c[12] as i128;
    w[1] -= c[13] as i128;
    w[2] -= c[14] as i128;
    w[3] -= c[15] as i128;
    w[6] -= c[9] as i128;
    w[7] -= c[11] as i128;

    w[0] -= c[13] as i128;
    w[1] -= c[14] as i128;
    w[2] -= c[15] as i128;
    w[3] -= c[8] as i128;
    w[4] -= c[9] as i128;
    w[5] -= c[10] as i128;
    w[7] -= c[12] as i128;

    w[0] -= c[14] as i128;
    w[1] -= c[15] as i128;
    w[3] -= c[9] as i128;
    w[4] -= c[10] as i128;
    w[5] -= c[11] as i128;
    w[7] -= c[13] as i128;

    let mut carry: i128 = 0;
    for limb in &mut w {
        let v = *limb + carry;
        *limb = v & 0xFFFF_FFFF;
        carry = v >> 32;
    }

    let mut res = U256([
        (w[0] as u64) | ((w[1] as u64) << 32),
        (w[2] as u64) | ((w[3] as u64) << 32),
        (w[4] as u64) | ((w[5] as u64) << 32),
        (w[6] as u64) | ((w[7] as u64) << 32),
    ]);

    while carry > 0 {
        let (subbed, borrow) = sub_raw(res, P256_P);
        res = subbed;
        carry -= borrow as i128;
    }
    while carry < 0 {
        let (added, c) = add_raw(res, P256_P);
        res = added;
        carry += c as i128;
    }
    while res.cmp_val(P256_P) != std::cmp::Ordering::Less {
        res = sub_raw(res, P256_P).0;
    }
    res
}

fn fp_sq(a: U256) -> U256 {
    fp_mul(a, a)
}

fn fp_inv(a: U256) -> U256 {
    let mut res = ONE;
    let mut base = a;
    for i in 0..256 {
        if P256_P_MINUS_2.bit(i) {
            res = fp_mul(res, base);
        }
        base = fp_sq(base);
    }
    res
}

#[derive(Clone, Copy)]
struct JacPoint {
    x: U256,
    y: U256,
    z: U256,
}

impl JacPoint {
    fn infinity() -> Self {
        Self {
            x: ZERO,
            y: ONE,
            z: ZERO,
        }
    }

    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    fn double(&self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::infinity();
        }
        let delta = fp_sq(self.z);
        let gamma = fp_sq(self.y);
        let beta = fp_mul(self.x, gamma);
        let alpha = {
            let x_minus_d = fp_sub(self.x, delta);
            let x_plus_d = fp_add(self.x, delta);
            let t = fp_mul(x_minus_d, x_plus_d);
            fp_add(fp_double(t), t)
        };
        let x3 = fp_sub(fp_sq(alpha), fp_double(fp_double(fp_double(beta))));
        let four_beta = fp_double(fp_double(beta));
        let eight_gamma_sq = fp_double(fp_double(fp_double(fp_sq(gamma))));
        let y3 = fp_sub(fp_mul(alpha, fp_sub(four_beta, x3)), eight_gamma_sq);
        let z3 = fp_sub(fp_sub(fp_sq(fp_add(self.y, self.z)), gamma), delta);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add_affine(&self, ax: U256, ay: U256) -> Self {
        if self.is_infinity() {
            return Self {
                x: ax,
                y: ay,
                z: ONE,
            };
        }
        let z1z1 = fp_sq(self.z);
        let u2 = fp_mul(ax, z1z1);
        let s2 = fp_mul(ay, fp_mul(self.z, z1z1));
        let h = fp_sub(u2, self.x);
        let hh = fp_sq(h);
        let r = fp_double(fp_sub(s2, self.y));
        if h.is_zero() {
            if r.is_zero() {
                return self.double();
            } else {
                return Self::infinity();
            }
        }
        let i = fp_double(fp_double(hh));
        let j = fp_mul(h, i);
        let v = fp_mul(self.x, i);
        let x3 = fp_sub(fp_sub(fp_sq(r), j), fp_double(v));
        let y3 = fp_sub(fp_mul(r, fp_sub(v, x3)), fp_double(fp_mul(self.y, j)));
        let z3 = fp_sub(fp_sub(fp_sq(fp_add(self.z, h)), z1z1), hh);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn to_affine(self) -> ([u8; 32], [u8; 32]) {
        let z_inv = fp_inv(self.z);
        let z_inv2 = fp_sq(z_inv);
        let z_inv3 = fp_mul(z_inv2, z_inv);
        let x = fp_mul(self.x, z_inv2);
        let y = fp_mul(self.y, z_inv3);
        (x.to_be_bytes(), y.to_be_bytes())
    }
}

/// Constant-iteration double-and-add (executes both branches identically to reduce timing variance).
fn p256_public_from_scalar(d: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let scalar = U256::from_be_bytes(d);
    let mut acc = JacPoint::infinity();
    for i in (0..256).rev() {
        let doubled = acc.double();
        let added = doubled.add_affine(P256_GX, P256_GY);
        let mask = 0u64.wrapping_sub(u64::from(scalar.bit(i)));
        let inv = !mask;
        acc = JacPoint {
            x: U256([
                (added.x.0[0] & mask) | (doubled.x.0[0] & inv),
                (added.x.0[1] & mask) | (doubled.x.0[1] & inv),
                (added.x.0[2] & mask) | (doubled.x.0[2] & inv),
                (added.x.0[3] & mask) | (doubled.x.0[3] & inv),
            ]),
            y: U256([
                (added.y.0[0] & mask) | (doubled.y.0[0] & inv),
                (added.y.0[1] & mask) | (doubled.y.0[1] & inv),
                (added.y.0[2] & mask) | (doubled.y.0[2] & inv),
                (added.y.0[3] & mask) | (doubled.y.0[3] & inv),
            ]),
            z: U256([
                (added.z.0[0] & mask) | (doubled.z.0[0] & inv),
                (added.z.0[1] & mask) | (doubled.z.0[1] & inv),
                (added.z.0[2] & mask) | (doubled.z.0[2] & inv),
                (added.z.0[3] & mask) | (doubled.z.0[3] & inv),
            ]),
        };
    }
    acc.to_affine()
}

fn fill_os_random(buf: &mut [u8]) -> Result<(), String> {
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(buf)
        .map_err(|_| "OS CSPRNG fill failed".to_string())
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// ASN.1 DER helpers & strict PKCS#8 P-256 parser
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

/// Parse one DER TLV `(tag, value_slice, rest_slice)`.
fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated ASN.1 DER TLV".to_string());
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
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "ASN.1 DER length overflow".to_string())?;
    if input.len() < end {
        return Err("ASN.1 DER value exceeds input buffer".to_string());
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_PRIME256V1: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_EXTENSION_REQUEST: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E,
]; // 1.2.840.113549.1.9.14
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11]; // 2.5.29.17

fn encode_pkcs8_p256_der(d: &[u8; 32], x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut pub_uncompressed = [0u8; 65];
    pub_uncompressed[0] = 0x04;
    pub_uncompressed[1..33].copy_from_slice(x);
    pub_uncompressed[33..65].copy_from_slice(y);

    let ec_priv_key = der_sequence(&[
        vec![0x02, 0x01, 0x01],
        der_octet_string(d),
        der_tlv(0xA1, &der_bit_string(&pub_uncompressed)),
    ]);

    let alg_id = der_sequence(&[OID_EC_PUBLIC_KEY.to_vec(), OID_PRIME256V1.to_vec()]);
    der_sequence(&[
        vec![0x02, 0x01, 0x00],
        alg_id,
        der_octet_string(&ec_priv_key),
    ])
}

/// Strictly parse an RFC 5958 PKCS#8 P-256 private key DER (supporting both minimal keys without
/// `[1] publicKey` and keys with embedded `[1] publicKey`), verify algorithm OIDs and scalar
/// range `1 <= d < n`, and verify any embedded public key matches `d * G`.
fn extract_p256_pub_from_pkcs8_der(pkcs8_der: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    let (tag, outer, rest) = read_der_tlv(pkcs8_der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("PKCS#8 DER must be a single SEQUENCE".to_string());
    }
    let (v_tag, v_val, cur) = read_der_tlv(outer)?;
    if v_tag != 0x02 || (v_val != [0x00] && v_val != [0x01]) {
        return Err("unsupported PKCS#8 version".to_string());
    }
    let (alg_tag, alg_body, cur) = read_der_tlv(cur)?;
    if alg_tag != 0x30 {
        return Err("missing PKCS#8 AlgorithmIdentifier".to_string());
    }
    // Verify ecPublicKey + prime256v1 OIDs
    let expected_alg_body_len = OID_EC_PUBLIC_KEY.len() + OID_PRIME256V1.len();
    if alg_body.len() != expected_alg_body_len
        || &alg_body[..OID_EC_PUBLIC_KEY.len()] != OID_EC_PUBLIC_KEY
        || &alg_body[OID_EC_PUBLIC_KEY.len()..] != OID_PRIME256V1
    {
        return Err("PKCS#8 key is not an ECDSA P-256 (prime256v1) key".to_string());
    }
    let (pk_tag, ec_der, _) = read_der_tlv(cur)?;
    if pk_tag != 0x04 {
        return Err("missing PKCS#8 privateKey OCTET STRING".to_string());
    }

    // Parse inner RFC 5915 ECPrivateKey SEQUENCE
    let (ec_tag, ec_body, ec_rest) = read_der_tlv(ec_der)?;
    if ec_tag != 0x30 || !ec_rest.is_empty() {
        return Err("invalid inner ECPrivateKey SEQUENCE".to_string());
    }
    let (ev_tag, ev_val, ec_cur) = read_der_tlv(ec_body)?;
    if ev_tag != 0x02 || ev_val != [0x01] {
        return Err("invalid ECPrivateKey version".to_string());
    }
    let (d_tag, d_val, mut ec_cur) = read_der_tlv(ec_cur)?;
    if d_tag != 0x04 || d_val.len() != 32 {
        return Err("ECPrivateKey scalar must be a 32-byte OCTET STRING".to_string());
    }
    let mut d: [u8; 32] = d_val.try_into().unwrap();
    let d_num = U256::from_be_bytes(&d);
    if d_num.is_zero() || d_num.cmp_val(P256_N) != std::cmp::Ordering::Less {
        zeroize_bytes(&mut d);
        return Err("ECPrivateKey scalar out of valid P-256 range [1, n-1]".to_string());
    }
    let (x, y) = p256_public_from_scalar(&d);
    zeroize_bytes(&mut d);

    // If optional `[1]` publicKey is present, verify it matches `d * G`.
    while !ec_cur.is_empty() {
        let (opt_tag, opt_val, next) = read_der_tlv(ec_cur)?;
        ec_cur = next;
        if opt_tag == 0xA1 {
            let (bs_tag, bs_val, _) = read_der_tlv(opt_val)?;
            if bs_tag != 0x03 || bs_val.len() != 66 || bs_val[0] != 0x00 || bs_val[1] != 0x04 {
                return Err("invalid embedded P-256 public key in PKCS#8".to_string());
            }
            if &bs_val[2..34] != x.as_slice() || &bs_val[34..66] != y.as_slice() {
                return Err("embedded P-256 public key does not match private scalar".to_string());
            }
        }
    }

    Ok((x, y))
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

/// Pure-Rust ECDSA P-256 keypair backed by `rustls`'s `ring` signer for ACME accounts and leaf CSRs.
pub struct P256Key {
    pkcs8_der: Vec<u8>,
    pub_x: [u8; 32],
    pub_y: [u8; 32],
    signing_key: Arc<dyn SigningKey>,
}

impl Drop for P256Key {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.pkcs8_der);
    }
}

impl P256Key {
    /// Generate a fresh cryptographically random P-256 keypair.
    pub fn generate() -> Result<Self, String> {
        crate::tls::ensure_crypto_provider();
        let mut d = [0u8; 32];
        loop {
            fill_os_random(&mut d)?;
            let val = U256::from_be_bytes(&d);
            if !val.is_zero() && val.cmp_val(P256_N) == std::cmp::Ordering::Less {
                break;
            }
        }
        let (x, y) = p256_public_from_scalar(&d);
        let pkcs8_der = encode_pkcs8_p256_der(&d, &x, &y);
        zeroize_bytes(&mut d);
        Self::from_pkcs8_der_and_pub(pkcs8_der, x, y)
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
        let (x, y) = extract_p256_pub_from_pkcs8_der(&der)?;
        Self::from_pkcs8_der_and_pub(der, x, y)
    }

    fn from_pkcs8_der_and_pub(
        pkcs8_der: Vec<u8>,
        pub_x: [u8; 32],
        pub_y: [u8; 32],
    ) -> Result<Self, String> {
        let key_der = PrivateKeyDer::Pkcs8(pkcs8_der.clone().into());
        let signing_key = rustls::crypto::ring::sign::any_ecdsa_type(&key_der)
            .map_err(|e| format!("rustls failed to load generated P-256 key: {e}"))?;
        Ok(Self {
            pkcs8_der,
            pub_x,
            pub_y,
            signing_key,
        })
    }

    pub fn to_pkcs8_pem(&self) -> String {
        encode_pem("PRIVATE KEY", &self.pkcs8_der)
    }

    /// Sign arbitrary bytes producing ASN.1 DER ECDSA-with-SHA256 signature.
    pub fn sign_der(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let signer = self
            .signing_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or_else(|| "ECDSA_NISTP256_SHA256 signer unavailable".to_string())?;
        signer
            .sign(message)
            .map_err(|e| format!("ECDSA P-256 signing failed: {e}"))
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
    fn p256_known_generator_multiple_matches_nist_vector() {
        let mut d1 = [0u8; 32];
        d1[31] = 1;
        let (x1, y1) = p256_public_from_scalar(&d1);
        assert_eq!(x1, P256_GX.to_be_bytes());
        assert_eq!(y1, P256_GY.to_be_bytes());

        let mut d2 = [0u8; 32];
        d2[31] = 2;
        let (x2, y2) = p256_public_from_scalar(&d2);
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
        assert_eq!(x2, expected_x2);
        assert_eq!(y2, expected_y2);
    }

    #[test]
    fn generates_key_roundtrips_minimal_and_full_pkcs8_and_long_domain_csr() {
        let key = P256Key::generate().expect("keygen");
        let pem = key.to_pkcs8_pem();
        let reloaded = P256Key::from_pkcs8_pem(pem.as_bytes()).expect("reload pem");
        assert_eq!(key.jwk_thumbprint(), reloaded.jwk_thumbprint());

        // Minimal PKCS#8 P-256 DER without optional [1] publicKey
        let mut d = [0u8; 32];
        d[31] = 7;
        let ec_min = der_sequence(&[vec![0x02, 0x01, 0x01], der_octet_string(&d)]);
        let alg = der_sequence(&[OID_EC_PUBLIC_KEY.to_vec(), OID_PRIME256V1.to_vec()]);
        let pkcs8_min = der_sequence(&[vec![0x02, 0x01, 0x00], alg, der_octet_string(&ec_min)]);
        let (mx, my) = extract_p256_pub_from_pkcs8_der(&pkcs8_min).expect("minimal pkcs8");
        assert_eq!((mx, my), p256_public_from_scalar(&d));

        let sig = reloaded.sign_es256(b"hello acme").expect("es256 sign");
        assert_eq!(sig.len(), 64);

        // Domain > 64 bytes succeeds in CSR (empty Subject CN, SAN only)
        let long_domain = format!("{}.sub.example.com", "a".repeat(55));
        assert!(long_domain.len() > 64);
        let csr = reloaded
            .build_csr_der(&[long_domain, "*.example.com".into()])
            .expect("csr");
        assert_eq!(csr[0], 0x30);
    }
}
