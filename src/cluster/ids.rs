use sha2::{Digest, Sha256};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Encode raw bytes as lowercase hexadecimal characters.
#[inline]
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

#[inline]
fn update_length_prefixed(hasher: &mut Sha256, part: &[u8]) {
    hasher.update((part.len() as u64).to_be_bytes());
    hasher.update(part);
}

/// Compute a stable cross-pod identifier by SHA-256 hashing length-prefixed byte slices
/// and returning the first 16 bytes (128 bits) as 32 lowercase hexadecimal characters.
pub fn id_hash(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        update_length_prefixed(&mut hasher, part);
    }
    let digest = hasher.finalize();
    hex_encode(&digest[..16])
}

/// Host-scoped variant of [`id_hash`]: when `hosts` is empty, hashes `tail` identically to
/// `id_hash(tail)` (preserving backward-compatible digests); otherwise streams the `hosts`
/// framing (`b"hosts"`, host count, each host) followed by `tail` with zero temporary `Vec`.
pub fn id_hash_with_hosts(hosts: &[String], tail: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    if !hosts.is_empty() {
        update_length_prefixed(&mut hasher, b"hosts");
        let host_count_bytes = (hosts.len() as u64).to_be_bytes();
        update_length_prefixed(&mut hasher, &host_count_bytes);
        for h in hosts {
            update_length_prefixed(&mut hasher, h.as_bytes());
        }
    }
    for part in tail {
        update_length_prefixed(&mut hasher, part);
    }
    let digest = hasher.finalize();
    hex_encode(&digest[..16])
}
