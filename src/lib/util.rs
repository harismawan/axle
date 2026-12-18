//! Shared low-level utilities used across gateway, TLS, ACME, and middleware modules.

use sha2::{Digest, Sha256};
use std::io::{self, Read as _};
use std::path::Path;

/// Open and read a regular file up to `max_bytes` using `O_NONBLOCK` on Unix (preventing hangs
/// on FIFOs or device nodes like `/dev/zero`). When `follow_symlinks` is `false`, `O_NOFOLLOW`
/// is also set on Unix so symlink targets are rejected immediately.
pub(crate) fn read_bounded_regular_file(
    path: &Path,
    label: &str,
    max_bytes: u64,
    follow_symlinks: bool,
) -> io::Result<Vec<u8>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = if follow_symlinks {
            libc::O_NONBLOCK
        } else {
            libc::O_NOFOLLOW | libc::O_NONBLOCK
        };
        opts.custom_flags(flags);
    }
    let file = opts.open(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to open {label} '{}': {e}", path.display()),
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to stat {label} '{}': {e}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} '{}' must be a regular file", path.display()),
        ));
    }
    let cap = meta.len().min(max_bytes).min(usize::MAX as u64) as usize;
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to read {label} '{}': {e}", path.display()),
            )
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{label} '{}' exceeds maximum size ({max_bytes} bytes)",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Decode a single ASCII hexadecimal nibble (`0-9`, `a-f`, `A-F`).
#[inline]
pub(crate) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Compute lowercase hexadecimal SHA-256 digest of `data`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    crate::cluster::ids::hex_encode(&Sha256::digest(data))
}

/// Escape HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS injection.
#[cfg(feature = "pangolin")]
pub(crate) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}
