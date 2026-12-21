pub(super) fn hex_val(b: u8) -> Option<u8> {
    crate::util::hex_nibble(b)
}

pub(super) fn has_encoded_byte(input: &str, pred: impl Fn(u8) -> bool) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                if pred((hi << 4) | lo) {
                    return true;
                }
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// Detect `.` / `..` segments including percent-encoded forms (`%2e`, `%2E`, mixed)
/// and servlet matrix-parameter bypasses (`..;`, `.;`, `..;x`, `%2e%2e;`, `..%3b`).
/// Zero-allocation check: counts up to 2 decoded `.` bytes before `;` or end of segment.
#[inline]
pub(super) fn is_dot_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if first != b'.' && first != b'%' {
        return false;
    }
    let mut dots = 0u8;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                i += 3;
                (hi << 4) | lo
            } else {
                let raw = bytes[i];
                i += 1;
                raw
            }
        } else {
            let raw = bytes[i];
            i += 1;
            raw
        };
        if b == b';' {
            break;
        }
        if b != b'.' || dots == 2 {
            return false;
        }
        dots += 1;
    }
    dots == 1 || dots == 2
}

/// Validate a matched route parameter against path traversal and unsafe encodings.
/// - Single-segment params (`!is_catch_all`): reject `.` / `..` (raw or percent-encoded),
///   reject raw or percent-encoded `/` (`%2f`), `\` (`%5c`), and control/NUL bytes.
/// - Catch-all params (`{*rest}`): allow raw `/` segment separators, but reject any dot-segment
///   (`.`,`..`, raw or percent-encoded), raw or percent-encoded `\`, percent-encoded `/`, and control/NUL bytes.
pub fn validate_route_param(val: &str, is_catch_all: bool) -> Result<(), &'static str> {
    // Reject raw backslash and ASCII control bytes
    if val.bytes().any(|b| b == b'\\' || b < 0x20 || b == 0x7f) {
        return Err("invalid characters in route parameter");
    }

    // Reject percent-encoded backslash, NUL, or control characters
    if has_encoded_byte(val, |b| b == b'\\' || b < 0x20 || b == b'\x7f') {
        return Err("invalid percent-encoded characters in route parameter");
    }

    // Reject double-encoded traversal / separator / control bytes (`%252e`, `%252f`, `%255c`, `%2500`, etc.)
    if has_double_encoded_traversal_byte(val) {
        return Err("double-encoded traversal characters not permitted in route parameter");
    }

    if !is_catch_all {
        if val.contains('/') || has_encoded_byte(val, |b| b == b'/') {
            return Err("slash not permitted in single-segment route parameter");
        }
        if is_dot_segment(val) {
            return Err("dot-segment traversal not permitted in route parameter");
        }
        return Ok(());
    }

    // Catch-all: reject percent-encoded slashes, leading slash, repeated slashes (`//`), and dot-segments
    if has_encoded_byte(val, |b| b == b'/') {
        return Err("percent-encoded slash not permitted in route parameter");
    }
    if val.starts_with('/') || val.contains("//") {
        return Err("repeated slashes not permitted in route parameter");
    }
    for seg in val.split('/') {
        if is_dot_segment(seg) {
            return Err("dot-segment traversal not permitted in route parameter");
        }
    }
    Ok(())
}

/// Validate a full request path against path traversal, repeated slashes (`//`),
/// backslash/encoded-slash smuggling, and control/NUL bytes.
/// Used for `PathType::Prefix`, `PathType::Exact`, `default_backend`, and `https_redirect`
/// exclude matching where `matchit` route parameters are not present.
pub fn validate_request_path(path: &str) -> Result<(), &'static str> {
    validate_request_path_with_options(path, false)
}

/// Validate a full request path with optional `allow_encoded_slash` (`%2f`/`%2F`).
/// Even when `allow_encoded_slash` is `true`, dot-segment traversals separated by either
/// `/` or `%2f`/`%2F` (e.g. `/api/%2e%2e%2fsecret`, `/api/..%2Fadmin`), repeated slashes
/// (including encoded empty segments like `/%2F`, `a%2F%2Fb`, `a%2F/b`), double-encoded
/// traversal bytes (`%252e`, `%252f`, `%255c`), backslashes (`\` / `%5c`), and control/NUL
/// bytes remain strictly rejected.
pub fn validate_request_path_with_options(
    path: &str,
    allow_encoded_slash: bool,
) -> Result<(), &'static str> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return Err("request path must start with '/'");
    }
    let mut prev_slash = false;
    let mut has_percent = false;
    let mut seg_start = 1usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\\' || b < 0x20 || b == 0x7f {
            return Err("invalid characters in request path");
        }
        if b == b'/' {
            if prev_slash {
                return Err("repeated slashes not permitted in request path");
            }
            if i > seg_start {
                validate_path_segment(&path[seg_start..i], allow_encoded_slash, true)?;
            }
            prev_slash = true;
            seg_start = i + 1;
        } else {
            prev_slash = false;
            if b == b'%' {
                has_percent = true;
            }
        }
    }
    if bytes.len() > seg_start {
        validate_path_segment(&path[seg_start..], allow_encoded_slash, false)?;
    }
    if has_percent {
        let forbidden = if allow_encoded_slash {
            has_encoded_byte(path, |b| b == b'\\' || b < 0x20 || b == 0x7f)
        } else {
            has_encoded_byte(path, |b| b == b'\\' || b == b'/' || b < 0x20 || b == 0x7f)
        };
        if forbidden || has_double_encoded_traversal_byte(path) {
            return Err("invalid percent-encoded characters in request path");
        }
    }
    Ok(())
}

pub(super) fn validate_path_segment(
    seg: &str,
    split_encoded_slash: bool,
    followed_by_slash: bool,
) -> Result<(), &'static str> {
    if is_dot_segment(seg) {
        return Err("dot-segment traversal not permitted in request path");
    }
    if !split_encoded_slash || !seg.contains('%') {
        return Ok(());
    }
    let bytes = seg.as_bytes();
    let mut sub_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'2'
            && (bytes[i + 2] == b'f' || bytes[i + 2] == b'F')
        {
            if i == sub_start {
                // Reject `/%2F...` and `a%2F%2Fb` (encoded repeated slashes).
                return Err("repeated slashes not permitted in request path");
            }
            if is_dot_segment(&seg[sub_start..i]) {
                return Err("dot-segment traversal not permitted in request path");
            }
            i += 3;
            sub_start = i;
            continue;
        }
        i += 1;
    }
    if sub_start == bytes.len() && followed_by_slash {
        // Reject `a%2F/b` (encoded slash immediately followed by literal slash).
        return Err("repeated slashes not permitted in request path");
    }
    if sub_start < bytes.len() && is_dot_segment(&seg[sub_start..]) {
        return Err("dot-segment traversal not permitted in request path");
    }
    Ok(())
}

#[inline]
pub(super) fn is_forbidden_decoded_traversal_byte(b: u8) -> bool {
    matches!(b, b'.' | b'/' | b'\\') || b < 0x20 || b == 0x7f
}

/// Decode a URL byte at `pos`, peeling up to `MAX_PEEL_LAYERS` nested `%25` layers in O(1) stack
/// space without heap allocation. Returns `(decoded_byte, next_pos, peeled_multi_layer)`.
#[inline]
pub(super) fn decode_peeled_url_byte(b: &[u8], mut pos: usize) -> Option<(u8, usize, bool)> {
    const MAX_PEEL_LAYERS: usize = 8;
    let mut cur = *b.get(pos)?;
    pos += 1;
    let mut layers = 0usize;
    while cur == b'%' && pos + 1 < b.len() && layers < MAX_PEEL_LAYERS {
        let (Some(hi), Some(lo)) = (hex_val(b[pos]), hex_val(b[pos + 1])) else {
            break;
        };
        cur = (hi << 4) | lo;
        pos += 2;
        layers += 1;
        if cur != b'%' {
            return Some((cur, pos, layers >= 2));
        }
    }
    Some((cur, pos, layers >= 2))
}

/// Detect double-, triple-, or multi-encoded path-special bytes (`%252e`, `%25252e`, `%252f`,
/// `%255c`, `%2500`–`%251f`, `%257f`, case-insensitive, including when the hex digits after `%25`
/// are themselves percent-encoded such as `%25%32%65`, `%25%32%35%32%65`, or `%2525%2532%2565`)
/// which can smuggle dot-segments, separators, or control/NUL bytes through multi-decoding
/// upstreams. Strictly O(N) time and O(1) stack space.
pub(super) fn has_double_encoded_traversal_byte(path: &str) -> bool {
    const MAX_CHAIN_STEPS: usize = 8;
    let b = path.as_bytes();
    let mut i = 0usize;
    while i + 4 < b.len() {
        if b[i] == b'%' && b[i + 1] == b'2' && b[i + 2] == b'5' {
            let mut pos = i + 3;
            for _ in 0..MAX_CHAIN_STEPS {
                let Some((c1, next1, multi1)) = decode_peeled_url_byte(b, pos) else {
                    break;
                };
                if multi1 && is_forbidden_decoded_traversal_byte(c1) {
                    return true;
                }
                let Some((c2, next2, multi2)) = decode_peeled_url_byte(b, next1) else {
                    break;
                };
                if multi2 && is_forbidden_decoded_traversal_byte(c2) {
                    return true;
                }
                let (Some(hi), Some(lo)) = (hex_val(c1), hex_val(c2)) else {
                    break;
                };
                let decoded = (hi << 4) | lo;
                if decoded == b'%' {
                    // Chained multi-encoding (`%25252e`, `%2525%2532%2565`): keep peeling `%`.
                    pos = next2;
                    continue;
                }
                if is_forbidden_decoded_traversal_byte(decoded) {
                    return true;
                }
                break;
            }
        }
        i += 1;
    }
    false
}
