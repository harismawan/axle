//! Zero-dependency, panic-free, bounded-buffer TLS ClientHello SNI peeker.
//!
//! Peeks incoming TCP stream bytes to extract the lowercase TLS Server Name Indication (SNI)
//! hostname without losing a single byte: the exact raw bytes read from the socket are always
//! returned verbatim so callers can either replay them to a passthrough TCP backend OR wrap
//! the socket in a [`crate::proxy_protocol::PrefixedStream`] for `tokio-rustls` termination.

use smallvec::SmallVec;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Hard upper bound on bytes buffered while peeking a TLS ClientHello (16 KiB).
pub const MAX_SNI_PEEK_BYTES: usize = 16 * 1024;
/// Default bounded timeout while waiting for a TLS ClientHello to arrive.
pub const DEFAULT_SNI_PEEK_TIMEOUT: Duration = Duration::from_secs(5);

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME_TYPE: u8 = 0x00;
const TLS_MAX_RECORD_LEN: usize = 16_384;

enum ParseState {
    NeedMore,
    Done(Option<String>),
}

/// Peek a TLS ClientHello from `stream` within `timeout` and up to [`MAX_SNI_PEEK_BYTES`].
///
/// Always returns `(sni, raw_bytes_read)` on success:
/// - `Some(lowercase_sni)` when a valid TLS ClientHello with a `server_name` (`host_name`)
///   extension is present.
/// - `None` for non-TLS protocols (SSH, Postgres startup, plain HTTP, etc.), ClientHello
///   without SNI, oversized/malformed records, EOF, or peek timeout — while preserving every
///   single byte already read from `stream` verbatim in `raw_bytes_read`.
pub async fn peek_client_hello_sni<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> io::Result<(Option<String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        let remaining = MAX_SNI_PEEK_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            return Ok((None, buf));
        }
        let max_chunk = remaining.min(tmp.len());
        let read_res =
            match tokio::time::timeout_at(deadline, stream.read(&mut tmp[..max_chunk])).await {
                Ok(r) => r?,
                Err(_) => return Ok((None, buf)),
            };
        if read_res == 0 {
            return Ok((None, buf));
        }
        buf.extend_from_slice(&tmp[..read_res]);

        match inspect_tls_records(&buf) {
            ParseState::Done(sni) => return Ok((sni, buf)),
            ParseState::NeedMore => {
                if buf.len() >= MAX_SNI_PEEK_BYTES {
                    return Ok((None, buf));
                }
            }
        }
    }
}

/// Pure, panic-free parser for raw TLS record bytes (supports single and fragmented records).
pub fn parse_client_hello_sni_from_records(buf: &[u8]) -> Option<String> {
    match inspect_tls_records(buf) {
        ParseState::Done(sni) => sni,
        ParseState::NeedMore => None,
    }
}

fn inspect_tls_records(buf: &[u8]) -> ParseState {
    if buf.is_empty() {
        return ParseState::NeedMore;
    }

    let mut pos = 0usize;
    let mut fragments: SmallVec<[&[u8]; 4]> = SmallVec::new();
    let mut total_hs_bytes = 0usize;

    while pos < buf.len() {
        // Every record carrying the ClientHello must be TLS Handshake (0x16) with major version 0x03.
        if buf[pos] != TLS_CONTENT_TYPE_HANDSHAKE {
            return ParseState::Done(None);
        }
        if pos + 1 < buf.len() && buf[pos + 1] != 0x03 {
            return ParseState::Done(None);
        }
        if pos + 2 < buf.len() && buf[pos + 2] > 0x04 {
            return ParseState::Done(None);
        }
        if pos + 5 > buf.len() {
            return ParseState::NeedMore;
        }

        let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if rec_len == 0 || rec_len > TLS_MAX_RECORD_LEN {
            return ParseState::Done(None);
        }
        let rec_start = pos + 5;
        let Some(rec_end) = rec_start.checked_add(rec_len) else {
            return ParseState::Done(None);
        };
        if rec_end > MAX_SNI_PEEK_BYTES {
            return ParseState::Done(None);
        }

        // Fast-reject non-ClientHello or oversized handshake header even while first record is partial.
        if fragments.is_empty() && rec_start < buf.len() {
            if buf[rec_start] != TLS_HANDSHAKE_TYPE_CLIENT_HELLO {
                return ParseState::Done(None);
            }
            if rec_len >= 4 && rec_start + 4 <= buf.len() {
                let hs_len = ((buf[rec_start + 1] as usize) << 16)
                    | ((buf[rec_start + 2] as usize) << 8)
                    | (buf[rec_start + 3] as usize);
                if 4usize.saturating_add(hs_len) > MAX_SNI_PEEK_BYTES {
                    return ParseState::Done(None);
                }
            }
        }

        if rec_end > buf.len() {
            return ParseState::NeedMore;
        }

        fragments.push(&buf[rec_start..rec_end]);
        total_hs_bytes = total_hs_bytes.saturating_add(rec_len);
        pos = rec_end;

        if total_hs_bytes >= 1 {
            // Check HandshakeType byte 0
            if fragments[0][0] != TLS_HANDSHAKE_TYPE_CLIENT_HELLO {
                return ParseState::Done(None);
            }
        }
        if total_hs_bytes >= 4 {
            let hdr = read_first_four_bytes(&fragments);
            if hdr[0] != TLS_HANDSHAKE_TYPE_CLIENT_HELLO {
                return ParseState::Done(None);
            }
            let hs_len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | (hdr[3] as usize);
            let Some(needed) = 4usize.checked_add(hs_len) else {
                return ParseState::Done(None);
            };
            if needed > MAX_SNI_PEEK_BYTES {
                return ParseState::Done(None);
            }
            if total_hs_bytes >= needed {
                if fragments.len() == 1 {
                    return ParseState::Done(extract_sni_from_client_hello(
                        &fragments[0][..needed],
                    ));
                }
                let mut assembled = Vec::with_capacity(needed);
                let mut left = needed;
                for frag in &fragments {
                    let take = frag.len().min(left);
                    assembled.extend_from_slice(&frag[..take]);
                    left -= take;
                    if left == 0 {
                        break;
                    }
                }
                return ParseState::Done(extract_sni_from_client_hello(&assembled));
            }
        }
    }

    ParseState::NeedMore
}

fn read_first_four_bytes(fragments: &[&[u8]]) -> [u8; 4] {
    let mut out = [0u8; 4];
    let mut filled = 0usize;
    for frag in fragments {
        for &b in *frag {
            out[filled] = b;
            filled += 1;
            if filled == 4 {
                return out;
            }
        }
    }
    out
}

/// Validate and normalize an RFC 6066 `host_name` SNI value:
/// - Strips at most one trailing FQDN dot (`db.example.com.` -> `db.example.com`, while
///   `db.example.com..` fails validation).
/// - Requires non-empty ASCII DNS syntax (`<= 253` bytes, valid `1..=63`-byte LDH labels,
///   no leading/trailing `.` or `-`, no `..`, no `:`, `/`, `*`, or non-ASCII).
fn validate_and_normalize_sni_hostname(bytes: &[u8]) -> Option<String> {
    if !bytes.is_ascii() {
        return None;
    }
    let raw = std::str::from_utf8(bytes).ok()?;
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let lb = label.as_bytes();
        if lb[0] == b'-' || lb[lb.len() - 1] == b'-' {
            return None;
        }
        if !lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return None;
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Extract lowercase SNI hostname from a complete TLS ClientHello handshake message
/// (starting at HandshakeType `0x01`). Never panics on any input, and fails closed (`None`)
/// on parser-differential / SNI-smuggling inputs (duplicate `server_name` extensions,
/// duplicate `host_name` entries, trailing bytes inside `server_name`, or invalid DNS syntax).
fn extract_sni_from_client_hello(hs: &[u8]) -> Option<String> {
    if hs.len() < 4 || hs[0] != TLS_HANDSHAKE_TYPE_CLIENT_HELLO {
        return None;
    }
    let mut pos = 4usize;

    // ClientVersion (2 bytes) + Random (32 bytes)
    pos = pos.checked_add(2 + 32)?;
    if pos > hs.len() {
        return None;
    }

    // SessionID (1-byte len + bytes)
    let sid_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos > hs.len() {
        return None;
    }

    // CipherSuites (2-byte len + bytes)
    let cs_len = u16::from_be_bytes([*hs.get(pos)?, *hs.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    if pos > hs.len() {
        return None;
    }

    // CompressionMethods (1-byte len + bytes)
    let cm_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(cm_len)?;
    if pos > hs.len() {
        return None;
    }

    // Optional Extensions block (2-byte total length)
    if pos == hs.len() {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([*hs.get(pos)?, *hs.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total_len)?;
    if ext_end > hs.len() {
        return None;
    }

    let mut saw_sni_ext = false;
    let mut extracted_sni: Option<String> = None;

    while pos < ext_end {
        if pos.checked_add(4)? > ext_end {
            return None;
        }
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        let data_end = pos.checked_add(ext_len)?;
        if data_end > ext_end {
            return None;
        }

        if ext_type == TLS_EXT_SERVER_NAME {
            // RFC 8446 §4.2: duplicate extension types are forbidden (prevents SNI smuggling).
            if saw_sni_ext {
                return None;
            }
            saw_sni_ext = true;

            let ext_data = &hs[pos..data_end];
            if ext_data.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let list_end = 2usize.checked_add(list_len)?;
            // Reject trailing bytes inside the server_name extension payload.
            if list_end != ext_data.len() {
                return None;
            }
            let mut ep = 2usize;
            while ep < list_end {
                if ep.checked_add(3)? > list_end {
                    return None;
                }
                let name_type = ext_data[ep];
                let name_len = u16::from_be_bytes([ext_data[ep + 1], ext_data[ep + 2]]) as usize;
                ep += 3;
                let name_end = ep.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == TLS_SNI_HOST_NAME_TYPE {
                    // RFC 6066 §3: at most one host_name entry is allowed per ServerNameList.
                    if extracted_sni.is_some() {
                        return None;
                    }
                    extracted_sni = Some(validate_and_normalize_sni_hostname(
                        &ext_data[ep..name_end],
                    )?);
                }
                ep = name_end;
            }
        }

        pos = data_end;
    }

    extracted_sni
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_client_hello_handshake(sni: Option<&str>) -> Vec<u8> {
        let mut body = Vec::new();
        // ClientVersion TLS 1.2 (0x0303)
        body.extend_from_slice(&[0x03, 0x03]);
        // Random (32 bytes)
        body.extend_from_slice(&[0xAB; 32]);
        // SessionID (empty)
        body.push(0x00);
        // CipherSuites (1 suite: TLS_AES_128_GCM_SHA256 = 0x1301)
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        // CompressionMethods (1 method: null)
        body.extend_from_slice(&[0x01, 0x00]);

        if let Some(host) = sni {
            let host_bytes = host.as_bytes();
            let entry_len = 1 + 2 + host_bytes.len();
            let sni_ext_len = 2 + entry_len;

            // Add a dummy extension before SNI (e.g., extended_master_secret 0x0017) to verify skipping
            let total_ext_len = 4 + (4 + sni_ext_len);
            body.extend_from_slice(&(total_ext_len as u16).to_be_bytes());
            // Dummy extension
            body.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
            // server_name extension (0x0000)
            body.extend_from_slice(&0x0000u16.to_be_bytes());
            body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
            body.extend_from_slice(&(entry_len as u16).to_be_bytes());
            body.push(0x00); // host_name
            body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
            body.extend_from_slice(host_bytes);
        }

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(TLS_HANDSHAKE_TYPE_CLIENT_HELLO);
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_record(payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + payload.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    #[tokio::test]
    async fn peeks_standard_and_fragmented_client_hello_and_preserves_bytes() {
        let hs = build_client_hello_handshake(Some("DB.Example.COM."));
        let mut wire = wrap_tls_record(&hs);
        wire.extend_from_slice(b"EXTRA_TRAILING");

        let mut cursor = Cursor::new(wire.clone());
        let (sni, peeked) = peek_client_hello_sni(&mut cursor, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(sni.as_deref(), Some("db.example.com"));
        assert_eq!(peeked, wire);

        // Fragmented across 3 TLS records (even splitting the 4-byte handshake header!)
        let mut frag_wire = Vec::new();
        frag_wire.extend_from_slice(&wrap_tls_record(&hs[..2]));
        frag_wire.extend_from_slice(&wrap_tls_record(&hs[2..20]));
        frag_wire.extend_from_slice(&wrap_tls_record(&hs[20..]));

        let mut cursor2 = Cursor::new(frag_wire.clone());
        let (sni2, peeked2) = peek_client_hello_sni(&mut cursor2, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(sni2.as_deref(), Some("db.example.com"));
        assert_eq!(peeked2, frag_wire);
    }

    #[tokio::test]
    async fn handles_non_tls_and_malformed_without_losing_bytes_or_panicking() {
        for sample in [
            &b"SSH-2.0-OpenSSH_9.6\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
            // Postgres SSLRequest startup packet (len=8, code=80877103)
            &[0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f],
            // Truncated TLS record
            &[0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00],
            // Record with non-ClientHello handshake type (ServerHello 0x02)
            &[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00],
            // Oversized record length > 16384
            &[0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0x00, 0x00, 0x10],
        ] {
            let mut cursor = Cursor::new(sample);
            let (sni, peeked) = peek_client_hello_sni(&mut cursor, Duration::from_secs(1))
                .await
                .unwrap();
            assert_eq!(sni, None);
            assert_eq!(peeked, sample);
        }

        // Valid ClientHello without SNI extension
        let hs_no_sni = build_client_hello_handshake(None);
        let wire_no_sni = wrap_tls_record(&hs_no_sni);
        let mut cursor = Cursor::new(wire_no_sni.clone());
        let (sni, peeked) = peek_client_hello_sni(&mut cursor, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(sni, None);
        assert_eq!(peeked, wire_no_sni);

        // Oversized buffer (> 16 KiB) stops cleanly at MAX_SNI_PEEK_BYTES
        let mut huge = vec![0x16, 0x03, 0x01, 0x3f, 0xf0, 0x01, 0x00, 0x50, 0x00];
        huge.resize(MAX_SNI_PEEK_BYTES + 4096, 0x00);
        let mut cursor_huge = Cursor::new(huge);
        let (sni_huge, peeked_huge) =
            peek_client_hello_sni(&mut cursor_huge, Duration::from_secs(1))
                .await
                .unwrap();
        assert_eq!(sni_huge, None);
        assert!(peeked_huge.len() <= MAX_SNI_PEEK_BYTES);
    }

    fn build_client_hello_with_raw_extensions(exts: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // ClientVersion TLS 1.2
        body.extend_from_slice(&[0xCD; 32]); // Random
        body.push(0x00); // SessionID
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // CipherSuites
        body.extend_from_slice(&[0x01, 0x00]); // CompressionMethods
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(TLS_HANDSHAKE_TYPE_CLIENT_HELLO);
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        wrap_tls_record(&hs)
    }

    fn build_sni_extension(hosts: &[&str], trailing: &[u8]) -> Vec<u8> {
        let mut list = Vec::new();
        for host in hosts {
            list.push(0x00); // host_name
            list.extend_from_slice(&(host.len() as u16).to_be_bytes());
            list.extend_from_slice(host.as_bytes());
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
        payload.extend_from_slice(&list);
        payload.extend_from_slice(trailing);

        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        ext.extend_from_slice(&payload);
        ext
    }

    #[test]
    fn rejects_sni_smuggling_and_malformed_hostnames() {
        // 1. Duplicate host_name entries inside a single ServerNameList
        let dup_hosts = build_sni_extension(&["a.example.com", "b.example.com"], &[]);
        assert_eq!(
            parse_client_hello_sni_from_records(&build_client_hello_with_raw_extensions(
                &dup_hosts
            )),
            None
        );

        // 2. Duplicate server_name (0x0000) extensions in the same ClientHello
        let mut dup_exts = build_sni_extension(&["a.example.com"], &[]);
        dup_exts.extend_from_slice(&build_sni_extension(&["b.example.com"], &[]));
        assert_eq!(
            parse_client_hello_sni_from_records(&build_client_hello_with_raw_extensions(&dup_exts)),
            None
        );

        // 3. Trailing garbage bytes inside server_name extension payload
        let trailing = build_sni_extension(&["db.example.com"], &[0xDE, 0xAD]);
        assert_eq!(
            parse_client_hello_sni_from_records(&build_client_hello_with_raw_extensions(&trailing)),
            None
        );

        // 4. Malformed DNS syntax: double trailing dot, empty label, colon, slash, non-ASCII, leading hyphen
        for bad_host in [
            "db.example.com..",
            ".example.com",
            "a..example.com",
            "db.example.com:443",
            "db.example.com/path",
            "-bad.example.com",
            "bad-.example.com",
            "café.example.com",
        ] {
            let ext = build_sni_extension(&[bad_host], &[]);
            assert_eq!(
                parse_client_hello_sni_from_records(&build_client_hello_with_raw_extensions(&ext)),
                None,
                "expected SNI '{bad_host}' to be rejected"
            );
        }

        // 5. Valid single trailing FQDN dot is accepted and normalized
        let ok_ext = build_sni_extension(&["DB-1.Example.COM."], &[]);
        assert_eq!(
            parse_client_hello_sni_from_records(&build_client_hello_with_raw_extensions(&ok_ext)),
            Some("db-1.example.com".to_string())
        );
    }
}
