use bytes::{Buf, BytesMut};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// HAProxy PROXY protocol v2 binary signature (12 bytes).
pub(crate) const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// HAProxy PROXY protocol v1 ASCII prefix (6 bytes).
const V1_PREFIX: &[u8; 6] = b"PROXY ";
/// Maximum v1 header length per HAProxy spec (107 bytes including `\r\n`).
const V1_MAX_LEN: usize = 107;
/// Safety cap on v2 TLV/address payload length (4 KiB).
const V2_MAX_PAYLOAD_LEN: usize = 4096;

/// Parsed outcome of a PROXY protocol v1 or v2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyHeader {
    /// Proxied client connection with resolved source address.
    Proxied { src: SocketAddr },
    /// Local / health-check connection (keep raw TCP peer address).
    Local,
}

/// Async stream wrapper that drains any pre-buffered bytes read past a PROXY protocol header
/// before delegating reads directly to the underlying stream, freeing the prefix buffer once drained.
pub struct PrefixedStream<S> {
    prefix: Option<BytesMut>,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: BytesMut, inner: S) -> Self {
        let prefix = if prefix.is_empty() {
            None
        } else {
            Some(prefix)
        };
        Self { prefix, inner }
    }
}

impl<S: crate::net::client_auth::ClientSocket> crate::net::client_auth::ClientSocket
    for PrefixedStream<S>
{
    fn client_socket(&self) -> &tokio::net::TcpStream {
        self.inner.client_socket()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(prefix) = &mut this.prefix {
            let n = prefix.len().min(buf.remaining());
            buf.put_slice(&prefix[..n]);
            prefix.advance(n);
            if prefix.is_empty() {
                this.prefix = None;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Read and validate a mandatory HAProxy PROXY protocol v1 or v2 header from `stream`.
///
/// Returns the parsed [`ProxyHeader`] and a [`PrefixedStream`] preserving any trailing bytes
/// (e.g. TLS ClientHello or HTTP request line) that arrived in the same TCP segment.
pub async fn read_proxy_header<S: AsyncRead + Unpin>(
    mut stream: S,
) -> io::Result<(ProxyHeader, PrefixedStream<S>)> {
    let mut buf = BytesMut::with_capacity(128);

    // Read enough bytes to identify v1 ("PROXY ", 6 bytes) vs v2 (16-byte fixed header).
    while buf.len() < 12 {
        let n = stream.read_buf(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading PROXY protocol header",
            ));
        }
        // Fast reject if bytes cannot match either v1 or v2 prefix.
        let could_be_v2 = (buf.len() <= V2_SIGNATURE.len()
            && buf.as_ref() == &V2_SIGNATURE[..buf.len()])
            || (buf.len() > V2_SIGNATURE.len() && buf.starts_with(V2_SIGNATURE));
        let could_be_v1 = (buf.len() <= V1_PREFIX.len() && buf.as_ref() == &V1_PREFIX[..buf.len()])
            || (buf.len() > V1_PREFIX.len() && buf.starts_with(V1_PREFIX));
        if !could_be_v1 && !could_be_v2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid PROXY protocol signature",
            ));
        }
        if could_be_v1 && buf.len() >= V1_PREFIX.len() {
            break;
        }
    }

    if buf.starts_with(V2_SIGNATURE) {
        while buf.len() < 16 {
            let n = stream.read_buf(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading PROXY v2 header",
                ));
            }
        }
        let ver_cmd = buf[12];
        let version = ver_cmd >> 4;
        if version != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported PROXY v2 version {version}"),
            ));
        }
        let command = ver_cmd & 0x0f;
        let fam_proto = buf[13];
        let payload_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
        if payload_len > V2_MAX_PAYLOAD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("PROXY v2 payload length {payload_len} exceeds {V2_MAX_PAYLOAD_LEN} limit"),
            ));
        }
        let total_len = 16 + payload_len;
        if buf.len() < total_len {
            buf.reserve(total_len - buf.len());
        }
        while buf.len() < total_len {
            let n = stream.read_buf(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading PROXY v2 payload",
                ));
            }
        }
        let header = parse_v2(command, fam_proto, &buf[16..total_len])?;
        buf.advance(total_len);
        Ok((header, PrefixedStream::new(buf, stream)))
    } else if buf.starts_with(V1_PREFIX) {
        loop {
            if let Some(crlf_pos) = crate::util::find_crlf(&buf) {
                if crlf_pos + 2 > V1_MAX_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PROXY v1 header exceeds 107-byte limit",
                    ));
                }
                let raw_line = &buf[..crlf_pos];
                if raw_line.iter().any(|&b| b < 0x20 || b == 0x7f) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "control character or bare CR/LF in PROXY v1 header",
                    ));
                }
                let line = std::str::from_utf8(raw_line).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 PROXY v1 header")
                })?;
                let header = parse_v1(line)?;
                buf.advance(crlf_pos + 2);
                return Ok((header, PrefixedStream::new(buf, stream)));
            }
            if buf.len() >= V1_MAX_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PROXY v1 header exceeds 107-byte limit without CRLF",
                ));
            }
            let n = stream.read_buf(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading PROXY v1 header",
                ));
            }
        }
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PROXY protocol signature",
        ))
    }
}

fn parse_v1(line: &str) -> io::Result<ProxyHeader> {
    let rest = line
        .strip_prefix("PROXY ")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed PROXY v1 prefix"))?;

    if rest == "UNKNOWN" || rest.starts_with("UNKNOWN ") {
        return Ok(ProxyHeader::Local);
    }

    let mut parts = rest.split(' ');
    let proto = parts.next().unwrap_or("");
    let src_ip = parts.next();
    let dst_ip = parts.next();
    let src_port = parts.next();
    let dst_port = parts.next();
    if parts.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "extra fields in PROXY v1 header",
        ));
    }

    let (Some(src_ip), Some(dst_ip), Some(src_port), Some(dst_port)) =
        (src_ip, dst_ip, src_port, dst_port)
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete PROXY v1 header",
        ));
    };

    if src_port.is_empty()
        || !src_port.bytes().all(|b| b.is_ascii_digit())
        || (src_port.len() > 1 && src_port.starts_with('0'))
        || dst_port.is_empty()
        || !dst_port.bytes().all(|b| b.is_ascii_digit())
        || (dst_port.len() > 1 && dst_port.starts_with('0'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PROXY v1 port",
        ));
    }
    let sp: u16 = src_port
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 src port"))?;
    let _dp: u16 = dst_port
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 dst port"))?;

    match proto {
        "TCP4" => {
            let src: Ipv4Addr = src_ip.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 IPv4 src")
            })?;
            let _dst: Ipv4Addr = dst_ip.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 IPv4 dst")
            })?;
            Ok(ProxyHeader::Proxied {
                src: SocketAddr::from((src, sp)),
            })
        }
        "TCP6" => {
            let src: Ipv6Addr = src_ip.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 IPv6 src")
            })?;
            let _dst: Ipv6Addr = dst_ip.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 IPv6 dst")
            })?;
            Ok(ProxyHeader::Proxied {
                src: SocketAddr::new(std::net::IpAddr::V6(src).to_canonical(), sp),
            })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported PROXY v1 protocol '{proto}'"),
        )),
    }
}

/// Validate PROXY protocol v2 TLV trailer bytes (`type: u8, len: u16be, value: [u8; len]`)
/// per HAProxy PROXY protocol v2 §2.2.7 so truncated/corrupted TLV framing fails closed.
fn validate_v2_tlvs(tlvs: &[u8]) -> io::Result<()> {
    let mut pos = 0usize;
    while pos < tlvs.len() {
        if pos + 3 > tlvs.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated PROXY v2 TLV header",
            ));
        }
        let tlv_len = u16::from_be_bytes([tlvs[pos + 1], tlvs[pos + 2]]) as usize;
        pos += 3;
        if pos.checked_add(tlv_len).is_none_or(|end| end > tlvs.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated PROXY v2 TLV value",
            ));
        }
        pos += tlv_len;
    }
    Ok(())
}

fn parse_v2(command: u8, fam_proto: u8, payload: &[u8]) -> io::Result<ProxyHeader> {
    match command {
        0 => Ok(ProxyHeader::Local),
        1 => {
            let family = fam_proto >> 4;
            let proto = fam_proto & 0x0f;
            match family {
                0 => {
                    if proto != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "unsupported PROXY v2 transport protocol {proto} for AF_UNSPEC"
                            ),
                        ));
                    }
                    Ok(ProxyHeader::Local)
                }
                1 => {
                    if proto != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported PROXY v2 transport protocol {proto} for IPv4"),
                        ));
                    }
                    // AF_INET: 4 src + 4 dst + 2 src_port + 2 dst_port = 12 bytes (+ optional TLVs)
                    if payload.len() < 12 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated PROXY v2 IPv4 payload",
                        ));
                    }
                    validate_v2_tlvs(&payload[12..])?;
                    let src = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                    let sp = u16::from_be_bytes([payload[8], payload[9]]);
                    Ok(ProxyHeader::Proxied {
                        src: SocketAddr::from((src, sp)),
                    })
                }
                2 => {
                    if proto != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported PROXY v2 transport protocol {proto} for IPv6"),
                        ));
                    }
                    // AF_INET6: 16 src + 16 dst + 2 src_port + 2 dst_port = 36 bytes (+ optional TLVs)
                    if payload.len() < 36 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated PROXY v2 IPv6 payload",
                        ));
                    }
                    validate_v2_tlvs(&payload[36..])?;
                    let octets: [u8; 16] = payload[0..16].try_into().unwrap();
                    let src = Ipv6Addr::from(octets);
                    let sp = u16::from_be_bytes([payload[32], payload[33]]);
                    Ok(ProxyHeader::Proxied {
                        src: SocketAddr::new(std::net::IpAddr::V6(src).to_canonical(), sp),
                    })
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported PROXY v2 address family {family}"),
                )),
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported PROXY v2 command {command}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn parses_v1_tcp4_tcp6_unknown_and_preserves_trailing_bytes() {
        let raw = b"PROXY TCP4 203.0.113.7 10.0.0.1 54321 443\r\nGET / HTTP/1.1\r\n";
        let (hdr, mut stream) = read_proxy_header(Cursor::new(raw.as_slice()))
            .await
            .unwrap();
        assert_eq!(
            hdr,
            ProxyHeader::Proxied {
                src: "203.0.113.7:54321".parse().unwrap()
            }
        );
        let mut tail = String::new();
        stream.read_to_string(&mut tail).await.unwrap();
        assert_eq!(tail, "GET / HTTP/1.1\r\n");

        let v6 = b"PROXY TCP6 2001:db8::1 ::1 12345 443\r\n";
        let (hdr6, _) = read_proxy_header(Cursor::new(v6.as_slice())).await.unwrap();
        assert_eq!(
            hdr6,
            ProxyHeader::Proxied {
                src: "[2001:db8::1]:12345".parse().unwrap()
            }
        );

        let unk = b"PROXY UNKNOWN\r\n";
        let (hdru, _) = read_proxy_header(Cursor::new(unk.as_slice()))
            .await
            .unwrap();
        assert_eq!(hdru, ProxyHeader::Local);
    }

    #[tokio::test]
    async fn parses_v2_ipv4_ipv6_local_with_tlvs_and_rejects_garbage() {
        let mut raw = Vec::new();
        raw.extend_from_slice(V2_SIGNATURE);
        raw.push(0x21); // v2, PROXY
        raw.push(0x11); // AF_INET, STREAM
        raw.extend_from_slice(&16u16.to_be_bytes()); // 12 addr + 4 TLV bytes
        raw.extend_from_slice(&[198, 51, 100, 9]); // src
        raw.extend_from_slice(&[10, 0, 0, 2]); // dst
        raw.extend_from_slice(&44444u16.to_be_bytes()); // src port
        raw.extend_from_slice(&443u16.to_be_bytes()); // dst port
        raw.extend_from_slice(&[0x04, 0x00, 0x01, 0x00]); // dummy TLV
        raw.extend_from_slice(b"HELLO");

        let (hdr, mut stream) = read_proxy_header(Cursor::new(raw)).await.unwrap();
        assert_eq!(
            hdr,
            ProxyHeader::Proxied {
                src: "198.51.100.9:44444".parse().unwrap()
            }
        );
        let mut tail = String::new();
        stream.read_to_string(&mut tail).await.unwrap();
        assert_eq!(tail, "HELLO");

        // LOCAL health check
        let mut local = Vec::new();
        local.extend_from_slice(V2_SIGNATURE);
        local.push(0x20); // v2, LOCAL
        local.push(0x00);
        local.extend_from_slice(&0u16.to_be_bytes());
        let (lhdr, _) = read_proxy_header(Cursor::new(local)).await.unwrap();
        assert_eq!(lhdr, ProxyHeader::Local);

        // Plain HTTP without PROXY header must fail closed
        let plain = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(read_proxy_header(Cursor::new(plain.as_slice()))
            .await
            .is_err());

        // PROXY v1 UNKNOWN request-line smuggling (embedded bare LF) must be rejected
        let smuggled = b"PROXY UNKNOWN \nGET / HTTP/1.1\r\n";
        assert!(read_proxy_header(Cursor::new(smuggled.as_slice()))
            .await
            .is_err());

        // PROXY v1 leading zero in port must be rejected
        let leading_zero = b"PROXY TCP4 203.0.113.7 10.0.0.1 080 443\r\n";
        assert!(read_proxy_header(Cursor::new(leading_zero.as_slice()))
            .await
            .is_err());

        // PROXY v2 UDP DGRAM (0x12) on TCP listener must be rejected
        let mut udp_v2 = Vec::new();
        udp_v2.extend_from_slice(V2_SIGNATURE);
        udp_v2.push(0x21); // v2, PROXY
        udp_v2.push(0x12); // AF_INET, DGRAM (invalid for TCP)
        udp_v2.extend_from_slice(&12u16.to_be_bytes());
        udp_v2.extend_from_slice(&[198, 51, 100, 9, 10, 0, 0, 2, 0, 80, 1, 187]);
        assert!(read_proxy_header(Cursor::new(udp_v2)).await.is_err());

        // IPv4-mapped IPv6 in PROXY v1 canonicalizes to IPv4
        let mapped = b"PROXY TCP6 ::ffff:203.0.113.7 ::1 12345 443\r\n";
        let (hdr_mapped, _) = read_proxy_header(Cursor::new(mapped.as_slice()))
            .await
            .unwrap();
        assert_eq!(
            hdr_mapped,
            ProxyHeader::Proxied {
                src: "203.0.113.7:12345".parse().unwrap()
            }
        );
    }
}
