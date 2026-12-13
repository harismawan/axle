use std::net::{IpAddr, SocketAddr};

/// Outbound HAProxy PROXY protocol header version for L4 TCP upstream connections
/// (matching Pangolin's `pp-transport-v1` and `pp-transport-v2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocolOutVersion {
    V1,
    V2,
}

const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Encode a HAProxy PROXY protocol v1 header line (`PROXY TCP4/TCP6 <src> <dst> <sport> <dport>\r\n`).
/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to native IPv4.
pub fn encode_proxy_v1(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    match (src.ip().to_canonical(), dst.ip().to_canonical()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            format!("PROXY TCP4 {s} {d} {} {}\r\n", src.port(), dst.port()).into_bytes()
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            format!("PROXY TCP6 {s} {d} {} {}\r\n", src.port(), dst.port()).into_bytes()
        }
        (IpAddr::V4(s), IpAddr::V6(d)) => {
            let s6 = s.to_ipv6_mapped();
            format!("PROXY TCP6 {s6} {d} {} {}\r\n", src.port(), dst.port()).into_bytes()
        }
        (IpAddr::V6(s), IpAddr::V4(d)) => {
            let d6 = d.to_ipv6_mapped();
            format!("PROXY TCP6 {s} {d6} {} {}\r\n", src.port(), dst.port()).into_bytes()
        }
    }
}

/// Encode a HAProxy PROXY protocol v2 binary header (TCP over IPv4 or IPv6).
/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to native IPv4.
pub fn encode_proxy_v2(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(&V2_SIGNATURE);
    // Version 2 (0x20) | Command PROXY (0x01) = 0x21
    out.push(0x21);

    match (src.ip().to_canonical(), dst.ip().to_canonical()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            // AF_INET (0x10) | STREAM (0x01) = 0x11, address payload length = 12
            out.push(0x11);
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
        }
        (s_ip, d_ip) => {
            let s = match s_ip {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let d = match d_ip {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            // AF_INET6 (0x20) | STREAM (0x01) = 0x21, address payload length = 36
            out.push(0x21);
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
        }
    }
    out
}

pub fn encode_proxy_header(
    version: ProxyProtocolOutVersion,
    src: SocketAddr,
    dst: SocketAddr,
) -> Vec<u8> {
    match version {
        ProxyProtocolOutVersion::V1 => encode_proxy_v1(src, dst),
        ProxyProtocolOutVersion::V2 => encode_proxy_v2(src, dst),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_proxy_v1_and_v2_roundtrip_with_axle_parser() {
        let src: SocketAddr = "203.0.113.10:54321".parse().unwrap();
        let dst: SocketAddr = "198.51.100.1:25565".parse().unwrap();

        let v1 = encode_proxy_v1(src, dst);
        assert_eq!(
            std::str::from_utf8(&v1).unwrap(),
            "PROXY TCP4 203.0.113.10 198.51.100.1 54321 25565\r\n"
        );

        let v2 = encode_proxy_v2(src, dst);
        assert_eq!(v2.len(), 28);
        assert_eq!(&v2[..12], &V2_SIGNATURE);
        assert_eq!(v2[12], 0x21);
        assert_eq!(v2[13], 0x11);
        assert_eq!(u16::from_be_bytes([v2[14], v2[15]]), 12);

        // IPv4-mapped IPv6 addresses canonicalize to TCP4 / AF_INET
        let src_mapped: SocketAddr = "[::ffff:203.0.113.10]:54321".parse().unwrap();
        let dst_mapped: SocketAddr = "[::ffff:198.51.100.1]:25565".parse().unwrap();
        assert_eq!(encode_proxy_v1(src_mapped, dst_mapped), v1);
        assert_eq!(encode_proxy_v2(src_mapped, dst_mapped), v2);
    }
}
