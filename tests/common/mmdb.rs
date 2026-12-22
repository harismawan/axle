#![allow(dead_code)]

use ipnet::IpNet;
use std::collections::HashMap;

const MMDB_METADATA_MARKER: &[u8; 14] = b"\xab\xcd\xefMaxMind.com";

/// Build a synthetic MaxMind DB v2 binary containing `(CIDR, iso_code)` entries for integration tests.
pub fn build_synthetic_mmdb(
    ip_version: u16,
    record_size: u16,
    entries: &[(IpNet, &str)],
) -> Vec<u8> {
    build_synthetic_mmdb_with_field(ip_version, record_size, entries, "country")
}

/// Same as `build_synthetic_mmdb`, allowing a custom top-level field (`"country"` or
/// `"registered_country"`).
pub fn build_synthetic_mmdb_with_field(
    ip_version: u16,
    record_size: u16,
    entries: &[(IpNet, &str)],
    top_field: &str,
) -> Vec<u8> {
    assert!(matches!(ip_version, 4 | 6));
    assert!(matches!(record_size, 24 | 28 | 32));

    let mut data_sec: Vec<u8> = Vec::new();
    let field_key_off = data_sec.len();
    write_mmdb_string(&mut data_sec, top_field);
    let iso_key_off = data_sec.len();
    write_mmdb_string(&mut data_sec, "iso_code");

    let mut country_offsets: HashMap<String, usize> = HashMap::new();
    for (_, cc) in entries {
        let upper = cc.to_ascii_uppercase();
        country_offsets.entry(upper.clone()).or_insert_with(|| {
            let record_off = data_sec.len();
            write_mmdb_control(&mut data_sec, 7, 1);
            write_mmdb_pointer(&mut data_sec, field_key_off);
            write_mmdb_control(&mut data_sec, 7, 1);
            write_mmdb_pointer(&mut data_sec, iso_key_off);
            write_mmdb_string(&mut data_sec, &upper);
            record_off
        });
    }

    #[derive(Clone, Copy)]
    enum Slot {
        Empty,
        Node(usize),
        Data(usize),
    }

    let mut nodes: Vec<[Slot; 2]> = vec![[Slot::Empty, Slot::Empty]];

    for &(net, cc) in entries {
        let data_off = country_offsets[&cc.to_ascii_uppercase()];
        let (bits, prefix_len): (Vec<u8>, usize) = match (ip_version, net) {
            (4, IpNet::V4(v4)) => (v4.network().octets().to_vec(), v4.prefix_len() as usize),
            (6, IpNet::V4(v4)) => {
                let mut bytes = vec![0u8; 16];
                bytes[12..16].copy_from_slice(&v4.network().octets());
                (bytes, 96 + v4.prefix_len() as usize)
            }
            (6, IpNet::V6(v6)) => (v6.network().octets().to_vec(), v6.prefix_len() as usize),
            (4, IpNet::V6(_)) => continue,
            _ => unreachable!(),
        };

        if prefix_len == 0 {
            nodes[0][0] = Slot::Data(data_off);
            nodes[0][1] = Slot::Data(data_off);
            continue;
        }

        let mut cur = 0usize;
        for bit_idx in 0..prefix_len {
            let b = (bits[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
            let side = b as usize;
            if bit_idx + 1 == prefix_len {
                nodes[cur][side] = Slot::Data(data_off);
            } else {
                match nodes[cur][side] {
                    Slot::Node(next) => cur = next,
                    Slot::Empty | Slot::Data(_) => {
                        let existing = nodes[cur][side];
                        let next = nodes.len();
                        nodes.push([existing, existing]);
                        nodes[cur][side] = Slot::Node(next);
                        cur = next;
                    }
                }
            }
        }
    }

    let node_count = nodes.len() as u32;
    let mut out = Vec::new();

    let resolve = |slot: Slot| -> u32 {
        match slot {
            Slot::Empty => node_count,
            Slot::Node(idx) => idx as u32,
            Slot::Data(off) => node_count + 16 + off as u32,
        }
    };

    for &[left_slot, right_slot] in &nodes {
        let left = resolve(left_slot);
        let right = resolve(right_slot);
        match record_size {
            24 => {
                out.extend_from_slice(&left.to_be_bytes()[1..4]);
                out.extend_from_slice(&right.to_be_bytes()[1..4]);
            }
            28 => {
                let l_bytes = left.to_be_bytes();
                let r_bytes = right.to_be_bytes();
                let mid = ((l_bytes[0] & 0x0F) << 4) | (r_bytes[0] & 0x0F);
                out.extend_from_slice(&l_bytes[1..4]);
                out.push(mid);
                out.extend_from_slice(&r_bytes[1..4]);
            }
            32 => {
                out.extend_from_slice(&left.to_be_bytes());
                out.extend_from_slice(&right.to_be_bytes());
            }
            _ => unreachable!(),
        }
    }

    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data_sec);

    out.extend_from_slice(MMDB_METADATA_MARKER);
    write_mmdb_control(&mut out, 7, 5);
    write_mmdb_string(&mut out, "binary_format_major_version");
    write_mmdb_u16(&mut out, 2);
    write_mmdb_string(&mut out, "binary_format_minor_version");
    write_mmdb_u16(&mut out, 0);
    write_mmdb_string(&mut out, "ip_version");
    write_mmdb_u16(&mut out, ip_version);
    write_mmdb_string(&mut out, "node_count");
    write_mmdb_u32(&mut out, node_count);
    write_mmdb_string(&mut out, "record_size");
    write_mmdb_u16(&mut out, record_size);

    out
}

fn write_mmdb_control(buf: &mut Vec<u8>, type_id: u8, size: usize) {
    assert!((1..=7).contains(&type_id));
    if size < 29 {
        buf.push((type_id << 5) | (size as u8));
    } else if size < 285 {
        buf.push((type_id << 5) | 29);
        buf.push((size - 29) as u8);
    } else {
        buf.push((type_id << 5) | 30);
        let rem = (size - 285) as u16;
        buf.extend_from_slice(&rem.to_be_bytes());
    }
}

fn write_mmdb_pointer(buf: &mut Vec<u8>, offset: usize) {
    assert!(offset < 2048);
    let hi = ((offset >> 8) & 0x07) as u8;
    let lo = (offset & 0xFF) as u8;
    buf.push((1 << 5) | hi);
    buf.push(lo);
}

fn write_mmdb_string(buf: &mut Vec<u8>, s: &str) {
    write_mmdb_control(buf, 2, s.len());
    buf.extend_from_slice(s.as_bytes());
}

fn write_mmdb_u16(buf: &mut Vec<u8>, v: u16) {
    let bytes = v.to_be_bytes();
    let trimmed = if v == 0 {
        &[][..]
    } else if bytes[0] == 0 {
        &bytes[1..2]
    } else {
        &bytes[..]
    };
    write_mmdb_control(buf, 5, trimmed.len());
    buf.extend_from_slice(trimmed);
}

fn write_mmdb_u32(buf: &mut Vec<u8>, v: u32) {
    let bytes = v.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(4);
    let trimmed = &bytes[first_nz..];
    write_mmdb_control(buf, 6, trimmed.len());
    buf.extend_from_slice(trimmed);
}
