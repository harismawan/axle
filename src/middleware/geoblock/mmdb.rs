#[cfg(test)]
use ipnet::IpNet;
#[cfg(test)]
use std::collections::HashMap;
use std::net::IpAddr;

pub(super) const MMDB_METADATA_MARKER: &[u8; 14] = b"\xab\xcd\xefMaxMind.com";
const MAX_MMDB_METADATA_SEARCH: usize = 128 * 1024;
const MAX_MMDB_DEPTH: u8 = 16;
const MAX_MMDB_STRING_LEN: usize = 65_536;

/// Panic-free, bounds-checked pure-Rust MaxMind DB v2 reader.
#[derive(Debug)]
pub struct MmdbReader {
    data: Vec<u8>,
    node_count: u32,
    record_size: u16,
    node_byte_size: usize,
    ip_version: u16,
    tree_size: usize,
    data_section_start: usize,
    data_section_end: usize,
    ipv4_start_node: u32,
}

impl MmdbReader {
    /// Parse a MaxMind DB v2 file from raw bytes, validating header metadata and section bounds.
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, String> {
        let marker_pos = find_metadata_marker(&data)
            .ok_or_else(|| "missing MaxMind DB metadata marker".to_string())?;
        let meta_start = marker_pos + MMDB_METADATA_MARKER.len();
        let meta_slice = data
            .get(meta_start..)
            .ok_or_else(|| "truncated MaxMind DB metadata".to_string())?;
        let meta = decode_metadata_map(meta_slice)
            .map_err(|e| format!("invalid MaxMind DB metadata: {e}"))?;

        if meta.binary_format_major_version != 2 {
            return Err(format!(
                "unsupported MaxMind DB major version {} (expected 2)",
                meta.binary_format_major_version
            ));
        }
        if meta.node_count == 0 {
            return Err("MaxMind DB node_count must be > 0".to_string());
        }
        if !matches!(meta.record_size, 24 | 28 | 32) {
            return Err(format!(
                "unsupported MaxMind DB record_size {} (expected 24, 28, or 32)",
                meta.record_size
            ));
        }
        if !matches!(meta.ip_version, 4 | 6) {
            return Err(format!(
                "unsupported MaxMind DB ip_version {} (expected 4 or 6)",
                meta.ip_version
            ));
        }

        let node_byte_size = (meta.record_size as usize * 2) / 8;
        let tree_size = (meta.node_count as usize)
            .checked_mul(node_byte_size)
            .ok_or_else(|| "MaxMind DB tree size overflow".to_string())?;
        let data_section_start = tree_size
            .checked_add(16)
            .ok_or_else(|| "MaxMind DB data section offset overflow".to_string())?;
        if data_section_start > marker_pos {
            return Err("MaxMind DB search tree extends past metadata marker".to_string());
        }

        let mut reader = Self {
            data,
            node_count: meta.node_count,
            record_size: meta.record_size,
            node_byte_size,
            ip_version: meta.ip_version,
            tree_size,
            data_section_start,
            data_section_end: marker_pos,
            ipv4_start_node: 0,
        };

        if reader.ip_version == 6 {
            let mut node = 0u32;
            for _ in 0..96 {
                if node >= reader.node_count {
                    break;
                }
                match reader.read_node(node, 0) {
                    Some(next) => node = next,
                    None => {
                        node = reader.node_count;
                        break;
                    }
                }
            }
            reader.ipv4_start_node = node;
        }

        Ok(reader)
    }

    pub fn node_count(&self) -> u32 {
        self.node_count
    }

    pub fn record_size(&self) -> u16 {
        self.record_size
    }

    pub fn ip_version(&self) -> u16 {
        self.ip_version
    }

    /// Look up the ISO 3166-1 alpha-2 country code (uppercase) for `ip`.
    /// Checks `country.iso_code` first, falling back to `registered_country.iso_code`.
    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let canonical = ip.to_canonical();
        match canonical {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                if self.ip_version == 4 {
                    self.lookup_bits(0, &octets)
                } else {
                    // Standard MaxMind IPv6 databases store IPv4 addresses under `::/96`.
                    // Fall back to IPv4-mapped `::ffff:0:0/96` if not found under `::/96`.
                    self.lookup_bits(self.ipv4_start_node, &octets)
                        .or_else(|| self.lookup_bits(0, &v4.to_ipv6_mapped().octets()))
                }
            }
            IpAddr::V6(v6) => {
                if self.ip_version == 4 {
                    return None;
                }
                self.lookup_bits(0, &v6.octets())
            }
        }
    }

    fn lookup_bits(&self, start_node: u32, addr_bytes: &[u8]) -> Option<String> {
        let mut node = start_node;
        'outer: for &byte in addr_bytes {
            for shift in (0..8).rev() {
                if node >= self.node_count {
                    break 'outer;
                }
                let bit = (byte >> shift) & 1;
                node = self.read_node(node, bit)?;
            }
        }

        if node <= self.node_count {
            return None;
        }
        let rel_offset = node.checked_sub(self.node_count)?.checked_sub(16)? as usize;
        let data_section = self
            .data
            .get(self.data_section_start..self.data_section_end)?;
        if rel_offset >= data_section.len() {
            return None;
        }
        extract_country_from_record(data_section, rel_offset, 0).ok()?
    }

    #[inline]
    fn read_node(&self, node: u32, bit: u8) -> Option<u32> {
        let base = (node as usize).checked_mul(self.node_byte_size)?;
        let end = base.checked_add(self.node_byte_size)?;
        if end > self.tree_size {
            return None;
        }
        let s = self.data.get(base..end)?;
        match self.record_size {
            24 => {
                if bit == 0 {
                    Some(((s[0] as u32) << 16) | ((s[1] as u32) << 8) | (s[2] as u32))
                } else {
                    Some(((s[3] as u32) << 16) | ((s[4] as u32) << 8) | (s[5] as u32))
                }
            }
            28 => {
                if bit == 0 {
                    Some(
                        (((s[3] as u32) & 0xF0) << 20)
                            | ((s[0] as u32) << 16)
                            | ((s[1] as u32) << 8)
                            | (s[2] as u32),
                    )
                } else {
                    Some(
                        (((s[3] as u32) & 0x0F) << 24)
                            | ((s[4] as u32) << 16)
                            | ((s[5] as u32) << 8)
                            | (s[6] as u32),
                    )
                }
            }
            32 => {
                if bit == 0 {
                    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
                } else {
                    Some(u32::from_be_bytes([s[4], s[5], s[6], s[7]]))
                }
            }
            _ => None,
        }
    }
}

fn find_metadata_marker(data: &[u8]) -> Option<usize> {
    if data.len() < MMDB_METADATA_MARKER.len() {
        return None;
    }
    let search_start = data.len().saturating_sub(MAX_MMDB_METADATA_SEARCH);
    let haystack = &data[search_start..];
    // Find the LAST occurrence of the metadata marker in the trailing 128 KiB window.
    let mut pos = haystack.len().checked_sub(MMDB_METADATA_MARKER.len())?;
    loop {
        if &haystack[pos..pos + MMDB_METADATA_MARKER.len()] == MMDB_METADATA_MARKER {
            return Some(search_start + pos);
        }
        if pos == 0 {
            return None;
        }
        pos -= 1;
    }
}

struct MmdbMetadata {
    node_count: u32,
    record_size: u16,
    ip_version: u16,
    binary_format_major_version: u16,
}

fn decode_metadata_map(section: &[u8]) -> Result<MmdbMetadata, &'static str> {
    let (type_id, map_len, mut pos) = read_control_header(section, 0)?;
    if type_id != 7 {
        return Err("metadata root is not a map");
    }
    if map_len > section.len().saturating_sub(pos) / 2 {
        return Err("metadata map length exceeds bounds");
    }

    let mut node_count: Option<u32> = None;
    let mut record_size: Option<u16> = None;
    let mut ip_version: Option<u16> = None;
    let mut major_version: Option<u16> = None;

    for _ in 0..map_len {
        let (key, next_pos) = read_utf8_string(section, pos, 0)?;
        pos = next_pos;
        match key.as_str() {
            "node_count" => {
                let (v, np) = read_uint(section, pos, 0)?;
                node_count = u32::try_from(v).ok();
                pos = np;
            }
            "record_size" => {
                let (v, np) = read_uint(section, pos, 0)?;
                record_size = u16::try_from(v).ok();
                pos = np;
            }
            "ip_version" => {
                let (v, np) = read_uint(section, pos, 0)?;
                ip_version = u16::try_from(v).ok();
                pos = np;
            }
            "binary_format_major_version" => {
                let (v, np) = read_uint(section, pos, 0)?;
                major_version = u16::try_from(v).ok();
                pos = np;
            }
            _ => {
                pos = skip_value(section, pos, 0)?;
            }
        }
    }

    Ok(MmdbMetadata {
        node_count: node_count.ok_or("missing node_count")?,
        record_size: record_size.ok_or("missing record_size")?,
        ip_version: ip_version.ok_or("missing ip_version")?,
        binary_format_major_version: major_version.ok_or("missing binary_format_major_version")?,
    })
}

/// Read an MMDB control byte and optional extended type / size / pointer offset.
/// Returns `(type_id, size_or_ptr_offset, next_pos)`.
fn read_control_header(section: &[u8], pos: usize) -> Result<(u8, usize, usize), &'static str> {
    let ctrl = *section.get(pos).ok_or("unexpected EOF in control byte")?;
    let mut p = pos + 1;
    let mut type_id = ctrl >> 5;

    if type_id == 1 {
        // Pointer
        let ss = (ctrl >> 3) & 0x03;
        let vvv = (ctrl & 0x07) as usize;
        let ptr_offset = match ss {
            0 => {
                let b1 = *section.get(p).ok_or("truncated 11-bit pointer")? as usize;
                p += 1;
                (vvv << 8) | b1
            }
            1 => {
                let b = section.get(p..p + 2).ok_or("truncated 19-bit pointer")?;
                p += 2;
                ((vvv << 16) | ((b[0] as usize) << 8) | (b[1] as usize))
                    .checked_add(2048)
                    .ok_or("pointer overflow")?
            }
            2 => {
                let b = section.get(p..p + 3).ok_or("truncated 27-bit pointer")?;
                p += 3;
                ((vvv << 24) | ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
                    .checked_add(526_336)
                    .ok_or("pointer overflow")?
            }
            _ => {
                let b = section.get(p..p + 4).ok_or("truncated 32-bit pointer")?;
                p += 4;
                u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize
            }
        };
        return Ok((1, ptr_offset, p));
    }

    if type_id == 0 {
        let ext = *section.get(p).ok_or("truncated extended type byte")?;
        p += 1;
        type_id = ext.checked_add(7).ok_or("invalid extended type")?;
    }

    let size_bits = (ctrl & 0x1f) as usize;
    if type_id == 14 {
        // Boolean: size_bits itself is the boolean value (0 or 1), no extra bytes.
        return Ok((type_id, size_bits, p));
    }

    let size = match size_bits {
        0..=28 => size_bits,
        29 => {
            let b = *section.get(p).ok_or("truncated size byte")? as usize;
            p += 1;
            29 + b
        }
        30 => {
            let b = section.get(p..p + 2).ok_or("truncated u16 size")?;
            p += 2;
            285 + u16::from_be_bytes([b[0], b[1]]) as usize
        }
        _ => {
            let b = section.get(p..p + 3).ok_or("truncated u24 size")?;
            p += 3;
            65_821 + (((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
        }
    };

    Ok((type_id, size, p))
}

fn read_utf8_str(section: &[u8], pos: usize, depth: u8) -> Result<(&str, usize), &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size_or_ptr, next_pos) = read_control_header(section, pos)?;
    if type_id == 1 {
        let (s, _) = read_utf8_str(section, size_or_ptr, depth + 1)?;
        return Ok((s, next_pos));
    }
    if type_id != 2 {
        return Err("expected UTF-8 string");
    }
    if size_or_ptr > MAX_MMDB_STRING_LEN {
        return Err("UTF-8 string exceeds maximum length");
    }
    let end = next_pos
        .checked_add(size_or_ptr)
        .ok_or("string length overflow")?;
    let bytes = section.get(next_pos..end).ok_or("truncated UTF-8 string")?;
    let s = std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8 string")?;
    Ok((s, end))
}

fn read_utf8_string(
    section: &[u8],
    pos: usize,
    depth: u8,
) -> Result<(String, usize), &'static str> {
    let (s, end) = read_utf8_str(section, pos, depth)?;
    Ok((s.to_string(), end))
}

fn read_uint(section: &[u8], pos: usize, depth: u8) -> Result<(u64, usize), &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size_or_ptr, next_pos) = read_control_header(section, pos)?;
    if type_id == 1 {
        let (v, _) = read_uint(section, size_or_ptr, depth + 1)?;
        return Ok((v, next_pos));
    }
    let max_bytes = match type_id {
        5 => 2, // uint16
        6 => 4, // uint32
        8 => 4, // int32
        9 => 8, // uint64
        _ => return Err("expected unsigned integer"),
    };
    if size_or_ptr > max_bytes {
        return Err("integer payload exceeds type width");
    }
    let end = next_pos
        .checked_add(size_or_ptr)
        .ok_or("integer offset overflow")?;
    let bytes = section.get(next_pos..end).ok_or("truncated integer")?;
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | (b as u64);
    }
    Ok((val, end))
}

fn skip_value(section: &[u8], pos: usize, depth: u8) -> Result<usize, &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size, mut p) = read_control_header(section, pos)?;
    match type_id {
        // Pointer: header already consumed the pointer bytes.
        1 => Ok(p),
        // Primitive byte-length payloads
        2 | 3 | 4 | 5 | 6 | 8 | 9 | 10 | 15 => {
            let end = p.checked_add(size).ok_or("payload length overflow")?;
            if end > section.len() {
                return Err("truncated primitive payload");
            }
            Ok(end)
        }
        // Boolean / End marker (0 payload bytes)
        13 | 14 => Ok(p),
        // Map
        7 => {
            if size > section.len().saturating_sub(p) / 2 {
                return Err("map length exceeds remaining bytes");
            }
            for _ in 0..size {
                p = skip_value(section, p, depth + 1)?;
                p = skip_value(section, p, depth + 1)?;
            }
            Ok(p)
        }
        // Array or Data Cache Container
        11 | 12 => {
            if size > section.len().saturating_sub(p) {
                return Err("array length exceeds remaining bytes");
            }
            for _ in 0..size {
                p = skip_value(section, p, depth + 1)?;
            }
            Ok(p)
        }
        _ => Err("unknown MMDB data type"),
    }
}

fn extract_country_from_record(
    section: &[u8],
    pos: usize,
    depth: u8,
) -> Result<Option<String>, &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size_or_ptr, mut p) = read_control_header(section, pos)?;
    if type_id == 1 {
        return extract_country_from_record(section, size_or_ptr, depth + 1);
    }
    if type_id != 7 {
        return Ok(None);
    }
    if size_or_ptr > section.len().saturating_sub(p) / 2 {
        return Err("record map length exceeds remaining bytes");
    }

    let mut registered_fallback: Option<String> = None;
    for _ in 0..size_or_ptr {
        let (key, after_key) = read_utf8_str(section, p, depth + 1)?;
        p = after_key;
        if key == "country" {
            let (cc, after_val) = extract_iso_code_map(section, p, depth + 1)?;
            p = after_val;
            if let Some(code) = cc {
                return Ok(Some(code));
            }
        } else if key == "registered_country" {
            let (cc, after_val) = extract_iso_code_map(section, p, depth + 1)?;
            p = after_val;
            if registered_fallback.is_none() {
                registered_fallback = cc;
            }
        } else {
            p = skip_value(section, p, depth + 1)?;
        }
    }
    Ok(registered_fallback)
}

fn extract_iso_code_map(
    section: &[u8],
    pos: usize,
    depth: u8,
) -> Result<(Option<String>, usize), &'static str> {
    if depth > MAX_MMDB_DEPTH {
        return Err("MMDB recursion depth exceeded");
    }
    let (type_id, size_or_ptr, mut p) = read_control_header(section, pos)?;
    if type_id == 1 {
        let (cc, _) = extract_iso_code_map(section, size_or_ptr, depth + 1)?;
        return Ok((cc, p));
    }
    if type_id != 7 {
        // Skip unexpected non-map value safely
        let end = skip_value(section, pos, depth)?;
        return Ok((None, end));
    }
    if size_or_ptr > section.len().saturating_sub(p) / 2 {
        return Err("country map length exceeds remaining bytes");
    }

    let mut found: Option<String> = None;
    for _ in 0..size_or_ptr {
        let (key, after_key) = read_utf8_str(section, p, depth + 1)?;
        p = after_key;
        if key == "iso_code" {
            let (val, after_val) = read_utf8_str(section, p, depth + 1)?;
            p = after_val;
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                found = Some(trimmed.to_ascii_uppercase());
            }
        } else {
            p = skip_value(section, p, depth + 1)?;
        }
    }
    Ok((found, p))
}

// Synthetic MaxMind DB v2 Builder (unit tests only; never compiled into release binaries)

/// Build a valid MaxMind DB v2 binary containing the given `(CIDR, iso_code)` entries.
/// Supports `ip_version` 4 or 6 and `record_size` 24, 28, or 32, and exercises real MMDB
/// data-section pointers so tests validate the full parser end-to-end without binary fixtures.
#[cfg(test)]
pub(super) fn build_synthetic_mmdb(
    ip_version: u16,
    record_size: u16,
    entries: &[(IpNet, &str)],
) -> Vec<u8> {
    build_synthetic_mmdb_with_field(ip_version, record_size, entries, "country")
}

/// Same as `build_synthetic_mmdb`, allowing a custom top-level field (`"country"` or
/// `"registered_country"`) to test fallback behavior.
#[cfg(test)]
pub(super) fn build_synthetic_mmdb_with_field(
    ip_version: u16,
    record_size: u16,
    entries: &[(IpNet, &str)],
    top_field: &str,
) -> Vec<u8> {
    assert!(matches!(ip_version, 4 | 6));
    assert!(matches!(record_size, 24 | 28 | 32));

    // 1. Build data section (intern keys via MMDB pointers to exercise pointer decoding!).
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
            // Outer map { <top_field>: { "iso_code": "<CC>" } }
            write_mmdb_control(&mut data_sec, 7, 1);
            write_mmdb_pointer(&mut data_sec, field_key_off);
            write_mmdb_control(&mut data_sec, 7, 1);
            write_mmdb_pointer(&mut data_sec, iso_key_off);
            write_mmdb_string(&mut data_sec, &upper);
            record_off
        });
    }

    // 2. Build binary trie nodes.
    // Child slot: None = empty (node_count), Some(Node(idx)), Some(Data(offset))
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
                // Store IPv4 under `::/96` as standard MaxMind IPv6 databases do.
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

    // 3. Serialize binary search tree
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

    // 4. 16-byte zero separator + Data Section
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data_sec);

    // 5. Metadata Marker + Metadata Map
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

#[cfg(test)]
pub(super) fn write_mmdb_control(buf: &mut Vec<u8>, type_id: u8, size: usize) {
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

#[cfg(test)]
pub(super) fn write_mmdb_pointer(buf: &mut Vec<u8>, offset: usize) {
    assert!(offset < 2048);
    let hi = ((offset >> 8) & 0x07) as u8;
    let lo = (offset & 0xFF) as u8;
    buf.push((1 << 5) | hi);
    buf.push(lo);
}

#[cfg(test)]
pub(super) fn write_mmdb_string(buf: &mut Vec<u8>, s: &str) {
    write_mmdb_control(buf, 2, s.len());
    buf.extend_from_slice(s.as_bytes());
}

#[cfg(test)]
pub(super) fn write_mmdb_u16(buf: &mut Vec<u8>, v: u16) {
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

#[cfg(test)]
pub(super) fn write_mmdb_u32(buf: &mut Vec<u8>, v: u32) {
    let bytes = v.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(4);
    let trimmed = &bytes[first_nz..];
    write_mmdb_control(buf, 6, trimmed.len());
    buf.extend_from_slice(trimmed);
}
