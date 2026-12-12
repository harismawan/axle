const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;
const TIB: u64 = 1024 * GIB;

/// Parse a human-readable byte size string using binary (1024-based) units.
///
/// Accepts plain integer byte counts (e.g. `"1048576"`) as well as case-insensitive
/// suffixes: `b`/`byte`/`bytes`, `k`/`kb`/`ki`/`kib`, `m`/`mb`/`mi`/`mib`,
/// `g`/`gb`/`gi`/`gib`, and `t`/`tb`/`ti`/`tib` (e.g. `"10m"`, `"50Mi"`, `"10g"`).
pub fn parse_byte_size(input: &str) -> Result<usize, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty byte size string".into());
    }

    let num_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if num_end == 0 {
        return Err(format!("invalid byte size '{input}': expected integer"));
    }

    let value: u64 = s[..num_end]
        .parse()
        .map_err(|_| format!("invalid byte size '{input}': numeric overflow"))?;
    let unit = s[num_end..].trim().to_ascii_lowercase();

    let multiplier: u64 = match unit.as_str() {
        "" | "b" | "byte" | "bytes" => 1,
        "k" | "kb" | "ki" | "kib" => KIB,
        "m" | "mb" | "mi" | "mib" => MIB,
        "g" | "gb" | "gi" | "gib" => GIB,
        "t" | "tb" | "ti" | "tib" => TIB,
        _ => {
            return Err(format!(
                "invalid byte size '{input}': unknown unit '{unit}' (expected b, k/kb/ki/kib, m/mb/mi/mib, g/gb/gi/gib, or t/tb/ti/tib)"
            ));
        }
    };

    let bytes = value
        .checked_mul(multiplier)
        .ok_or_else(|| format!("invalid byte size '{input}': size overflow"))?;

    usize::try_from(bytes)
        .map_err(|_| format!("invalid byte size '{input}': exceeds platform usize"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_suffixed_byte_sizes() {
        assert_eq!(parse_byte_size("0").unwrap(), 0);
        assert_eq!(parse_byte_size("1024").unwrap(), 1024);
        assert_eq!(parse_byte_size("512b").unwrap(), 512);
        assert_eq!(parse_byte_size("4k").unwrap(), 4 * 1024);
        assert_eq!(parse_byte_size("4KB").unwrap(), 4 * 1024);
        assert_eq!(parse_byte_size("4Ki").unwrap(), 4 * 1024);
        assert_eq!(parse_byte_size("4 KiB").unwrap(), 4 * 1024);
        assert_eq!(parse_byte_size("10m").unwrap(), 10 * 1024 * 1024);
        assert_eq!(parse_byte_size("50Mi").unwrap(), 50 * 1024 * 1024);
        assert_eq!(parse_byte_size("50MB").unwrap(), 50 * 1024 * 1024);
        assert_eq!(parse_byte_size("2g").unwrap(), 2 * 1024 * 1024 * 1024);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(
                parse_byte_size(" 10 GiB ").unwrap(),
                10 * 1024 * 1024 * 1024
            );
            assert_eq!(
                parse_byte_size("1t").unwrap(),
                1024usize * 1024 * 1024 * 1024
            );
        }
        #[cfg(target_pointer_width = "32")]
        assert!(parse_byte_size("4g").is_err());
    }

    #[test]
    fn rejects_invalid_or_overflowing_byte_sizes() {
        for bad in [
            "",
            "   ",
            "-10m",
            "+10m",
            "1.5m",
            "m",
            "10x",
            "10m extra",
            "99999999999999999999999999",
            "999999999t",
        ] {
            assert!(
                parse_byte_size(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }
}
