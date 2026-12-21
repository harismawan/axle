use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::time::Duration;

const SECS_PER_MINUTE: u64 = 60;
const SECS_PER_HOUR: u64 = 3_600;
const SECS_PER_DAY: u64 = 86_400;
const SECS_PER_WEEK: u64 = 604_800;
// Match humantime's nominal month (30.44 days) and year (365.25 days) definitions.
const SECS_PER_MONTH: u64 = 2_630_016;
const SECS_PER_YEAR: u64 = 31_557_600;

/// Maximum cross-platform safe timeout/idle duration (365 days).
/// Prevents `Instant::now() + dur` overflow panics on platforms with narrower monotonic clocks
/// (e.g. 32-bit Linux, macOS, FreeBSD, Windows) and keeps `as_millis()` well within `u64`.
pub const MAX_SAFE_DURATION: Duration = Duration::from_secs(365 * SECS_PER_DAY);

/// Parse a human-readable duration string (e.g. `"50ms"`, `"3s"`, `"1m 30s"`, `"12h"`).
pub fn parse_duration(input: &str) -> Result<Duration, String> {
    let mut s = input.trim();
    if s.is_empty() {
        return Err("empty duration string".into());
    }

    let mut total = Duration::ZERO;

    while !s.is_empty() {
        let num_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        if num_end == 0 {
            return Err(format!(
                "invalid duration '{input}': expected number at '{s}'"
            ));
        }
        let value: u64 = s[..num_end]
            .parse()
            .map_err(|_| format!("invalid duration '{input}': numeric overflow"))?;
        s = s[num_end..].trim_start();

        let unit_end = s
            .find(|c: char| c.is_ascii_digit() || c.is_whitespace())
            .unwrap_or(s.len());
        if unit_end == 0 {
            return Err(format!("invalid duration '{input}': missing time unit"));
        }
        let unit = &s[..unit_end];
        s = s[unit_end..].trim_start();

        let part = match unit {
            "ns" | "nsec" | "nanos" | "nanosecond" | "nanoseconds" => Duration::from_nanos(value),
            "us" | "usec" | "µs" | "μs" | "microsecond" | "microseconds" => {
                Duration::from_micros(value)
            }
            "ms" | "msec" | "millis" | "millisecond" | "milliseconds" => {
                Duration::from_millis(value)
            }
            "s" | "sec" | "secs" | "second" | "seconds" => Duration::from_secs(value),
            "m" | "min" | "mins" | "minute" | "minutes" => {
                checked_secs(value, SECS_PER_MINUTE, input)?
            }
            "h" | "hr" | "hrs" | "hour" | "hours" => checked_secs(value, SECS_PER_HOUR, input)?,
            "d" | "day" | "days" => checked_secs(value, SECS_PER_DAY, input)?,
            "w" | "wk" | "wks" | "week" | "weeks" => checked_secs(value, SECS_PER_WEEK, input)?,
            "M" | "month" | "months" => checked_secs(value, SECS_PER_MONTH, input)?,
            "y" | "yr" | "yrs" | "year" | "years" => checked_secs(value, SECS_PER_YEAR, input)?,
            _ => {
                return Err(format!("invalid duration '{input}': unknown unit '{unit}'"));
            }
        };

        total = total
            .checked_add(part)
            .ok_or_else(|| format!("invalid duration '{input}': duration overflow"))?;
    }

    Ok(total)
}

/// Parse a Go `time.ParseDuration` string (including compound + fractional units such as
/// `"3h59m59s"`, `"15m30.5s"`, `"250ms"`, `"0"`). Rejects negative or malformed inputs.
#[cfg(feature = "pangolin")]
pub fn parse_go_duration(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    if s == "0" {
        return Some(Duration::ZERO);
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_nanos: u128 = 0;

    while i < bytes.len() {
        let int_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let int_end = i;
        let mut frac_start = i;
        let mut frac_end = i;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            frac_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            frac_end = i;
        }
        if int_end == int_start && frac_end == frac_start {
            return None;
        }

        let int_val: u128 = if int_end > int_start {
            std::str::from_utf8(&bytes[int_start..int_end])
                .ok()?
                .parse::<u128>()
                .ok()?
        } else {
            0
        };

        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = std::str::from_utf8(&bytes[unit_start..i]).ok()?;
        let mult: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            "d" => 86_400 * 1_000_000_000,
            _ => return None,
        };

        let int_ns = int_val.checked_mul(mult)?;
        total_nanos = total_nanos.checked_add(int_ns)?;

        if frac_end > frac_start {
            let mut frac_num: u128 = 0;
            let mut frac_den: u128 = 1;
            for &b in bytes[frac_start..frac_end].iter().take(9) {
                frac_num = frac_num * 10 + (b - b'0') as u128;
                frac_den *= 10;
            }
            let frac_ns = frac_num.saturating_mul(mult) / frac_den;
            total_nanos = total_nanos.checked_add(frac_ns)?;
        }
    }

    let secs = u64::try_from(total_nanos / 1_000_000_000).ok()?;
    let sub_nanos = (total_nanos % 1_000_000_000) as u32;
    Some(Duration::new(secs, sub_nanos))
}

fn checked_secs(value: u64, factor: u64, input: &str) -> Result<Duration, String> {
    value
        .checked_mul(factor)
        .map(Duration::from_secs)
        .ok_or_else(|| format!("invalid duration '{input}': duration overflow"))
}

/// Format a `Duration` as a compact human-readable string that round-trips through `parse_duration`.
pub fn format_duration(d: Duration) -> String {
    if d.is_zero() {
        return "0s".to_string();
    }

    let mut secs = d.as_secs();
    let nanos = d.subsec_nanos() as u64;
    let mut parts = Vec::new();

    for (unit_secs, suffix) in [
        (SECS_PER_DAY, "d"),
        (SECS_PER_HOUR, "h"),
        (SECS_PER_MINUTE, "m"),
        (1, "s"),
    ] {
        if secs >= unit_secs {
            let q = secs / unit_secs;
            secs %= unit_secs;
            parts.push(format!("{q}{suffix}"));
        }
    }

    if nanos > 0 {
        let ms = nanos / 1_000_000;
        let us = (nanos % 1_000_000) / 1_000;
        let ns = nanos % 1_000;
        if ms > 0 {
            parts.push(format!("{ms}ms"));
        }
        if us > 0 {
            parts.push(format!("{us}us"));
        }
        if ns > 0 {
            parts.push(format!("{ns}ns"));
        }
    }

    parts.join(" ")
}

/// Serde wrapper supporting both `Duration` and `Option<Duration>` via `#[serde(with = "duration_serde")]`.
pub struct Serde<T>(pub T);

pub fn serialize<T, S>(value: &T, serializer: S) -> Result<S::Ok, S::Error>
where
    for<'a> Serde<&'a T>: Serialize,
    S: Serializer,
{
    Serde(value).serialize(serializer)
}

pub fn deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    Serde<T>: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Serde::<T>::deserialize(deserializer).map(|s| s.0)
}

impl Serialize for Serde<&Duration> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format_duration(*self.0))
    }
}

impl Serialize for Serde<&Option<Duration>> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Some(d) => serializer.serialize_some(&Serde(d)),
            None => serializer.serialize_none(),
        }
    }
}

struct DurationVisitor;

impl Visitor<'_> for DurationVisitor {
    type Value = Duration;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a human-readable duration string such as \"50ms\", \"3s\", or \"1m 30s\"")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        parse_duration(value).map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for Serde<Duration> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(DurationVisitor).map(Serde)
    }
}

struct OptionDurationVisitor;

impl<'de> Visitor<'de> for OptionDurationVisitor {
    type Value = Option<Duration>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an optional human-readable duration string")
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(DurationVisitor).map(Some)
    }
}

impl<'de> Deserialize<'de> for Serde<Option<Duration>> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_option(OptionDurationVisitor)
            .map(Serde)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_compound_durations() {
        assert_eq!(parse_duration("0s").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("500ns").unwrap(), Duration::from_nanos(500));
        assert_eq!(parse_duration("250us").unwrap(), Duration::from_micros(250));
        assert_eq!(parse_duration("250µs").unwrap(), Duration::from_micros(250));
        assert_eq!(parse_duration("50ms").unwrap(), Duration::from_millis(50));
        assert_eq!(parse_duration("3s").unwrap(), Duration::from_secs(3));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("12h").unwrap(), Duration::from_secs(43_200));
        assert_eq!(parse_duration("2d").unwrap(), Duration::from_secs(172_800));
        assert_eq!(parse_duration("1w").unwrap(), Duration::from_secs(604_800));
        assert_eq!(parse_duration("1m 30s").unwrap(), Duration::from_secs(90));
        assert_eq!(
            parse_duration("1h30m500ms").unwrap(),
            Duration::from_secs(5400) + Duration::from_millis(500)
        );
        assert_eq!(
            parse_duration("  10 secs  ").unwrap(),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn rejects_invalid_durations() {
        assert!(parse_duration("").is_err());
        assert!(parse_duration("   ").is_err());
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("s").is_err());
        assert!(parse_duration("-5s").is_err());
        assert!(parse_duration("5x").is_err());
        assert!(parse_duration("99999999999999999999y").is_err());
    }

    #[test]
    fn format_and_parse_roundtrip() {
        for d in [
            Duration::ZERO,
            Duration::from_nanos(42),
            Duration::from_micros(750),
            Duration::from_millis(50),
            Duration::from_secs(3),
            Duration::from_secs(90),
            Duration::from_secs(43_200),
            Duration::from_secs(90_061) + Duration::from_nanos(12_345_678),
        ] {
            let formatted = format_duration(d);
            assert_eq!(
                parse_duration(&formatted).unwrap(),
                d,
                "formatted={formatted}"
            );
        }
    }

    #[cfg(feature = "pangolin")]
    #[test]
    fn parse_go_duration_rejects_malformed_sign_and_bare_dot() {
        assert_eq!(parse_go_duration("+"), None);
        assert_eq!(parse_go_duration("-"), None);
        assert_eq!(parse_go_duration("."), None);
        assert_eq!(parse_go_duration(".s"), None);
        assert_eq!(parse_go_duration("+.s"), None);
        assert_eq!(parse_go_duration("+0"), Some(Duration::ZERO));
        assert_eq!(parse_go_duration(".5s"), Some(Duration::from_millis(500)));
        assert_eq!(
            parse_go_duration("15m30.5s"),
            Some(Duration::new(930, 500_000_000))
        );
        // Seconds exceeding u64::MAX must return None instead of silently clamping
        assert_eq!(parse_go_duration("18446744073709551616s"), None);
    }
}
