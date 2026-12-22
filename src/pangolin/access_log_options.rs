//! Traefik `accessLog` output format, filters, and field selection.

use http::header::{HeaderMap, HeaderName};
use std::collections::HashMap;
use std::time::Duration;

const REDACTED: &str = "REDACTED";
const MAX_HEADER_VALUE_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessLogFormat {
    #[default]
    Json,
    /// Traefik's extended Common Log Format.
    Common,
}

impl AccessLogFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "common" => Ok(Self::Common),
            other => Err(format!(
                "unsupported access log format '{other}' (expected json or common)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldMode {
    Keep,
    Drop,
    Redact,
}

impl FieldMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "keep" => Ok(Self::Keep),
            "drop" => Ok(Self::Drop),
            "redact" => Ok(Self::Redact),
            other => Err(format!(
                "invalid mode '{other}' (expected keep, drop, or redact)"
            )),
        }
    }
}

/// Parsed access log settings. `Default` reproduces Axle's fixed CrowdSec-compatible JSON fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessLogOptions {
    pub format: AccessLogFormat,
    pub status_ranges: Vec<(u16, u16)>,
    pub min_duration: Option<Duration>,
    pub only_retries: bool,
    pub fields_default: Option<FieldMode>,
    pub fields: HashMap<String, FieldMode>,
    pub headers_default: Option<FieldMode>,
    pub headers: HashMap<HeaderName, FieldMode>,
}

impl AccessLogOptions {
    /// Parse Traefik `filters.statusCodes` entries such as `200` or `300-302`.
    pub fn parse_status_range(raw: &str) -> Result<(u16, u16), String> {
        let (lo, hi) = raw.trim().split_once('-').unwrap_or((raw, raw));
        match (lo.trim().parse::<u16>(), hi.trim().parse::<u16>()) {
            (Ok(lo), Ok(hi)) if (100..=599).contains(&lo) && lo <= hi && hi <= 599 => Ok((lo, hi)),
            _ => Err(format!("invalid status code range '{raw}'")),
        }
    }

    /// Traefik keeps a line when any configured filter matches (all lines when none is set).
    #[inline]
    pub fn keeps(&self, status: u16, duration_ns: u64, retry_attempts: u32) -> bool {
        if self.status_ranges.is_empty() && self.min_duration.is_none() && !self.only_retries {
            return true;
        }
        self.status_ranges
            .iter()
            .any(|&(lo, hi)| (lo..=hi).contains(&status))
            || (self.only_retries && retry_attempts > 0)
            || self
                .min_duration
                .is_some_and(|min| u128::from(duration_ns) > min.as_nanos())
    }

    #[inline]
    pub fn customizes_fields(&self) -> bool {
        self.fields_default.is_some()
            || !self.fields.is_empty()
            || self.headers_default.is_some()
            || !self.headers.is_empty()
    }

    #[inline]
    pub fn field_mode(&self, name: &str) -> FieldMode {
        self.fields
            .get(name)
            .copied()
            .or(self.fields_default)
            .unwrap_or(FieldMode::Keep)
    }

    /// Mode for a header. Credential headers are never written verbatim, even with `keep`.
    fn header_mode(&self, name: &HeaderName) -> FieldMode {
        let mode = self
            .headers
            .get(name)
            .copied()
            .or(self.headers_default)
            .unwrap_or(FieldMode::Drop);
        let sensitive = super::traefik_api::sanitize::is_sensitive_header_name(name.as_str());
        match mode {
            FieldMode::Keep if sensitive => FieldMode::Redact,
            m => m,
        }
    }

    /// Apply field modes to a serialized log entry and add the selected request/response headers.
    pub fn customize(
        &self,
        entry: &mut serde_json::Map<String, serde_json::Value>,
        request: &HeaderMap,
        response: &HeaderMap,
    ) {
        let customize_headers = self.headers_default.is_some() || !self.headers.is_empty();
        entry.retain(|key, _| {
            if matches!(key.as_str(), "level" | "msg" | "time") {
                return true;
            }
            if key.starts_with("request_") || key.starts_with("downstream_") {
                return !customize_headers;
            }
            self.field_mode(key) != FieldMode::Drop
        });
        for (key, mode) in &self.fields {
            if *mode == FieldMode::Redact {
                if let Some(v) = entry.get_mut(key) {
                    *v = REDACTED.into();
                }
            }
        }
        if !customize_headers {
            return;
        }
        for (prefix, headers) in [("request_", request), ("downstream_", response)] {
            for name in headers.keys() {
                let value = match self.header_mode(name) {
                    FieldMode::Drop => continue,
                    FieldMode::Redact => REDACTED.to_string(),
                    FieldMode::Keep => {
                        let joined = headers
                            .get_all(name)
                            .iter()
                            .map(|v| String::from_utf8_lossy(v.as_bytes()))
                            .collect::<Vec<_>>()
                            .join(", ");
                        // `Referer` / `Location` style URLs can carry session tokens.
                        let safe = super::access_log::redact_header_value(name, &joined);
                        super::access_log::truncate_log_field(&safe, MAX_HEADER_VALUE_BYTES)
                            .to_string()
                    }
                };
                entry.insert(format!("{prefix}{}", canonical_header(name)), value.into());
            }
        }
    }
}

/// Go-style canonical header casing (`user-agent` -> `User-Agent`), as Traefik logs it.
fn canonical_header(name: &HeaderName) -> String {
    let mut upper = true;
    name.as_str()
        .chars()
        .map(|c| {
            let out = if upper { c.to_ascii_uppercase() } else { c };
            upper = c == '-';
            out
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_match_any_condition() {
        let none = AccessLogOptions::default();
        assert!(none.keeps(200, 0, 0));
        let opts = AccessLogOptions {
            status_ranges: vec![
                AccessLogOptions::parse_status_range("500-599").unwrap(),
                AccessLogOptions::parse_status_range("404").unwrap(),
            ],
            min_duration: Some(Duration::from_millis(10)),
            only_retries: true,
            ..Default::default()
        };
        assert!(opts.keeps(503, 0, 0) && opts.keeps(404, 0, 0));
        assert!(opts.keeps(200, 11_000_000, 0) && opts.keeps(200, 0, 1));
        assert!(!opts.keeps(200, 10_000_000, 0));
        for bad in ["", "600", "500-400", "abc", "99"] {
            assert!(AccessLogOptions::parse_status_range(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn field_and_header_modes_never_leak_credentials() {
        let opts = AccessLogOptions {
            fields: [
                ("ClientHost".to_string(), FieldMode::Redact),
                ("RequestPath".to_string(), FieldMode::Drop),
            ]
            .into(),
            headers_default: Some(FieldMode::Keep),
            headers: [(HeaderName::from_static("x-noise"), FieldMode::Drop)].into(),
            ..Default::default()
        };
        let mut entry = serde_json::json!({
            "ClientHost": "10.0.0.1", "RequestPath": "/x", "RouterName": "r",
            "request_User-Agent": "stale", "level": "info"
        })
        .as_object()
        .unwrap()
        .clone();
        let mut req = HeaderMap::new();
        let agent = "Bot/1.0 (+https://bot.example/; me@bot.example)";
        req.insert("user-agent", agent.parse().unwrap());
        req.insert("authorization", "Bearer hunter2".parse().unwrap());
        req.insert("x-auth-key", "hunter2".parse().unwrap());
        req.insert("apikey", "hunter2".parse().unwrap());
        req.insert("x-noise", "1".parse().unwrap());
        for _ in 0..2 {
            req.append("x-proxy", "u:hunter2@proxy:3128".parse().unwrap());
        }
        req.insert(
            "referer",
            "https://a.example.com/?token=hunter2".parse().unwrap(),
        );
        let mut resp = HeaderMap::new();
        resp.insert("set-cookie", "sid=hunter2".parse().unwrap());
        opts.customize(&mut entry, &req, &resp);
        assert_eq!(entry["ClientHost"], REDACTED);
        assert!(!entry.contains_key("RequestPath"));
        assert_eq!(entry["RouterName"], "r");
        assert_eq!(entry["request_User-Agent"], agent);
        assert_eq!(entry["request_Authorization"], REDACTED);
        assert_eq!(entry["downstream_Set-Cookie"], REDACTED);
        assert_eq!(entry["request_X-Proxy"], "[REDACTED]@proxy:3128");
        assert!(!entry.contains_key("request_X-Noise"));
        assert!(!serde_json::to_string(&entry).unwrap().contains("hunter2"));
    }
}
