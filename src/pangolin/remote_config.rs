//! Parses the polled `@http` document, rejecting oversized strings up front. Names and values in
//! it are referenced by any number of routers, so a single huge string would otherwise be
//! multiplied across compiled routes, error lists, and logs.

use crate::pangolin::traefik_types::TraefikDynamicConfig;
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};

const MAX_STRING_BYTES: usize = 16 * 1024;
/// Inline certificates may be whole CA bundles.
const MAX_PEM_BYTES: usize = 512 * 1024;

pub(crate) fn parse_remote_config(json: &[u8]) -> Result<TraefikDynamicConfig, String> {
    serde_json::from_slice::<BoundedStrings>(json).map_err(|e| e.to_string())?;
    serde_json::from_slice(json).map_err(|e| e.to_string())
}

/// Walks a document without storing it. Errors carry a position but never the value.
struct BoundedStrings;

impl<'de> Deserialize<'de> for BoundedStrings {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Walk)
    }
}

struct Walk;

fn check_len<E: Error>(s: &str, limit: usize) -> Result<BoundedStrings, E> {
    if s.len() > limit {
        return Err(E::custom(format_args!(
            "string of {} bytes exceeds the {limit}-byte limit",
            s.len()
        )));
    }
    Ok(BoundedStrings)
}

struct BoundedKey;

impl<'de> Deserialize<'de> for BoundedKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(WalkKey)
    }
}

struct WalkKey;

impl Visitor<'_> for WalkKey {
    type Value = BoundedKey;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object key")
    }

    fn visit_str<E: Error>(self, s: &str) -> Result<BoundedKey, E> {
        check_len(s, MAX_STRING_BYTES).map(|_| BoundedKey)
    }
}

impl<'de> Visitor<'de> for Walk {
    type Value = BoundedStrings;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E: Error>(self, s: &str) -> Result<BoundedStrings, E> {
        // Bundles may start with comments, which the certificate loader accepts too.
        let is_pem = s.len() > MAX_STRING_BYTES && s.contains("-----BEGIN ");
        check_len(
            s,
            if is_pem {
                MAX_PEM_BYTES
            } else {
                MAX_STRING_BYTES
            },
        )
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<BoundedStrings, E> {
        Ok(BoundedStrings)
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<BoundedStrings, E> {
        Ok(BoundedStrings)
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<BoundedStrings, E> {
        Ok(BoundedStrings)
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<BoundedStrings, E> {
        Ok(BoundedStrings)
    }

    fn visit_unit<E: Error>(self) -> Result<BoundedStrings, E> {
        Ok(BoundedStrings)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<BoundedStrings, A::Error> {
        while seq.next_element::<BoundedStrings>()?.is_some() {}
        Ok(BoundedStrings)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<BoundedStrings, A::Error> {
        while map.next_entry::<BoundedKey, BoundedStrings>()?.is_some() {}
        Ok(BoundedStrings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_strings_anywhere_without_echoing_them() {
        let long = "s3cret".repeat(4096);
        for json in [
            serde_json::json!({"http": {"routers": {"r": {"service": long}}}}),
            serde_json::json!({"http": {"services": {long.clone(): {}}}}),
            serde_json::json!({"unknown": [[{"x": long}]]}),
            serde_json::json!({"unknown": {format!("-----BEGIN {long}"): 1}}),
        ] {
            let err = parse_remote_config(json.to_string().as_bytes()).unwrap_err();
            assert!(err.contains("exceeds the 16384-byte limit"), "{err}");
            assert!(!err.contains("s3cret"), "{err}");
        }
    }

    #[test]
    fn accepts_ordinary_documents_and_ca_bundles() {
        let pem = format!(
            "# Issuer: Example\n-----BEGIN CERTIFICATE-----\n{}",
            "A".repeat(300 * 1024)
        );
        let json = serde_json::json!({"http": {
            "routers": {"r": {"rule": "Host(`a`)", "service": "s", "priority": 100, "tls": null}},
            "serversTransports": {"t": {"rootCAs": [pem], "insecureSkipVerify": false}}
        }});
        let cfg = parse_remote_config(json.to_string().as_bytes()).unwrap();
        assert_eq!(cfg.http.unwrap().routers["r"].priority, Some(100));
        assert!(parse_remote_config(b"{\"http\":").is_err());
        assert!(parse_remote_config(b"{} trailing").is_err());
    }
}
