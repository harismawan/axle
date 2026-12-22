//! Parses the polled `@http` document, rejecting oversized strings up front. Names and values in
//! it are referenced by any number of routers, so a single huge string would otherwise be
//! multiplied across compiled routes, error lists, and logs.

use crate::pangolin::traefik_types::TraefikDynamicConfig;
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};

const MAX_STRING_BYTES: usize = 16 * 1024;
/// For fields holding inline certificates, which may be whole CA bundles.
const MAX_PEM_BYTES: usize = 512 * 1024;
const PEM_FIELDS: [&str; 3] = ["rootCAs", "caFiles", "crowdsecLapiTLSCertificateAuthority"];

pub(crate) fn parse_remote_config(json: &[u8]) -> Result<TraefikDynamicConfig, String> {
    let mut walker = serde_json::Deserializer::from_slice(json);
    Value { is_pem: false }
        .deserialize(&mut walker)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(json).map_err(|e| e.to_string())
}

fn check_len<E: Error>(s: &str, limit: usize) -> Result<(), E> {
    if s.len() > limit {
        return Err(E::custom(format_args!(
            "string of {} bytes exceeds the {limit}-byte limit",
            s.len()
        )));
    }
    Ok(())
}

/// Walks a value without storing it. Errors carry a position but never the value.
#[derive(Clone, Copy)]
struct Value {
    is_pem: bool,
}

impl<'de> DeserializeSeed<'de> for Value {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Value {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E: Error>(self, s: &str) -> Result<(), E> {
        check_len(
            s,
            if self.is_pem {
                MAX_PEM_BYTES
            } else {
                MAX_STRING_BYTES
            },
        )
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(self)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(value) = map.next_key_seed(Key)? {
            map.next_value_seed(value)?;
        }
        Ok(())
    }
}

/// Checks an object key and picks the limit for its value.
struct Key;

impl<'de> DeserializeSeed<'de> for Key {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_str(self)
    }
}

impl Visitor<'_> for Key {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object key")
    }

    fn visit_str<E: Error>(self, s: &str) -> Result<Value, E> {
        check_len(s, MAX_STRING_BYTES)?;
        Ok(Value {
            is_pem: PEM_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(s)),
        })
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
            serde_json::json!({"tcp": {"serversTransports": {"t": {
                "dialTimeout": format!("-----BEGIN {long}")
            }}}}),
            serde_json::json!({"rootCAs": [{"x": long}]}),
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
