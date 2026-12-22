//! Parses the polled `@http` document, rejecting oversized strings up front. Names and values in
//! it are referenced by any number of routers, so a single huge string would otherwise be
//! multiplied across compiled routes, error lists, and logs.

use crate::pangolin::traefik_types::TraefikDynamicConfig;
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};

const MAX_STRING_BYTES: usize = 16 * 1024;
/// For fields holding inline certificates, which may be whole CA bundles.
const MAX_PEM_BYTES: usize = 512 * 1024;

/// What a value is, as far as the limits are concerned. Certificate fields are recognized by
/// their shape or parent too, so an HTTP header of the same name keeps the ordinary limit.
#[derive(Clone, Copy, PartialEq)]
enum Value {
    Other,
    /// `rootCAs` / `caFiles`: only list entries are certificates.
    CaList,
    Certificate,
    /// `plugin`: plugin names mapped to their settings.
    Plugins,
    PluginSettings,
}

impl Value {
    fn child(self, key: &str) -> Self {
        let is = |name: &str| key.eq_ignore_ascii_case(name);
        if is("rootCAs") || is("caFiles") {
            Self::CaList
        } else if is("plugin") {
            Self::Plugins
        } else if self == Self::Plugins {
            Self::PluginSettings
        } else if self == Self::PluginSettings && is("crowdsecLapiTLSCertificateAuthority") {
            Self::Certificate
        } else {
            Self::Other
        }
    }
}

pub(crate) fn parse_remote_config(json: &[u8]) -> Result<TraefikDynamicConfig, String> {
    let mut walker = serde_json::Deserializer::from_slice(json);
    Value::Other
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
            if self == Self::Certificate {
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
        let item = match self {
            Self::CaList => Self::Certificate,
            _ => Self::Other,
        };
        while seq.next_element_seed(item)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(value) = map.next_key_seed(Key { parent: self })? {
            map.next_value_seed(value)?;
        }
        Ok(())
    }
}

/// Checks an object key and picks the limit for its value.
struct Key {
    parent: Value,
}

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
        Ok(self.parent.child(s))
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
            serde_json::json!({"headers": {"customRequestHeaders": {"caFiles": long}}}),
            serde_json::json!({"plugin": {"headers": {"customRequestHeaders": {
                "crowdsecLapiTLSCertificateAuthority": long
            }}}}),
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

    #[test]
    fn certificate_fields_have_their_own_limit() {
        let docs = |len: usize| {
            let pem = "A".repeat(len);
            [
                serde_json::json!({"tcp": {"serversTransports": {"t": {"tls": {"rootCAs": [pem]}}}}}),
                serde_json::json!({"http": {"serversTransports": {"plugin": {"rootCAs": [pem]}}}}),
                serde_json::json!({"tls": {"options": {"o": {"clientAuth": {"caFiles": [pem]}}}}}),
                serde_json::json!({"http": {"middlewares": {"plugin": {"plugin": {"crowdsec": {
                    "crowdsecLapiTlsCertificateAuthority": pem
                }}}}}}),
            ]
        };
        for json in docs(MAX_PEM_BYTES) {
            parse_remote_config(json.to_string().as_bytes()).unwrap();
        }
        for json in docs(MAX_PEM_BYTES + 1) {
            let err = parse_remote_config(json.to_string().as_bytes()).unwrap_err();
            assert!(err.contains("exceeds the 524288-byte limit"), "{err}");
        }
    }
}
