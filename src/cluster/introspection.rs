use crate::cluster::{id_hash, ClusterHandle, RedisStore};
use crate::metrics::Metrics;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

#[derive(Serialize)]
struct EncodedIntrospection<'a> {
    active: bool,
    claims: &'a serde_json::Map<String, Value>,
}

#[derive(Deserialize)]
struct DecodedIntrospection {
    active: bool,
    #[serde(default)]
    claims: serde_json::Map<String, Value>,
}

fn encode_value(active: bool, claims: Option<&serde_json::Map<String, Value>>) -> Option<Bytes> {
    let empty;
    let claims_ref = if active {
        match claims {
            Some(c) => c,
            None => {
                empty = serde_json::Map::new();
                &empty
            }
        }
    } else {
        empty = serde_json::Map::new();
        &empty
    };
    let payload = EncodedIntrospection {
        active,
        claims: claims_ref,
    };
    serde_json::to_vec(&payload).ok().map(Bytes::from)
}

fn decode_value(raw: &[u8]) -> Option<(bool, Arc<serde_json::Map<String, Value>>)> {
    let decoded: DecodedIntrospection = serde_json::from_slice(raw).ok()?;
    let claims = if decoded.active {
        Arc::new(decoded.claims)
    } else {
        Arc::new(serde_json::Map::new())
    };
    Some((decoded.active, claims))
}

/// Shared Redis-backed L2 OAuth2 token introspection cache scoped by `(url, client_id)`.
///
/// Keys are derived exclusively from SHA-256 token hashes; raw bearer tokens are never stored.
pub struct ClusterIntrospectionCache {
    store: Arc<RedisStore>,
    metrics: Arc<Metrics>,
    id: String,
}

impl ClusterIntrospectionCache {
    pub fn new(handle: &Arc<ClusterHandle>, url: &str, client_id: &str) -> Arc<Self> {
        let id = id_hash(&[url.as_bytes(), client_id.as_bytes()]);
        Arc::new(Self {
            store: Arc::clone(&handle.store),
            metrics: Arc::clone(&handle.metrics),
            id,
        })
    }

    fn redis_key(&self, token_hash: &[u8; 32]) -> String {
        let suffix = format!(":{}", hex_encode_32(token_hash));
        self.store.key("ic", &self.id, &suffix)
    }

    /// Fetch an introspection outcome and its remaining TTL from L2.
    ///
    /// Returns `None` on miss, expiry, malformed payload, or Redis unavailability
    /// (recording an `introspection` fallback metric on unavailability).
    pub async fn get(
        &self,
        token_hash: &[u8; 32],
    ) -> Option<(bool, Arc<serde_json::Map<String, Value>>, Duration)> {
        if !self.store.is_available() {
            self.metrics.inc_cluster_fallback("introspection");
            return None;
        }
        let redis_key = self.redis_key(token_hash);
        let (raw, remaining_ttl) = match self.store.get_with_pttl(&redis_key).await {
            Ok(Some(pair)) => pair,
            Ok(None) => return None,
            Err(_) => {
                self.metrics.inc_cluster_fallback("introspection");
                return None;
            }
        };
        let (active, claims) = decode_value(&raw)?;
        Some((active, claims, remaining_ttl))
    }

    /// Fire-and-forget write of an active or inactive introspection outcome to L2.
    /// Never blocks the request path; skips zero TTL entries.
    pub fn put_detached(
        &self,
        token_hash: &[u8; 32],
        active: bool,
        claims: Option<&serde_json::Map<String, Value>>,
        ttl: Duration,
    ) {
        if ttl.is_zero() {
            return;
        }
        if !self.store.is_available() {
            self.metrics.inc_cluster_fallback("introspection");
            return;
        }
        let Some(write_guard) = self.store.try_acquire_detached_write() else {
            self.metrics.inc_cluster_fallback("introspection");
            return;
        };
        let Some(encoded) = encode_value(active, claims) else {
            return;
        };
        let store = Arc::clone(&self.store);
        let metrics = Arc::clone(&self.metrics);
        let redis_key = self.redis_key(token_hash);

        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _write_guard = write_guard;
                if store.set_px(&redis_key, encoded, ttl).await.is_err() {
                    metrics.inc_cluster_fallback("introspection");
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClusterConfig, ClusterRedisConfig};
    use sha2::{Digest, Sha256};

    #[test]
    fn key_uses_ic_prefix_hash_tag_and_token_hash_hex() {
        let cfg = ClusterConfig {
            enabled: true,
            redis: ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".to_string(),
                key_prefix: "p:".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let handle = ClusterHandle::start(&cfg, Arc::new(Metrics::new())).unwrap();
        let cache = ClusterIntrospectionCache::new(&handle, "https://idp.example/introspect", "gw");
        let raw_token = "super-secret-bearer-token";
        let hash: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();

        let key = cache.redis_key(&hash);
        let expected_id = id_hash(&[b"https://idp.example/introspect", b"gw"]);
        assert_eq!(
            key,
            format!("p:ic:{{{expected_id}}}:{}", hex_encode_32(&hash))
        );
        assert!(!key.contains(raw_token));
    }

    #[test]
    fn json_codec_roundtrips_active_and_inactive_and_rejects_invalid() {
        let mut claims = serde_json::Map::new();
        claims.insert("active".to_string(), Value::Bool(true));
        claims.insert("sub".to_string(), Value::String("alice".to_string()));
        claims.insert("exp".to_string(), Value::from(1_900_000_000u64));

        let encoded = encode_value(true, Some(&claims)).expect("encode active");
        let parsed: Value = serde_json::from_slice(&encoded).expect("valid json");
        assert_eq!(parsed["active"], Value::Bool(true));
        assert_eq!(parsed["claims"]["sub"], Value::String("alice".to_string()));

        let (active, decoded_claims) = decode_value(&encoded).expect("decode active");
        assert!(active);
        assert_eq!(decoded_claims.as_ref(), &claims);

        // Inactive always produces empty claims on both encode and decode
        let encoded_inactive = encode_value(false, Some(&claims)).expect("encode inactive");
        let parsed_inactive: Value =
            serde_json::from_slice(&encoded_inactive).expect("valid inactive json");
        assert_eq!(parsed_inactive["active"], Value::Bool(false));
        assert_eq!(
            parsed_inactive["claims"],
            Value::Object(serde_json::Map::new())
        );

        let (active_in, decoded_in_claims) =
            decode_value(&encoded_inactive).expect("decode inactive");
        assert!(!active_in);
        assert!(decoded_in_claims.is_empty());

        // Even if Redis contains claims with active=false, decoder clears claims
        let dirty_inactive = br#"{"active":false,"claims":{"sub":"should-not-leak"}}"#;
        let (a2, c2) = decode_value(dirty_inactive).expect("decode dirty inactive");
        assert!(!a2);
        assert!(c2.is_empty());

        // Malformed or missing active field -> None
        assert!(decode_value(b"").is_none());
        assert!(decode_value(b"not json").is_none());
        assert!(decode_value(br#"{"claims":{}}"#).is_none());
    }
}
