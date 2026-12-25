use crate::cluster::store::L2;
use crate::cluster::{id_hash, ClusterHandle, RedisStore};
use crate::util::hex_encode;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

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
    let encoded = serde_json::to_vec(&payload).ok()?;
    if encoded.len() > MAX_L2_INTROSPECTION_BYTES {
        return None;
    }
    Some(Bytes::from(encoded))
}

/// Maximum allowed L2 Redis introspection cache payload size (64 KiB).
const MAX_L2_INTROSPECTION_BYTES: usize = 64 * 1024;

fn decode_value(raw: &[u8]) -> Option<(bool, Arc<serde_json::Map<String, Value>>)> {
    let decoded: DecodedIntrospection = serde_json::from_slice(raw).ok()?;
    let claims = if decoded.active {
        Arc::new(decoded.claims)
    } else {
        Arc::new(serde_json::Map::new())
    };
    Some((decoded.active, claims))
}

/// Shared Redis-backed L2 OAuth2 token introspection cache, scoped by how the server is asked and for how
/// long its answers count.
///
/// Keys are derived exclusively from SHA-256 token hashes; raw bearer tokens are never stored.
pub struct ClusterIntrospectionCache {
    store: Arc<RedisStore>,
    id: String,
}

impl ClusterIntrospectionCache {
    pub fn new(
        handle: &Arc<ClusterHandle>,
        cfg: &crate::config::IntrospectionAuthConfig,
    ) -> Arc<Self> {
        use sha2::{Digest, Sha256};

        let secret_hash: [u8; 32] = Sha256::digest(cfg.client_secret.as_bytes()).into();
        let auth_mode: &[u8] = match cfg.client_auth {
            crate::config::IntrospectionClientAuth::Basic => b"basic",
            crate::config::IntrospectionClientAuth::Post => b"post",
        };
        let hint_bytes: &[u8] = cfg
            .token_type_hint
            .as_deref()
            .map(str::as_bytes)
            .unwrap_or(b"");
        let id = id_hash(&[
            cfg.url.as_bytes(),
            cfg.client_id.as_bytes(),
            &secret_hash,
            auth_mode,
            hint_bytes,
            // An entry lives as long as whoever wrote it allows. Others may want to ask again earlier, so
            // that a revoked token is not accepted for longer.
            &cfg.cache_ttl.as_nanos().to_be_bytes(),
            &cfg.negative_cache_ttl.as_nanos().to_be_bytes(),
        ]);
        Arc::new(Self {
            store: Arc::clone(&handle.store),
            id,
        })
    }

    fn redis_key(&self, token_hash: &[u8; 32]) -> String {
        let suffix = format!(":{}", hex_encode(token_hash));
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
        let key = || self.redis_key(token_hash);
        let found =
            self.store
                .get_l2_with_fallback(L2::Introspection, key, MAX_L2_INTROSPECTION_BYTES);
        let (raw, remaining_ttl) = found.await?;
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
        self.store.put_l2_detached(
            L2::Introspection,
            || self.redis_key(token_hash),
            || encode_value(active, claims),
            MAX_L2_INTROSPECTION_BYTES,
            ttl,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClusterConfig, ClusterRedisConfig};
    use crate::metrics::Metrics;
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
        let intro_cfg = crate::config::IntrospectionAuthConfig {
            url: "https://idp.example/introspect".to_string(),
            client_id: "gw".to_string(),
            client_secret: "secret-v1".to_string(),
            client_auth: crate::config::IntrospectionClientAuth::Basic,
            token_type_hint: Some("access_token".to_string()),
            timeout: Duration::from_secs(3),
            cache_ttl: Duration::from_secs(60),
            cache_max_entries: 1000,
            negative_cache_ttl: Duration::from_secs(5),
            header: "Authorization".to_string(),
            propagate_claims: Default::default(),
            circuit_breaker: None,
        };
        let cache = ClusterIntrospectionCache::new(&handle, &intro_cfg);
        let raw_token = "super-secret-bearer-token";
        let hash: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();

        let key = cache.redis_key(&hash);
        let secret_hash: [u8; 32] = Sha256::digest(b"secret-v1").into();
        let expected_id = id_hash(&[
            b"https://idp.example/introspect",
            b"gw",
            &secret_hash,
            b"basic",
            b"access_token",
            &60_000_000_000u128.to_be_bytes(),
            &5_000_000_000u128.to_be_bytes(),
        ]);
        assert_eq!(key, format!("p:ic:{{{expected_id}}}:{}", hex_encode(&hash)));
        assert!(!key.contains(raw_token));
        assert!(!key.contains("secret-v1"));

        // Rotating client_secret, changing client_auth, or changing token_type_hint must produce
        // distinct L2 Redis key namespaces (prevents collisions and stale secret reuse).
        let mut rotated = intro_cfg.clone();
        rotated.client_secret = "secret-v2".to_string();
        assert_ne!(
            ClusterIntrospectionCache::new(&handle, &rotated).redis_key(&hash),
            key
        );

        let mut other_hint = intro_cfg.clone();
        other_hint.token_type_hint = Some("refresh_token".to_string());
        assert_ne!(
            ClusterIntrospectionCache::new(&handle, &other_hint).redis_key(&hash),
            key
        );

        for (cache_ttl, negative_cache_ttl) in [(600, 5), (60, 50)] {
            let mut other_ttl = intro_cfg.clone();
            other_ttl.cache_ttl = Duration::from_secs(cache_ttl);
            other_ttl.negative_cache_ttl = Duration::from_secs(negative_cache_ttl);
            let other = ClusterIntrospectionCache::new(&handle, &other_ttl);
            assert_ne!(other.redis_key(&hash), key);
        }

        let mut post_auth = intro_cfg;
        post_auth.client_auth = crate::config::IntrospectionClientAuth::Post;
        assert_ne!(
            ClusterIntrospectionCache::new(&handle, &post_auth).redis_key(&hash),
            key
        );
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
