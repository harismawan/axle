use crate::config::{ApiKeyAuthConfig, AuthConfig, ConfigError, JwtAuthConfig};
use crate::proxy::client::UpstreamClient;
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::warn;

pub struct CompiledAuth {
    api_key: Option<CompiledApiKey>,
    jwt: Option<CompiledJwt>,
    propagated_header_names: Vec<HeaderName>,
}

struct CompiledApiKey {
    header: HeaderName,
    keys: HashSet<String>,
}

enum JwtKeySource {
    Static(DecodingKey),
    Jwks(JwksCache),
}

struct JwksSnapshot {
    keys_by_kid: HashMap<String, DecodingKey>,
    fallback_key: Option<DecodingKey>,
    fetched_at: Option<Instant>,
}

struct JwksCache {
    url: String,
    refresh_interval: Duration,
    snapshot: ArcSwap<JwksSnapshot>,
    refresh_lock: Mutex<()>,
}

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

impl JwksCache {
    fn new(url: String, refresh_interval: Duration) -> Self {
        Self {
            url,
            refresh_interval,
            snapshot: ArcSwap::from_pointee(JwksSnapshot {
                keys_by_kid: HashMap::new(),
                fallback_key: None,
                fetched_at: None,
            }),
            refresh_lock: Mutex::new(()),
        }
    }

    async fn resolve_key(&self, kid: Option<&str>, client: &UpstreamClient) -> Option<DecodingKey> {
        // Fast lock-free read path
        let snap = self.snapshot.load();
        let is_fresh = snap
            .fetched_at
            .is_some_and(|t| t.elapsed() < self.refresh_interval);

        if is_fresh {
            if let Some(key) = Self::lookup(&snap, kid) {
                return Some(key);
            }
        }

        // Slow path: serialize refresh to prevent thundering herd
        let _guard = self.refresh_lock.lock().await;

        // Re-check after acquiring lock in case another task just refreshed
        let snap2 = self.snapshot.load();
        let recently_fetched = snap2
            .fetched_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(5));
        if let Some(key) = Self::lookup(&snap2, kid) {
            if snap2
                .fetched_at
                .is_some_and(|t| t.elapsed() < self.refresh_interval)
            {
                return Some(key);
            }
        }
        // Cooldown prevents refresh storms on bogus/attacker-supplied `kid`
        if recently_fetched {
            return Self::lookup(&snap2, kid);
        }

        if let Err(err) = self.fetch_and_store(client).await {
            warn!(jwks_url = %self.url, error = %err, "failed to refresh JWKS");
        }

        let updated = self.snapshot.load();
        Self::lookup(&updated, kid)
    }

    fn lookup(snap: &JwksSnapshot, kid: Option<&str>) -> Option<DecodingKey> {
        if let Some(id) = kid {
            if let Some(k) = snap.keys_by_kid.get(id) {
                return Some(k.clone());
            }
        }
        if snap.keys_by_kid.len() == 1 && kid.is_none() {
            return snap.keys_by_kid.values().next().cloned();
        }
        snap.fallback_key.clone()
    }

    async fn fetch_and_store(&self, client: &UpstreamClient) -> Result<(), String> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(&self.url)
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("invalid jwks request: {e}"))?;

        let resp = tokio::time::timeout(Duration::from_secs(5), client.request(req))
            .await
            .map_err(|_| "jwks request timed out".to_string())?
            .map_err(|e| format!("jwks request failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("jwks returned HTTP {}", resp.status().as_u16()));
        }

        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("failed reading jwks body: {e}"))?
            .to_bytes();

        let doc: JwksDocument =
            serde_json::from_slice(&body).map_err(|e| format!("invalid jwks JSON: {e}"))?;

        let mut map = HashMap::with_capacity(doc.keys.len());
        let mut fallback = None;

        for entry in doc.keys {
            let parsed = match entry.kty.as_str() {
                "RSA" => match (entry.n.as_deref(), entry.e.as_deref()) {
                    (Some(n), Some(e)) => DecodingKey::from_rsa_components(n, e).ok(),
                    _ => None,
                },
                "EC" => match (entry.x.as_deref(), entry.y.as_deref()) {
                    (Some(x), Some(y)) => DecodingKey::from_ec_components(x, y).ok(),
                    _ => None,
                },
                _ => None,
            };

            if let Some(key) = parsed {
                if fallback.is_none() {
                    fallback = Some(key.clone());
                }
                if let Some(kid) = entry.kid {
                    map.insert(kid, key);
                }
            }
        }

        self.snapshot.store(Arc::new(JwksSnapshot {
            keys_by_kid: map,
            fallback_key: fallback,
            fetched_at: Some(Instant::now()),
        }));
        Ok(())
    }
}

struct CompiledJwt {
    header: HeaderName,
    key_source: JwtKeySource,
    validation: Validation,
    propagate_claims: Vec<(String, HeaderName)>,
}

#[derive(Deserialize)]
struct EmptyClaims {}

impl CompiledAuth {
    pub fn compile(cfg: &AuthConfig) -> Result<Self, ConfigError> {
        let api_key = match &cfg.api_key {
            Some(ak) => Some(CompiledApiKey::compile(ak)?),
            None => None,
        };
        let jwt = match &cfg.jwt {
            Some(j) => Some(CompiledJwt::compile(j)?),
            None => None,
        };
        let propagated_header_names = jwt
            .as_ref()
            .map(|j| j.propagate_claims.iter().map(|(_, h)| h.clone()).collect())
            .unwrap_or_default();
        Ok(Self {
            api_key,
            jwt,
            propagated_header_names,
        })
    }

    /// Returns all header names configured as targets of JWT claim propagation.
    #[inline]
    pub fn propagated_header_names(&self) -> &[HeaderName] {
        &self.propagated_header_names
    }

    /// Validates incoming request headers. On success, returns any extra headers
    /// propagated from validated JWT claims.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        client: &UpstreamClient,
    ) -> Result<Vec<(HeaderName, HeaderValue)>, &'static str> {
        if let Some(ak) = &self.api_key {
            let val = headers
                .get(&ak.header)
                .and_then(|v| v.to_str().ok())
                .ok_or("missing API key")?;
            if !ak.keys.contains(val) {
                return Err("invalid API key");
            }
        }

        let mut propagated = Vec::new();
        if let Some(jwt) = &self.jwt {
            let raw = headers
                .get(&jwt.header)
                .and_then(|v| v.to_str().ok())
                .ok_or("missing authorization token")?;

            let token = raw
                .strip_prefix("Bearer ")
                .or_else(|| raw.strip_prefix("bearer "))
                .unwrap_or(raw)
                .trim();

            if token.is_empty() {
                return Err("empty bearer token");
            }

            let decoding_key = match &jwt.key_source {
                JwtKeySource::Static(k) => k.clone(),
                JwtKeySource::Jwks(cache) => {
                    let header = jsonwebtoken::decode_header(token)
                        .map_err(|_| "malformed JWT header")?;
                    cache
                        .resolve_key(header.kid.as_deref(), client)
                        .await
                        .ok_or("no matching JWKS key found")?
                }
            };

            if jwt.propagate_claims.is_empty() {
                // Zero-allocation fast path: skip deserializing claims into HashMap<String, Value>
                jsonwebtoken::decode::<EmptyClaims>(token, &decoding_key, &jwt.validation)
                    .map_err(|_| "invalid or expired JWT")?;
            } else {
                let token_data = jsonwebtoken::decode::<HashMap<String, Value>>(
                    token,
                    &decoding_key,
                    &jwt.validation,
                )
                .map_err(|_| "invalid or expired JWT")?;

                for (claim_key, target_header) in &jwt.propagate_claims {
                    if let Some(claim_val) = token_data.claims.get(claim_key) {
                        let s = match claim_val {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        if let Ok(hv) = HeaderValue::from_str(&s) {
                            propagated.push((target_header.clone(), hv));
                        }
                    }
                }
            }
        }

        Ok(propagated)
    }
}

impl CompiledApiKey {
    fn compile(cfg: &ApiKeyAuthConfig) -> Result<Self, ConfigError> {
        let header = HeaderName::from_bytes(cfg.header.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid api_key header: {e}")))?;
        let keys = cfg.keys.iter().cloned().collect();
        Ok(Self { header, keys })
    }
}

impl CompiledJwt {
    fn compile(cfg: &JwtAuthConfig) -> Result<Self, ConfigError> {
        let header = HeaderName::from_bytes(cfg.header.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid jwt header: {e}")))?;

        let alg = match cfg.algorithm.to_uppercase().as_str() {
            "HS256" => Algorithm::HS256,
            "HS384" => Algorithm::HS384,
            "HS512" => Algorithm::HS512,
            "RS256" => Algorithm::RS256,
            "RS384" => Algorithm::RS384,
            "RS512" => Algorithm::RS512,
            "ES256" => Algorithm::ES256,
            "ES384" => Algorithm::ES384,
            other => {
                return Err(ConfigError::Compile(format!(
                    "unsupported JWT algorithm: {other}"
                )))
            }
        };

        let key_source = if let Some(jwks_url) = &cfg.jwks_url {
            JwtKeySource::Jwks(JwksCache::new(jwks_url.clone(), cfg.jwks_refresh_interval))
        } else {
            let secret = cfg
                .secret
                .as_deref()
                .ok_or_else(|| ConfigError::Compile("jwt requires secret or jwks_url".into()))?;
            let decoding_key = match alg {
                Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512 => {
                    DecodingKey::from_secret(secret.as_bytes())
                }
                Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => {
                    DecodingKey::from_rsa_pem(secret.as_bytes()).map_err(|e| {
                        ConfigError::Compile(format!("invalid RSA public key PEM: {e}"))
                    })?
                }
                Algorithm::ES256 | Algorithm::ES384 => {
                    DecodingKey::from_ec_pem(secret.as_bytes()).map_err(|e| {
                        ConfigError::Compile(format!("invalid EC public key PEM: {e}"))
                    })?
                }
                _ => unreachable!(),
            };
            JwtKeySource::Static(decoding_key)
        };

        let mut validation = Validation::new(alg);
        validation.validate_nbf = true;
        if let Some(iss) = &cfg.issuer {
            validation.set_issuer(&[iss]);
        }
        if let Some(aud) = &cfg.audience {
            validation.set_audience(aud);
        } else {
            validation.validate_aud = false;
        }

        let mut propagate_claims = Vec::with_capacity(cfg.propagate_claims.len());
        for (claim, hdr) in &cfg.propagate_claims {
            let hn = HeaderName::from_bytes(hdr.as_bytes()).map_err(|e| {
                ConfigError::Compile(format!("invalid propagate_claims header '{hdr}': {e}"))
            })?;
            propagate_claims.push((claim.clone(), hn));
        }

        Ok(Self {
            header,
            key_source,
            validation,
            propagate_claims,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use crate::proxy::client::build_upstream_client;
    use jsonwebtoken::{EncodingKey, Header};
    use serde::Serialize;

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        exp: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        nbf: Option<usize>,
    }

    #[tokio::test]
    async fn jwt_validates_nbf_claim() {
        let secret = "0123456789abcdef0123456789abcdef";
        let cfg = AuthConfig {
            disabled: false,
            api_key: None,
            jwt: Some(JwtAuthConfig {
                secret: Some(secret.to_string()),
                jwks_url: None,
                jwks_refresh_interval: Duration::from_secs(300),
                algorithm: "HS256".to_string(),
                header: "Authorization".to_string(),
                issuer: None,
                audience: None,
                propagate_claims: HashMap::new(),
            }),
        };
        let auth = CompiledAuth::compile(&cfg).unwrap();
        let client = build_upstream_client(&ServerConfig::default());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize;

        // Future nbf (beyond default leeway) must be rejected
        let future_token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &TestClaims {
                sub: "alice".into(),
                exp: now + 3600,
                nbf: Some(now + 600),
            },
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {future_token}")).unwrap(),
        );
        assert!(auth.authenticate(&hdrs, &client).await.is_err());

        // Past nbf must succeed
        let valid_token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &TestClaims {
                sub: "alice".into(),
                exp: now + 3600,
                nbf: Some(now.saturating_sub(10)),
            },
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap();
        hdrs.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {valid_token}")).unwrap(),
        );
        assert!(auth.authenticate(&hdrs, &client).await.is_ok());

        // Absent nbf must still succeed
        let no_nbf_token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &TestClaims {
                sub: "alice".into(),
                exp: now + 3600,
                nbf: None,
            },
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap();
        hdrs.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {no_nbf_token}")).unwrap(),
        );
        assert!(auth.authenticate(&hdrs, &client).await.is_ok());
    }
}
