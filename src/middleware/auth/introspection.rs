use super::*;

const MAX_INTROSPECTION_BODY_BYTES: usize = 1024 * 1024;
const MAX_INTROSPECTION_IN_FLIGHT: usize = 1024;
const DEFAULT_INTROSPECTION_CB_MAX_ERRORS: u32 = 5;
const DEFAULT_INTROSPECTION_CB_TIMEOUT: Duration = Duration::from_secs(30);

fn form_urlencode(input: &str) -> String {
    crate::util::percent_encode_unreserved(input)
}

#[derive(Clone)]
pub(super) enum IntrospectionOutcome {
    Active(Arc<serde_json::Map<String, Value>>),
    Inactive,
    Unavailable(&'static str),
}

pub(super) enum IntrospectionOrigin {
    L2(Duration),
    Idp,
}

pub(super) struct IntrospectionCacheEntry {
    pub(super) active: bool,
    claims: Arc<serde_json::Map<String, Value>>,
    pub(super) expires_at: Instant,
    generation: u64,
}

pub(super) struct InFlightCleanup<'a> {
    pub(super) map: &'a FastShardedMap<[u8; 32], watch::Receiver<Option<IntrospectionOutcome>>>,
    pub(super) key: [u8; 32],
    pub(super) disarmed: bool,
}

impl<'a> InFlightCleanup<'a> {
    fn remove_now(&mut self) {
        if !self.disarmed {
            self.disarmed = true;
            self.map.remove(&self.key);
        }
    }
}

impl Drop for InFlightCleanup<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.map.remove(&self.key);
        }
    }
}

/// Bounded SHA-256 keyed cache, singleflight coalescer, and circuit breaker for
/// RFC 7662 OAuth2 token introspection. Raw tokens are never stored or logged.
pub struct IntrospectionCache {
    max_entries: usize,
    pub(super) entries: FastShardedMap<[u8; 32], IntrospectionCacheEntry>,
    eviction_order: SyncMutex<VecDeque<([u8; 32], u64)>>,
    next_generation: std::sync::atomic::AtomicU64,
    pub(super) in_flight: FastShardedMap<[u8; 32], watch::Receiver<Option<IntrospectionOutcome>>>,
    circuit_breaker: CircuitBreaker,
}

impl IntrospectionCache {
    pub fn new(max_entries: usize, cb_cfg: Option<&CircuitBreakerConfig>) -> Self {
        let cb = match cb_cfg {
            Some(c) => CircuitBreaker::from_config(c),
            None => CircuitBreaker::from_config(&CircuitBreakerConfig {
                max_errors: DEFAULT_INTROSPECTION_CB_MAX_ERRORS,
                timeout: DEFAULT_INTROSPECTION_CB_TIMEOUT,
                ..Default::default()
            }),
        };
        Self {
            max_entries: max_entries.max(1),
            entries: FastShardedMap::with_capacity(max_entries.min(1024)),
            eviction_order: SyncMutex::new(VecDeque::with_capacity(max_entries.min(1024))),
            next_generation: std::sync::atomic::AtomicU64::new(1),
            in_flight: FastShardedMap::with_capacity(64),
            circuit_breaker: cb,
        }
    }

    pub(super) fn insert(
        &self,
        key: [u8; 32],
        active: bool,
        claims: Arc<serde_json::Map<String, Value>>,
        expires_at: Instant,
    ) {
        let generation = self
            .next_generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let entry = IntrospectionCacheEntry {
            active,
            claims,
            expires_at,
            generation,
        };
        let mut order = self.eviction_order.lock();
        self.entries.insert(key, entry);
        order.push_back((key, generation));

        let now = Instant::now();
        while self.entries.len() > self.max_entries {
            let Some((oldest_key, oldest_gen)) = order.pop_front() else {
                break;
            };
            if oldest_gen == generation {
                // Never evict the entry we just inserted; keep it in the queue.
                order.push_back((oldest_key, oldest_gen));
                break;
            }
            self.entries
                .remove_if(&oldest_key, |_, e| e.generation == oldest_gen);
        }

        // Prevent unbounded queue growth from lazy expiry / repeated key refreshes,
        // and purge expired entries from `self.entries` as well so they never orphan.
        let max_queue = self.max_entries.saturating_mul(2).max(64);
        if order.len() > max_queue {
            order.retain(|(k, g)| {
                let status = self
                    .entries
                    .get(k)
                    .map(|e| (e.generation == *g, now < e.expires_at));
                match status {
                    Some((true, true)) => true,
                    Some((true, false)) => {
                        self.entries
                            .remove_if(k, |_, e| e.generation == *g && now >= e.expires_at);
                        false
                    }
                    _ => false,
                }
            });
        }
    }
}

pub(super) struct CompiledIntrospection {
    url: http::Uri,
    url_str: String,
    pub(super) header: HeaderName,
    basic_auth_header: Option<HeaderValue>,
    post_credentials_suffix: Option<String>,
    token_type_hint_suffix: Option<String>,
    timeout: Duration,
    cache_ttl: Duration,
    negative_cache_ttl: Duration,
    pub(super) propagate_claims: Vec<(String, HeaderName)>,
    cache: Arc<IntrospectionCache>,
    cluster: Option<Arc<ClusterIntrospectionCache>>,
    warn_throttle: crate::util::LogThrottle,
}

impl CompiledIntrospection {
    pub(super) fn compile(
        cfg: &IntrospectionAuthConfig,
        cache: Arc<IntrospectionCache>,
        cluster: Option<Arc<ClusterIntrospectionCache>>,
    ) -> Result<Self, ConfigError> {
        let redacted_url = crate::config::redact_url_userinfo(&cfg.url).into_owned();
        let url = cfg.url.parse::<http::Uri>().map_err(|e| {
            ConfigError::Compile(format!("invalid introspection url '{redacted_url}': {e}"))
        })?;
        let header = HeaderName::from_bytes(cfg.header.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid introspection header: {e}")))?;

        let (basic_auth_header, post_credentials_suffix) = match cfg.client_auth {
            IntrospectionClientAuth::Basic => {
                let raw = format!(
                    "{}:{}",
                    form_urlencode(&cfg.client_id),
                    form_urlencode(&cfg.client_secret)
                );
                let encoded = BASE64_STANDARD.encode(raw.as_bytes());
                let mut hv = HeaderValue::from_str(&format!("Basic {encoded}")).map_err(|e| {
                    ConfigError::Compile(format!("invalid introspection Basic auth header: {e}"))
                })?;
                hv.set_sensitive(true);
                (Some(hv), None)
            }
            IntrospectionClientAuth::Post => {
                let suffix = format!(
                    "&client_id={}&client_secret={}",
                    form_urlencode(&cfg.client_id),
                    form_urlencode(&cfg.client_secret)
                );
                (None, Some(suffix))
            }
        };

        let token_type_hint_suffix = cfg
            .token_type_hint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|h| format!("&token_type_hint={}", form_urlencode(h)));

        let propagate_claims = compile_propagate_claims(&cfg.propagate_claims)?;

        Ok(Self {
            url,
            url_str: redacted_url,
            header,
            basic_auth_header,
            post_credentials_suffix,
            token_type_hint_suffix,
            timeout: cfg.timeout,
            cache_ttl: cfg.cache_ttl,
            negative_cache_ttl: cfg.negative_cache_ttl,
            propagate_claims,
            cache,
            cluster,
            warn_throttle: crate::util::LogThrottle::new(30),
        })
    }

    pub(super) async fn introspect(
        &self,
        token: &str,
        client: &UpstreamClient,
    ) -> Result<Arc<serde_json::Map<String, Value>>, AuthError> {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();

        loop {
            // 1. Fast lock-free cache lookup
            let now = Instant::now();
            if let Some(entry) = self.cache.entries.get(&key) {
                if now < entry.expires_at {
                    return if entry.active {
                        Ok(Arc::clone(&entry.claims))
                    } else {
                        Err(AuthError::Unauthorized("inactive token"))
                    };
                }
            }
            self.cache
                .entries
                .remove_if(&key, |_, e| now >= e.expires_at);

            // 2. Singleflight coalescing: only one task performs the IdP call per token hash
            let role = self.cache.in_flight.with_entry(key, |entry| {
                use std::collections::hash_map::Entry;
                match entry {
                    Entry::Occupied(occ) => Ok(Err(occ.get().clone())),
                    Entry::Vacant(vac) => {
                        if self.cache.in_flight.len() >= MAX_INTROSPECTION_IN_FLIGHT {
                            return Err(AuthError::ServiceUnavailable(
                                "too many concurrent token introspection requests",
                            ));
                        }
                        let (tx, rx) = watch::channel(None);
                        vac.insert(rx);
                        Ok(Ok(tx))
                    }
                }
            })?;
            let leader_tx = match role {
                Ok(tx) => tx,
                Err(mut rx) => {
                    if rx.wait_for(|v| v.is_some()).await.is_ok() {
                        if let Some(outcome) = rx.borrow().clone() {
                            return match outcome {
                                IntrospectionOutcome::Active(claims) => Ok(claims),
                                IntrospectionOutcome::Inactive => {
                                    Err(AuthError::Unauthorized("inactive token"))
                                }
                                IntrospectionOutcome::Unavailable(msg) => {
                                    Err(AuthError::ServiceUnavailable(msg))
                                }
                            };
                        }
                    }
                    // Leader was cancelled before publishing; loop and retry cleanly
                    continue;
                }
            };

            let cleanup = InFlightCleanup {
                map: &self.cache.in_flight,
                key,
                disarmed: false,
            };

            let l2_hit = if !self.cache_ttl.is_zero() || !self.negative_cache_ttl.is_zero() {
                if let Some(cluster) = &self.cluster {
                    Box::pin(cluster.get(&key))
                        .await
                        .and_then(|(active, claims, remaining_ttl)| {
                            if (active && self.cache_ttl.is_zero())
                                || (!active && self.negative_cache_ttl.is_zero())
                            {
                                return None;
                            }
                            let outcome = if active {
                                IntrospectionOutcome::Active(claims)
                            } else {
                                IntrospectionOutcome::Inactive
                            };
                            Some((outcome, remaining_ttl))
                        })
                } else {
                    None
                }
            } else {
                None
            };

            let (outcome, origin) = match l2_hit {
                Some((outcome, remaining_ttl)) => (outcome, IntrospectionOrigin::L2(remaining_ttl)),
                None => (self.call_idp(token, client).await, IntrospectionOrigin::Idp),
            };

            return self.complete_introspection(key, outcome, origin, cleanup, leader_tx);
        }
    }

    pub(super) fn complete_introspection(
        &self,
        key: [u8; 32],
        outcome: IntrospectionOutcome,
        origin: IntrospectionOrigin,
        mut cleanup: InFlightCleanup<'_>,
        leader_tx: watch::Sender<Option<IntrospectionOutcome>>,
    ) -> Result<Arc<serde_json::Map<String, Value>>, AuthError> {
        let write_l2 = matches!(origin, IntrospectionOrigin::Idp);

        // Validate exp/nbf and cache active/inactive outcomes (never cache 503 outage errors)
        let (waiter_outcome, result) = match outcome {
            IntrospectionOutcome::Active(claims) => {
                let mut ttl = match origin {
                    IntrospectionOrigin::L2(remaining_ttl) => remaining_ttl.min(self.cache_ttl),
                    IntrospectionOrigin::Idp => self.cache_ttl,
                };
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs_f64();
                let not_yet_valid = claims
                    .get("nbf")
                    .and_then(|v| v.as_f64())
                    .is_some_and(|nbf_secs| nbf_secs > now_unix);
                let expired = if let Some(exp_secs) = claims.get("exp").and_then(|v| v.as_f64()) {
                    if exp_secs <= now_unix {
                        true
                    } else {
                        if let Ok(remaining) =
                            Duration::try_from_secs_f64((exp_secs - now_unix).max(0.0))
                        {
                            ttl = ttl.min(remaining);
                        }
                        false
                    }
                } else {
                    false
                };

                if expired {
                    (
                        IntrospectionOutcome::Inactive,
                        Err(AuthError::Unauthorized("expired token")),
                    )
                } else if not_yet_valid {
                    (
                        IntrospectionOutcome::Inactive,
                        Err(AuthError::Unauthorized("token not yet valid")),
                    )
                } else {
                    if !ttl.is_zero() {
                        if let Some(expires_at) = Instant::now().checked_add(ttl) {
                            self.cache
                                .insert(key, true, Arc::clone(&claims), expires_at);
                        }
                        if write_l2 {
                            if let Some(cluster) = &self.cluster {
                                cluster.put_detached(&key, true, Some(claims.as_ref()), ttl);
                            }
                        }
                    }
                    (
                        IntrospectionOutcome::Active(Arc::clone(&claims)),
                        Ok(claims),
                    )
                }
            }
            IntrospectionOutcome::Inactive => {
                let ttl = match origin {
                    IntrospectionOrigin::L2(remaining_ttl) => {
                        remaining_ttl.min(self.negative_cache_ttl)
                    }
                    IntrospectionOrigin::Idp => self.negative_cache_ttl,
                };
                if !ttl.is_zero() {
                    if let Some(expires_at) = Instant::now().checked_add(ttl) {
                        self.cache
                            .insert(key, false, Arc::new(serde_json::Map::new()), expires_at);
                    }
                    if write_l2 {
                        if let Some(cluster) = &self.cluster {
                            cluster.put_detached(&key, false, None, ttl);
                        }
                    }
                }
                (
                    IntrospectionOutcome::Inactive,
                    Err(AuthError::Unauthorized("inactive token")),
                )
            }
            IntrospectionOutcome::Unavailable(msg) => (
                IntrospectionOutcome::Unavailable(msg),
                Err(AuthError::ServiceUnavailable(msg)),
            ),
        };

        cleanup.remove_now();
        let _ = leader_tx.send(Some(waiter_outcome));
        result
    }

    async fn call_idp(&self, token: &str, client: &UpstreamClient) -> IntrospectionOutcome {
        let Some(permit) = self.cache.circuit_breaker.acquire() else {
            if let Some(suppressed) = self.warn_throttle.should_log() {
                warn!(
                    url = %self.url_str,
                    suppressed,
                    "token introspection circuit breaker is open; failing closed with 503"
                );
            }
            return IntrospectionOutcome::Unavailable("token introspection service unavailable");
        };

        let mut form = String::with_capacity(token.len() + 64);
        form.push_str("token=");
        form.push_str(&form_urlencode(token));
        if let Some(hint) = &self.token_type_hint_suffix {
            form.push_str(hint);
        }
        if let Some(creds) = &self.post_credentials_suffix {
            form.push_str(creds);
        }

        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(self.url.clone())
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            )
            .header(ACCEPT, HeaderValue::from_static("application/json"));
        if let Some(basic) = &self.basic_auth_header {
            req_builder = req_builder.header(AUTHORIZATION, basic.clone());
        }
        let Ok(req) = req_builder.body(UpstreamBody::full(Bytes::from(form))) else {
            permit.record_failure();
            return IntrospectionOutcome::Unavailable("token introspection request build failed");
        };

        let fail_503 = |permit: crate::middleware::circuit_breaker::CircuitPermit<'_>,
                        log_msg: &'static str,
                        status: Option<u16>,
                        client_msg: &'static str| {
            permit.record_failure();
            if let Some(suppressed) = self.warn_throttle.should_log() {
                if let Some(code) = status {
                    warn!(url = %self.url_str, status = code, suppressed, "{log_msg}");
                } else {
                    warn!(url = %self.url_str, suppressed, "{log_msg}");
                }
            }
            IntrospectionOutcome::Unavailable(client_msg)
        };

        let deadline = tokio::time::Instant::now()
            .checked_add(self.timeout)
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(60));
        let resp = match tokio::time::timeout_at(deadline, client.request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => {
                return fail_503(
                    permit,
                    "token introspection request failed; failing closed with 503",
                    None,
                    "token introspection service unavailable",
                );
            }
            Err(_) => {
                return fail_503(
                    permit,
                    "token introspection request timed out; failing closed with 503",
                    None,
                    "token introspection service timed out",
                );
            }
        };

        if resp.status() != StatusCode::OK {
            return fail_503(
                permit,
                "token introspection returned non-200 status; failing closed with 503",
                Some(resp.status().as_u16()),
                "token introspection service unavailable",
            );
        }

        let body = match tokio::time::timeout_at(
            deadline,
            read_limited_body(resp.into_body(), MAX_INTROSPECTION_BODY_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(BodyReadError::TooLarge)) => {
                return fail_503(
                    permit,
                    "token introspection response exceeded 1 MiB limit; failing closed with 503",
                    None,
                    "token introspection service unavailable",
                );
            }
            Ok(Err(BodyReadError::Io(_))) | Err(_) => {
                return fail_503(
                    permit,
                    "token introspection response read failed; failing closed with 503",
                    None,
                    "token introspection service unavailable",
                );
            }
        };

        let parsed: serde_json::Map<String, Value> = match serde_json::from_slice(&body) {
            Ok(m) => m,
            Err(_) => {
                return fail_503(
                    permit,
                    "token introspection returned invalid JSON; failing closed with 503",
                    None,
                    "token introspection service unavailable",
                );
            }
        };

        let Some(active) = parsed.get("active").and_then(Value::as_bool) else {
            return fail_503(
                permit,
                "token introspection response missing boolean 'active' field; failing closed with 503",
                None,
                "token introspection service unavailable",
            );
        };

        permit.record_success();

        if !active {
            return IntrospectionOutcome::Inactive;
        }

        if let Some(exp_secs) = parsed.get("exp").and_then(Value::as_f64) {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();
            if exp_secs <= now_unix {
                return IntrospectionOutcome::Inactive;
            }
        }

        IntrospectionOutcome::Active(Arc::new(parsed))
    }
}
