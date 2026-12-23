use super::*;

/// Canonical fingerprints for stateful components carried across SIGHUP reloads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct RateLimitFingerprint {
    pub(super) per_second_bits: u64,
    pub(super) burst: Option<u32>,
    pub(super) strategy: RateLimitStrategy,
    pub(super) header: Option<String>,
    pub(super) claim: Option<String>,
    pub(super) overflow_multiplier: u32,
}

impl RateLimitFingerprint {
    pub(super) fn from_cfg(cfg: &RateLimitConfig) -> Self {
        Self {
            per_second_bits: cfg.per_second.to_bits(),
            burst: cfg.burst,
            strategy: cfg.strategy,
            header: cfg.header.as_deref().map(|h| h.trim().to_ascii_lowercase()),
            claim: cfg.claim.as_deref().map(|c| c.trim().to_string()),
            overflow_multiplier: cfg.overflow_multiplier,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct DiscoveryFingerprint {
    dns: String,
    port: u16,
    scheme: String,
    refresh_interval: Duration,
}

impl DiscoveryFingerprint {
    pub(super) fn from_cfg(cfg: &DiscoveryConfig) -> Self {
        Self {
            dns: cfg.dns.clone(),
            port: cfg.port,
            scheme: cfg.scheme.to_ascii_lowercase(),
            refresh_interval: cfg.refresh_interval,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct HealthCheckFingerprint {
    path: String,
    interval: Duration,
    timeout: Duration,
    healthy_threshold: u32,
    unhealthy_threshold: u32,
    expected_status: u16,
    scheme: Option<String>,
    port: Option<u16>,
    hostname: Option<String>,
    headers: Vec<(String, String)>,
    accept_2xx_3xx: bool,
    follow_redirects: bool,
    mode: crate::config::HealthCheckMode,
    method: Option<String>,
    unhealthy_interval: Option<Duration>,
}

impl HealthCheckFingerprint {
    pub(super) fn from_cfg(cfg: &HealthCheckConfig) -> Self {
        let mut headers: Vec<(String, String)> = cfg
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        headers.sort();
        Self {
            path: cfg.path.clone(),
            interval: cfg.interval,
            timeout: cfg.timeout,
            healthy_threshold: cfg.healthy_threshold,
            unhealthy_threshold: cfg.unhealthy_threshold,
            expected_status: cfg.expected_status,
            scheme: cfg.scheme.as_deref().map(|s| s.to_ascii_lowercase()),
            port: cfg.port,
            hostname: cfg.hostname.clone(),
            headers,
            accept_2xx_3xx: cfg.accept_2xx_3xx,
            follow_redirects: cfg.follow_redirects,
            mode: cfg.mode,
            method: cfg.method.clone(),
            unhealthy_interval: cfg.unhealthy_interval,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct OutlierFingerprint {
    consecutive_failures: u32,
    base_ejection_time: Duration,
    max_ejection_time: Duration,
    ejection_decay: Option<Duration>,
}

impl OutlierFingerprint {
    pub(super) fn from_cfg(cfg: &OutlierDetectionConfig) -> Self {
        Self {
            consecutive_failures: cfg.consecutive_failures,
            base_ejection_time: cfg.base_ejection_time,
            max_ejection_time: cfg.max_ejection_time,
            ejection_decay: cfg.ejection_decay,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CircuitBreakerFingerprint {
    pub(super) hosts: Vec<String>,
    pub(super) discovery: Option<DiscoveryFingerprint>,
    pub(super) url_pattern: Option<String>,
    pub(super) strip_prefix: Option<String>,
    pub(super) add_prefix: Option<String>,
    pub(super) replace_prefix: Option<(String, String)>,
    pub(super) max_errors: u32,
    pub(super) timeout: Duration,
    pub(super) response_code: u16,
}

impl CircuitBreakerFingerprint {
    pub(super) fn from_backend(
        hosts: &[String],
        cfg: &BackendConfig,
        cb: &CircuitBreakerConfig,
    ) -> Self {
        Self {
            hosts: hosts.to_vec(),
            discovery: cfg.discovery.as_ref().map(DiscoveryFingerprint::from_cfg),
            url_pattern: cfg.url_pattern.clone(),
            strip_prefix: cfg.strip_prefix.clone(),
            add_prefix: cfg.add_prefix.clone(),
            replace_prefix: cfg.replace_prefix.clone(),
            max_errors: cb.max_errors,
            timeout: cb.timeout,
            response_code: cb.response_code.unwrap_or(503),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct HealthPoolHostIdentity {
    hosts: Vec<String>,
    discovery: Option<DiscoveryFingerprint>,
}

pub(super) fn cluster_health_pool_id(
    ep_hosts: &[String],
    ep_method: &str,
    ep_path: &str,
    backend_idx: usize,
    hosts: &[String],
    discovery: Option<&DiscoveryConfig>,
) -> String {
    let idx_bytes = (backend_idx as u64).to_be_bytes();
    let identity = HealthPoolHostIdentity {
        hosts: hosts.to_vec(),
        discovery: discovery.map(DiscoveryFingerprint::from_cfg),
    };
    let identity_debug = format!("{identity:?}");
    crate::cluster::id_hash_with_hosts(
        ep_hosts,
        &[
            ep_method.as_bytes(),
            ep_path.as_bytes(),
            &idx_bytes,
            identity_debug.as_bytes(),
        ],
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct HealthPoolFingerprint {
    hosts: Vec<String>,
    weights: Vec<u32>,
    lb_strategy: LbStrategy,
    url_pattern: Option<String>,
    strip_prefix: Option<String>,
    add_prefix: Option<String>,
    replace_prefix: Option<(String, String)>,
    discovery: Option<DiscoveryFingerprint>,
    health_check: Option<HealthCheckFingerprint>,
    outlier_detection: Option<OutlierFingerprint>,
}

impl HealthPoolFingerprint {
    pub(super) fn from_backend(hosts: &[String], weights: &[u32], cfg: &BackendConfig) -> Self {
        Self {
            hosts: hosts.to_vec(),
            weights: weights.to_vec(),
            lb_strategy: cfg.lb_strategy,
            url_pattern: cfg.url_pattern.clone(),
            strip_prefix: cfg.strip_prefix.clone(),
            add_prefix: cfg.add_prefix.clone(),
            replace_prefix: cfg.replace_prefix.clone(),
            discovery: cfg.discovery.as_ref().map(DiscoveryFingerprint::from_cfg),
            health_check: cfg
                .health_check
                .as_ref()
                .map(HealthCheckFingerprint::from_cfg),
            outlier_detection: cfg
                .outlier_detection
                .as_ref()
                .map(OutlierFingerprint::from_cfg),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct JwksCacheKey {
    pub(super) url: String,
    pub(super) refresh_interval: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct IntrospectionCacheKey {
    pub(super) url: String,
    pub(super) client_id: String,
    pub(super) client_secret_hash: [u8; 32],
    pub(super) client_auth: IntrospectionClientAuth,
    pub(super) token_type_hint: Option<String>,
    pub(super) cache_ttl: Duration,
    pub(super) cache_max_entries: usize,
    pub(super) negative_cache_ttl: Duration,
    pub(super) cb_max_errors: Option<u32>,
    pub(super) cb_timeout: Option<Duration>,
}

impl IntrospectionCacheKey {
    pub(super) fn from_cfg(cfg: &IntrospectionAuthConfig) -> Self {
        use sha2::{Digest, Sha256};
        Self {
            url: cfg.url.clone(),
            client_id: cfg.client_id.clone(),
            client_secret_hash: Sha256::digest(cfg.client_secret.as_bytes()).into(),
            client_auth: cfg.client_auth,
            token_type_hint: cfg.token_type_hint.clone(),
            cache_ttl: cfg.cache_ttl,
            cache_max_entries: cfg.cache_max_entries,
            negative_cache_ttl: cfg.negative_cache_ttl,
            cb_max_errors: cfg.circuit_breaker.as_ref().map(|c| c.max_errors),
            cb_timeout: cfg.circuit_breaker.as_ref().map(|c| c.timeout),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CompressionFingerprint {
    pub(super) min_bytes: usize,
    pub(super) gzip: bool,
    pub(super) brotli: bool,
    pub(super) excluded_content_types: Vec<String>,
    pub(super) included_content_types: Vec<String>,
    pub(super) default_encoding: Option<String>,
}

impl CompressionFingerprint {
    pub(super) fn from_cfg(c: &CompressionConfig) -> Self {
        let mut excluded: Vec<String> = c
            .excluded_content_types
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        excluded.sort();
        let mut included: Vec<String> = c
            .included_content_types
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        included.sort();
        Self {
            min_bytes: c.min_bytes,
            gzip: c.gzip,
            brotli: c.brotli,
            excluded_content_types: excluded,
            included_content_types: included,
            default_encoding: c
                .default_encoding
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase()),
        }
    }
}

/// Full effective endpoint fingerprint guarding response cache reuse so a stale cached
/// response can never be served under a changed backend, transform, filter, auth, or budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EndpointCacheFingerprint {
    pub(super) hosts: Vec<String>,
    pub(super) listener_protocol: Option<ListenerProtocol>,
    pub(super) method: String,
    pub(super) path_type: PathType,
    pub(super) path: String,
    pub(super) match_headers: Vec<(String, String)>,
    pub(super) match_query_params: Vec<(String, String)>,
    pub(super) output_encoding: OutputEncoding,
    pub(super) cache_ttl: Duration,
    pub(super) cache_stale_while_revalidate: Duration,
    pub(super) cache_max_bytes: usize,
    pub(super) input_headers: Vec<String>,
    pub(super) input_query_strings: Vec<String>,
    pub(super) request_headers: BTreeMap<String, String>,
    pub(super) add_request_headers: BTreeMap<String, String>,
    pub(super) extra_add_request_headers: Vec<(String, String)>,
    pub(super) remove_request_headers: Vec<String>,
    pub(super) response_headers: BTreeMap<String, String>,
    pub(super) extra_response_headers: Vec<(String, String)>,
    pub(super) set_response_headers: BTreeMap<String, String>,
    pub(super) remove_response_headers: Vec<String>,
    pub(super) compression: Option<CompressionFingerprint>,
    pub(super) auth_canonical: String,
    pub(super) backends: Vec<BackendCacheFingerprint>,
    pub(super) fallback_backends: Vec<BackendCacheFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BackendCacheFingerprint {
    hosts: Vec<(String, u32)>,
    lb_strategy: LbStrategy,
    discovery: Option<DiscoveryFingerprint>,
    url_pattern: Option<String>,
    strip_prefix: Option<String>,
    add_prefix: Option<String>,
    replace_prefix: Option<(String, String)>,
    method: Option<String>,
    group: Option<String>,
    target: Option<String>,
    is_collection: bool,
    allow: Vec<String>,
    deny: Vec<String>,
    mapping: BTreeMap<String, String>,
    extra_headers: BTreeMap<String, String>,
    remove_request_headers: Vec<String>,
    on_error: ErrorStrategy,
    fallback_json: Option<String>,
    http1_only: bool,
    http2_only: bool,
    tls: Option<BackendTlsConfig>,
    host_header: Option<String>,
    preserve_host: bool,
}

impl BackendCacheFingerprint {
    pub(super) fn from_cfg(b: &BackendConfig) -> Self {
        let mut b_rem: Vec<String> = b
            .remove_request_headers
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        b_rem.sort();
        b_rem.dedup();
        Self {
            hosts: b
                .hosts
                .iter()
                .map(|h| (h.url().trim_end_matches('/').to_string(), h.weight()))
                .collect(),
            lb_strategy: b.lb_strategy,
            discovery: b.discovery.as_ref().map(DiscoveryFingerprint::from_cfg),
            url_pattern: b.url_pattern.clone(),
            strip_prefix: b.strip_prefix.clone(),
            add_prefix: b.add_prefix.clone(),
            replace_prefix: b.replace_prefix.clone(),
            method: b.method.as_ref().map(|m| m.to_uppercase()),
            group: b.group.clone(),
            target: b.target.clone(),
            is_collection: b.is_collection,
            allow: b.allow.clone(),
            deny: b.deny.clone(),
            mapping: b
                .mapping
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            extra_headers: b
                .extra_headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect(),
            remove_request_headers: b_rem,
            on_error: b.on_error,
            fallback_json: b
                .fallback
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok()),
            http1_only: b.http1_only,
            http2_only: b.http2_only,
            tls: b.tls.clone(),
            host_header: b.host_header.clone(),
            preserve_host: b.preserve_host,
        }
    }
}

impl EndpointCacheFingerprint {
    pub(super) fn from_effective(
        hosts: &[String],
        method: &str,
        cfg: &EndpointConfig,
        cache_ttl: Duration,
        cache_stale_while_revalidate: Duration,
        cache_max_bytes: usize,
        defaults: &GlobalDefaults<'_>,
    ) -> Self {
        let mut input_headers: Vec<String> = cfg
            .input_headers
            .as_deref()
            .unwrap_or(defaults.input_headers)
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        input_headers.sort();

        let mut input_query_strings: Vec<String> = cfg
            .input_query_strings
            .as_deref()
            .unwrap_or(defaults.input_query_strings)
            .to_vec();
        input_query_strings.sort();

        let mut match_headers: Vec<(String, String)> = cfg
            .match_headers
            .iter()
            .map(|h| (h.name.to_ascii_lowercase(), h.value.clone()))
            .collect();
        match_headers.sort();

        let mut match_query_params: Vec<(String, String)> = cfg
            .match_query_params
            .iter()
            .map(|q| (q.name.clone(), q.value.clone()))
            .collect();
        match_query_params.sort();

        let request_headers = merge_lowercase_map(defaults.request_headers, &cfg.request_headers);
        let add_request_headers = merge_lowercase_map(&HashMap::new(), &cfg.add_request_headers);
        let extra_add_request_headers: Vec<(String, String)> = cfg
            .extra_add_request_headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        let remove_request_headers =
            merge_lowercase_list(defaults.remove_request_headers, &cfg.remove_request_headers);
        let response_headers =
            merge_lowercase_map(defaults.response_headers, &cfg.response_headers);
        let extra_response_headers: Vec<(String, String)> = cfg
            .extra_response_headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        let set_response_headers =
            merge_lowercase_map(defaults.set_response_headers, &cfg.set_response_headers);
        let remove_response_headers = merge_lowercase_list(
            defaults.remove_response_headers,
            &cfg.remove_response_headers,
        );

        let effective_comp = match &cfg.compression {
            Some(c) if c.enabled => Some(CompressionFingerprint::from_cfg(c)),
            Some(_) => None,
            None => defaults
                .compression_cfg
                .filter(|c| c.enabled)
                .map(CompressionFingerprint::from_cfg),
        };

        let effective_auth = match &cfg.auth {
            Some(a) if a.disabled => None,
            Some(a) => Some(a),
            None => defaults.auth_cfg.filter(|a| !a.disabled),
        };
        let auth_canonical = canonical_auth_fingerprint(effective_auth);

        let backends = cfg
            .backends
            .iter()
            .map(BackendCacheFingerprint::from_cfg)
            .collect();
        let fallback_backends = cfg
            .fallback_backends
            .iter()
            .map(BackendCacheFingerprint::from_cfg)
            .collect();

        let fp_path = if cfg.path_type == PathType::Prefix {
            normalize_k8s_prefix(&cfg.path)
        } else {
            cfg.path.clone()
        };

        Self {
            hosts: hosts.to_vec(),
            listener_protocol: cfg.listener_protocol,
            method: method.to_string(),
            path_type: cfg.path_type,
            path: fp_path,
            match_headers,
            match_query_params,
            output_encoding: cfg.output_encoding,
            cache_ttl,
            cache_stale_while_revalidate,
            cache_max_bytes,
            input_headers,
            input_query_strings,
            request_headers,
            add_request_headers,
            extra_add_request_headers,
            remove_request_headers,
            response_headers,
            extra_response_headers,
            set_response_headers,
            remove_response_headers,
            compression: effective_comp,
            auth_canonical,
            backends,
            fallback_backends,
        }
    }
}

pub(super) fn canonical_auth_fingerprint(auth: Option<&AuthConfig>) -> String {
    use sha2::{Digest, Sha256};

    let Some(a) = auth else {
        return String::new();
    };
    let mut parts = Vec::new();
    if let Some(ak) = &a.api_key {
        let mut key_hashes: Vec<[u8; 32]> = ak
            .keys
            .iter()
            .map(|k| Sha256::digest(k.as_bytes()).into())
            .collect();
        key_hashes.sort();
        parts.push(format!(
            "ak:{}:{:x?}",
            ak.header.to_ascii_lowercase(),
            key_hashes
        ));
    }
    if let Some(j) = &a.jwt {
        let claims: BTreeMap<&String, &String> = j.propagate_claims.iter().collect();
        let secret_hash: Option<[u8; 32]> = j
            .secret
            .as_deref()
            .map(|s| Sha256::digest(s.as_bytes()).into());
        parts.push(format!(
            "jwt:{:x?}:{:?}:{}:{}:{:?}:{:?}:{:?}:{:?}",
            secret_hash,
            j.jwks_url,
            j.jwks_refresh_interval.as_nanos(),
            j.algorithm.to_uppercase(),
            j.issuer,
            j.audience,
            j.header.to_ascii_lowercase(),
            claims
        ));
    }
    if let Some(intro) = &a.introspection {
        let claims: BTreeMap<&String, &String> = intro.propagate_claims.iter().collect();
        let secret_hash: [u8; 32] = Sha256::digest(intro.client_secret.as_bytes()).into();
        parts.push(format!(
            "intro:{}:{}:{:x?}:{:?}:{:?}:{}:{:?}",
            intro.url,
            intro.client_id,
            secret_hash,
            intro.client_auth,
            intro.token_type_hint,
            intro.header.to_ascii_lowercase(),
            claims
        ));
    }
    if let Some(mtls) = &a.mtls {
        parts.push(format!(
            "mtls:{}:{:?}:{:?}",
            mtls.required, mtls.allowed_subjects, mtls.allowed_sans
        ));
    }
    parts.join("|")
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolConfigFingerprint {
    pub pool_max_idle_per_host: usize,
    pub pool_idle_timeout: Duration,
    pub tcp_nodelay: bool,
    pub connect_timeout: Duration,
    pub write_timeout: Duration,
    pub upstream_tcp_keepalive: Option<Duration>,
    pub upstream_http2_keep_alive_interval: Option<Duration>,
    pub upstream_http2_keep_alive_timeout: Duration,
}

impl PoolConfigFingerprint {
    pub fn from_server(cfg: &ServerConfig) -> Self {
        Self {
            pool_max_idle_per_host: cfg.pool_max_idle_per_host,
            pool_idle_timeout: cfg.pool_idle_timeout,
            tcp_nodelay: cfg.tcp_nodelay,
            connect_timeout: cfg.connect_timeout.unwrap_or(cfg.timeout),
            write_timeout: cfg.write_timeout,
            upstream_tcp_keepalive: cfg.upstream_tcp_keepalive.filter(|d| !d.is_zero()),
            upstream_http2_keep_alive_interval: cfg
                .upstream_http2_keep_alive_interval
                .filter(|d| !d.is_zero()),
            upstream_http2_keep_alive_timeout: cfg.upstream_http2_keep_alive_timeout,
        }
    }
}

/// Modification time, size and content hash of a TLS file.
type FileStamp = (u64, u64, [u8; 32]);

/// Stamps taken during one compilation, so files shared by many backends are read once per reload.
#[derive(Default)]
pub struct FileStamps(HashMap<String, Option<FileStamp>>);

impl FileStamps {
    fn get(&mut self, path: &str) -> Option<FileStamp> {
        if let Some(stamp) = self.0.get(path) {
            return *stamp;
        }
        let stamp = file_stamp(path);
        self.0.insert(path.to_string(), stamp);
        stamp
    }
}

fn file_stamp(p: &str) -> Option<FileStamp> {
    use sha2::{Digest, Sha256};
    let owned_path = std::path::PathBuf::from(p);
    let metadata = move || std::fs::metadata(owned_path);
    let meta = crate::core::storage::with_timeout(p.as_ref(), metadata)
        .ok()?
        .ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // Hash PEM contents (up to 4 MiB) so same-second equal-length rotations still trigger reload.
    // Wrap in `ZeroizingBytes` so private-key PEM bytes read for stamping are scrubbed on drop.
    let hash: [u8; 32] = if meta.len() <= crate::tls::MAX_TLS_FILE_BYTES as u64 {
        crate::tls::read_bounded_tls_file(p, "tls file stamp", crate::tls::MAX_TLS_FILE_BYTES)
            .ok()
            .map(|b| {
                let zb = crate::tls::ZeroizingBytes::new(b);
                Sha256::digest(&*zb).into()
            })
            .unwrap_or([0u8; 32])
    } else {
        [0u8; 32]
    };
    Some((mtime_ns, meta.len(), hash))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CustomTlsClientKey {
    pub(super) pool: PoolConfigFingerprint,
    pub(super) tls: BackendTlsConfig,
    pub(super) proto_mode: UpstreamProtocolMode,
    pub(super) file_stamps: [Option<FileStamp>; 3],
    pub(super) ca_files_stamps: Vec<Option<FileStamp>>,
}

impl CustomTlsClientKey {
    pub(super) fn new(
        server_cfg: &ServerConfig,
        tls: &BackendTlsConfig,
        proto_mode: UpstreamProtocolMode,
        stamps: &mut FileStamps,
    ) -> Self {
        Self {
            pool: PoolConfigFingerprint::from_server(server_cfg),
            tls: tls.clone(),
            proto_mode,
            file_stamps: [
                tls.ca_file.as_ref(),
                // Part of `tls` if loaded already.
                tls.client_cert_file
                    .as_ref()
                    .filter(|_| tls.client_identity.is_none()),
                tls.client_key_file
                    .as_ref()
                    .filter(|_| tls.client_identity.is_none()),
            ]
            .map(|path| path.and_then(|p| stamps.get(p))),
            ca_files_stamps: tls.ca_files.iter().map(|p| stamps.get(p)).collect(),
        }
    }
}
