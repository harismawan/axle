use super::{
    normalize_route_host, AuthConfig, ClientAuthMode, ClusterConfig, ConfigError, CorsConfig,
    GatewayConfig, ListenerProtocol, OutputEncoding, PathType, RateLimitConfig, RateLimitStrategy,
    RedirectConfig, StaticFilesConfig,
};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Uri};
use ipnet::IpNet;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

const SUPPORTED_JWT_ALGS: &[&str] = &[
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384",
];

/// Canonical conflict-detection key shared between static config validation and K8s translation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RouteConflictKey {
    pub host: Option<String>,
    pub protocol: ListenerProtocol,
    pub method: String,
    pub is_prefix: bool,
    pub path: String,
    pub match_headers: Vec<(String, String)>,
    pub match_query_params: Vec<(String, String)>,
}

/// Expand an optional `ListenerProtocol` into the concrete listener protocol slice(s) it occupies.
#[inline]
pub(crate) fn canonical_route_protocols(
    protocol: Option<ListenerProtocol>,
) -> &'static [ListenerProtocol] {
    match protocol {
        Some(ListenerProtocol::Http) => &[ListenerProtocol::Http],
        Some(ListenerProtocol::Https) => &[ListenerProtocol::Https],
        None => &[ListenerProtocol::Http, ListenerProtocol::Https],
    }
}

fn validate_header_map(field: &str, map: &HashMap<String, String>, errors: &mut Vec<String>) {
    for (k, v) in map {
        if HeaderName::from_bytes(k.as_bytes()).is_err() {
            errors.push(format!("{field}: invalid header name '{k}'"));
        }
        if HeaderValue::from_str(v).is_err() {
            errors.push(format!("{field}: invalid header value for '{k}'"));
        }
    }
}

fn validate_header_names(
    field: &str,
    list: &[String],
    allow_wildcard: bool,
    errors: &mut Vec<String>,
) {
    for hdr in list {
        if !(allow_wildcard && hdr == "*") && HeaderName::from_bytes(hdr.as_bytes()).is_err() {
            errors.push(format!("{field}: invalid header name '{hdr}'"));
        }
    }
}

fn validate_rate_limit_auth_compat(
    prefix: &str,
    global_only: bool,
    effective_rl: Option<&RateLimitConfig>,
    effective_auth: Option<&AuthConfig>,
    errors: &mut Vec<String>,
) {
    let Some(rl) = effective_rl else {
        return;
    };
    let rl_scope = if global_only {
        "global rate_limit"
    } else {
        "rate_limit"
    };
    let auth_scope = if global_only { "global" } else { "effective" };
    let auth_suffix = if global_only {
        ""
    } else {
        " (endpoint or global)"
    };
    match rl.strategy {
        RateLimitStrategy::ApiKey if effective_auth.is_none_or(|a| a.api_key.is_none()) => {
            errors.push(format!(
                "{prefix}: {rl_scope} strategy 'api_key' requires {auth_scope} 'api_key' authentication{auth_suffix}"
            ));
        }
        RateLimitStrategy::JwtClaim
            if effective_auth.is_none_or(|a| a.jwt.is_none() && a.introspection.is_none()) =>
        {
            errors.push(format!(
                "{prefix}: {rl_scope} strategy 'jwt_claim' requires {auth_scope} 'jwt' or 'introspection' authentication{auth_suffix}"
            ));
        }
        _ => {}
    }
}

fn check_duration_bounds(
    field: &str,
    dur: std::time::Duration,
    allow_zero: bool,
    errors: &mut Vec<String>,
) {
    if !allow_zero && dur.is_zero() {
        errors.push(format!("{field} must be greater than 0"));
    } else if dur > super::duration::MAX_SAFE_DURATION {
        errors.push(format!("{field} exceeds maximum safe duration (365d)"));
    }
}

pub fn validate_config(cfg: &GatewayConfig) -> Result<(), ConfigError> {
    let mut errors = Vec::new();

    if cfg.version != 1 {
        errors.push(format!(
            "unsupported config version {} (supported: 1)",
            cfg.version
        ));
    }

    let parsed_listen = cfg.server.listen.parse::<SocketAddr>();
    if parsed_listen.is_err() {
        errors.push(format!(
            "server.listen '{}' is not a valid socket address (expected ip:port)",
            cfg.server.listen
        ));
    }

    let parsed_admin_listen = cfg
        .server
        .admin_listen
        .as_deref()
        .map(str::parse::<SocketAddr>);
    if let Some(admin_listen) = &cfg.server.admin_listen {
        match admin_listen.parse::<SocketAddr>() {
            Err(_) => {
                errors.push(format!(
                    "server.admin_listen '{}' is not a valid socket address (expected ip:port)",
                    admin_listen
                ));
            }
            Ok(admin_addr) => {
                if let Ok(listen_addr) = parsed_listen {
                    if admin_addr == listen_addr && admin_addr.port() != 0 {
                        errors.push(
                            "server.admin_listen must not be identical to server.listen".into(),
                        );
                    } else if admin_addr.port() != 0
                        && socket_addrs_overlap(admin_addr, listen_addr)
                    {
                        errors
                            .push("server.admin_listen must not overlap with server.listen".into());
                    }
                }
            }
        }
    }

    let listener_mtls_required = cfg
        .server
        .tls
        .as_ref()
        .and_then(|t| t.client_auth.as_ref())
        .is_some_and(|ca| ca.mode == ClientAuthMode::Required);

    if let Some(http_listen) = &cfg.server.http_listen {
        match http_listen.parse::<SocketAddr>() {
            Err(_) => {
                errors.push(format!(
                    "server.http_listen '{}' is not a valid socket address (expected ip:port)",
                    http_listen
                ));
            }
            Ok(http_addr) => {
                if let Ok(listen_addr) = parsed_listen {
                    if http_addr == listen_addr && http_addr.port() != 0 {
                        errors.push(
                            "server.http_listen must not be identical to server.listen".into(),
                        );
                    } else if http_addr.port() != 0 && socket_addrs_overlap(http_addr, listen_addr)
                    {
                        errors
                            .push("server.http_listen must not overlap with server.listen".into());
                    }
                }
                if let Some(Ok(admin_addr)) = parsed_admin_listen {
                    if http_addr == admin_addr && http_addr.port() != 0 {
                        errors.push(
                            "server.http_listen must not be identical to server.admin_listen"
                                .into(),
                        );
                    } else if http_addr.port() != 0 && socket_addrs_overlap(http_addr, admin_addr) {
                        errors.push(
                            "server.http_listen must not overlap with server.admin_listen".into(),
                        );
                    }
                }
            }
        }
        if cfg.server.tls.is_none() {
            errors.push(
                "server.http_listen requires server.tls to be configured on server.listen".into(),
            );
        }
        if listener_mtls_required {
            match &cfg.server.https_redirect {
                Some(hr) if hr.enabled => {
                    for (i, p) in hr.exclude_paths.iter().enumerate() {
                        let is_acme = p == "/.well-known/acme-challenge"
                            || p.starts_with("/.well-known/acme-challenge/");
                        if !is_acme {
                            errors.push(format!(
                                "server.https_redirect.exclude_paths[{i}] ('{p}'): when server.tls.client_auth.mode is 'required', only '/.well-known/acme-challenge/' may be excluded from HTTPS redirect"
                            ));
                        }
                    }
                }
                _ => {
                    errors.push(
                        "server.http_listen cannot be enabled with server.tls.client_auth.mode 'required' unless server.https_redirect.enabled is true"
                            .into(),
                    );
                }
            }
        }
    }

    if let Some(redir) = &cfg.server.https_redirect {
        if redir.enabled && (cfg.server.http_listen.is_none() || cfg.server.tls.is_none()) {
            errors.push(
                "server.https_redirect (enabled: true) requires both server.tls and server.http_listen"
                    .into(),
            );
        }
        if !matches!(redir.status_code, 301 | 302 | 307 | 308) {
            errors.push(format!(
                "server.https_redirect.status_code {} must be one of 301, 302, 307, or 308",
                redir.status_code
            ));
        }
        if redir.port == Some(0) {
            errors.push("server.https_redirect.port must be between 1 and 65535".into());
        }
        for (i, p) in redir.exclude_paths.iter().enumerate() {
            if !is_valid_path_prefix(p) {
                errors.push(format!(
                    "server.https_redirect.exclude_paths[{i}] '{p}' must be a valid path starting with '/'"
                ));
            }
        }
    }

    if cfg.server.proxy_protocol
        && cfg.server.proxy_protocol_trusted_proxies.is_empty()
        && cfg.server.trusted_proxies.is_empty()
    {
        errors.push(
            "server.proxy_protocol requires non-empty server.proxy_protocol_trusted_proxies or server.trusted_proxies (fail-closed against client IP spoofing)"
                .into(),
        );
    }

    check_duration_bounds("server.timeout", cfg.server.timeout, false, &mut errors);

    if let Some(ct) = cfg.server.connect_timeout {
        check_duration_bounds("server.connect_timeout", ct, false, &mut errors);
    }

    check_duration_bounds(
        "server.upstream_http2_keep_alive_timeout",
        cfg.server.upstream_http2_keep_alive_timeout,
        false,
        &mut errors,
    );
    if let Some(ka) = cfg.server.upstream_http2_keep_alive_interval {
        check_duration_bounds(
            "server.upstream_http2_keep_alive_interval",
            ka,
            true,
            &mut errors,
        );
    }

    if cfg.server.max_body_bytes == 0 {
        errors.push("server.max_body_bytes must be greater than 0".into());
    }

    check_duration_bounds(
        "server.header_read_timeout",
        cfg.server.header_read_timeout,
        false,
        &mut errors,
    );
    check_duration_bounds(
        "server.tls_handshake_timeout",
        cfg.server.tls_handshake_timeout,
        false,
        &mut errors,
    );
    check_duration_bounds(
        "server.http2_keep_alive_interval",
        cfg.server.http2_keep_alive_interval,
        false,
        &mut errors,
    );
    check_duration_bounds(
        "server.http2_keep_alive_timeout",
        cfg.server.http2_keep_alive_timeout,
        false,
        &mut errors,
    );
    check_duration_bounds(
        "server.idle_timeout",
        cfg.server.idle_timeout,
        false,
        &mut errors,
    );
    check_duration_bounds(
        "server.write_timeout",
        cfg.server.write_timeout,
        false,
        &mut errors,
    );
    if let Some(h3_ka) = cfg.server.http3_keep_alive_interval {
        check_duration_bounds(
            "server.http3_keep_alive_interval",
            h3_ka,
            false,
            &mut errors,
        );
    }

    if cfg.server.max_connections == 0
        || cfg.server.max_connections > tokio::sync::Semaphore::MAX_PERMITS
    {
        errors.push(format!(
            "server.max_connections must be between 1 and {}",
            tokio::sync::Semaphore::MAX_PERMITS
        ));
    }

    if cfg.server.http3_advertised_port == Some(0) {
        errors.push("server.http3_advertised_port must be between 1 and 65535".into());
    }
    if cfg
        .server
        .tls
        .as_ref()
        .is_some_and(|t| t.http3_advertised_port == Some(0))
    {
        errors.push("server.tls.http3_advertised_port must be between 1 and 65535".into());
    }

    if !(1024..=196_608).contains(&cfg.server.http3_max_field_section_size) {
        errors.push(
            "server.http3_max_field_section_size must be between 1024 and 196608 (192 KiB)".into(),
        );
    }

    if cfg.server.cache_max_bytes == 0 {
        errors.push("server.cache_max_bytes must be greater than 0".into());
    }

    if cfg.server.cache_total_max_bytes == 0 {
        errors.push("server.cache_total_max_bytes must be greater than 0".into());
    }

    if cfg.server.cache_max_bytes > cfg.server.cache_total_max_bytes {
        errors.push(format!(
            "server.cache_max_bytes ({}) must not exceed server.cache_total_max_bytes ({})",
            cfg.server.cache_max_bytes, cfg.server.cache_total_max_bytes
        ));
    }

    fn validate_compression_default_encoding(
        prefix: &str,
        comp: &super::CompressionConfig,
        errors: &mut Vec<String>,
    ) {
        if let Some(def) = comp.default_encoding.as_deref() {
            let norm = def.trim();
            if !norm.is_empty()
                && !norm.eq_ignore_ascii_case("gzip")
                && !norm.eq_ignore_ascii_case("br")
                && !norm.eq_ignore_ascii_case("brotli")
                && !norm.eq_ignore_ascii_case("identity")
                && !norm.eq_ignore_ascii_case("none")
            {
                errors.push(format!(
                    "{prefix}.compression.default_encoding '{def}' must be 'gzip', 'br', 'brotli', 'identity', or 'none'"
                ));
            }
        }
    }
    if let Some(comp) = &cfg.server.compression {
        validate_compression_default_encoding("server", comp, &mut errors);
    }

    check_duration_bounds(
        "server.shutdown_timeout",
        cfg.server.shutdown_timeout,
        false,
        &mut errors,
    );
    check_duration_bounds(
        "server.pool_idle_timeout",
        cfg.server.pool_idle_timeout,
        false,
        &mut errors,
    );
    if let Some(swr) = cfg.server.cache_stale_while_revalidate {
        check_duration_bounds(
            "server.cache_stale_while_revalidate",
            swr,
            true,
            &mut errors,
        );
    }
    if let Some(tcp_ka) = cfg.server.upstream_tcp_keepalive {
        check_duration_bounds("server.upstream_tcp_keepalive", tcp_ka, true, &mut errors);
    }

    if tracing_subscriber::EnvFilter::try_new(&cfg.logging.level).is_err() {
        errors.push(format!(
            "logging.level '{}' is not a valid tracing filter directive",
            cfg.logging.level
        ));
    }

    if HeaderName::from_bytes(cfg.server.request_id_header.as_bytes()).is_err() {
        errors.push(format!(
            "server.request_id_header '{}' is not a valid header name",
            cfg.server.request_id_header
        ));
    }

    for cidr in &cfg.server.trusted_proxies {
        if cidr.parse::<IpNet>().is_err() && cidr.parse::<IpAddr>().is_err() {
            errors.push(format!(
                "server.trusted_proxies entry '{}' is not a valid IP or CIDR",
                cidr
            ));
        }
    }

    for cidr in &cfg.server.proxy_protocol_trusted_proxies {
        if cidr.parse::<IpNet>().is_err() && cidr.parse::<IpAddr>().is_err() {
            errors.push(format!(
                "server.proxy_protocol_trusted_proxies entry '{}' is not a valid IP or CIDR",
                cidr
            ));
        }
    }

    let listener_mtls_enabled = cfg
        .server
        .tls
        .as_ref()
        .and_then(|t| t.client_auth.as_ref())
        .is_some_and(|ca| ca.mode != ClientAuthMode::None);

    if let Some(tls) = &cfg.server.tls {
        if let Some(min_v) = tls.min_version.as_deref() {
            if let Err(msg) = crate::tls::parse_tls_min_version_is_13(min_v) {
                errors.push(format!("server.tls.min_version: {msg}"));
            }
        }
        for (i, curve) in tls.curve_preferences.iter().enumerate() {
            if !crate::tls::is_supported_kx_group(curve) {
                errors.push(format!(
                    "server.tls.curve_preferences[{i}]: unsupported TLS curve/PQ group '{curve}' \
                     (supported: X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM1024, X25519, CurveP256, CurveP384)"
                ));
            }
        }
        let has_cert = !tls.cert_path.trim().is_empty();
        let has_key = !tls.key_path.trim().is_empty();
        if has_cert != has_key {
            errors.push(
                "server.tls must set both cert_path and key_path together (or omit both when using certificates)"
                    .into(),
            );
        }
        if !has_cert && tls.certificates.is_empty() {
            errors.push(
                "server.tls requires cert_path + key_path or at least one entry in server.tls.certificates"
                    .into(),
            );
        }
        let mut seen_tls_hosts: HashSet<String> = HashSet::new();
        let mut default_count = usize::from(has_cert && has_key);
        for (idx, cert) in tls.certificates.iter().enumerate() {
            let c_prefix = format!("server.tls.certificates[{idx}]");
            if cert.cert_path.trim().is_empty() || cert.key_path.trim().is_empty() {
                errors.push(format!(
                    "{c_prefix} requires non-empty cert_path and key_path"
                ));
            }
            if cert.default {
                default_count += 1;
            }
            if cert.hosts.is_empty() && !cert.default && (has_cert || tls.certificates.len() > 1) {
                errors.push(format!(
                    "{c_prefix} with empty hosts must set default: true (or be the sole certificate)"
                ));
            }
            for (h_idx, raw_host) in cert.hosts.iter().enumerate() {
                match normalize_route_host(raw_host) {
                    Ok(norm) => {
                        if norm.starts_with('[') || norm.parse::<IpAddr>().is_ok() {
                            errors.push(format!(
                                "{c_prefix}.hosts[{h_idx}] ('{raw_host}'): TLS SNI does not support IP literals; use a DNS hostname or wildcard"
                            ));
                        } else if !seen_tls_hosts.insert(norm) {
                            errors.push(format!(
                                "{c_prefix}.hosts[{h_idx}]: duplicate SNI host '{raw_host}' in server.tls.certificates"
                            ));
                        }
                    }
                    Err(msg) => {
                        errors.push(format!("{c_prefix}.hosts[{h_idx}] ('{raw_host}'): {msg}"));
                    }
                }
            }
        }
        if default_count > 1 {
            errors.push(
                "server.tls may specify at most one default certificate (cert_path/key_path or one certificates[] entry with default: true)"
                    .into(),
            );
        }
        if let Some(ca) = &tls.client_auth {
            if ca.mode != ClientAuthMode::None && ca.ca_file.trim().is_empty() {
                errors.push(
                    "server.tls.client_auth.ca_file must be non-empty when mode is 'optional' or 'required'"
                        .into(),
                );
            }
            if let Some(crl) = &ca.crl_file {
                if crl.trim().is_empty() {
                    errors.push("server.tls.client_auth.crl_file must not be empty".into());
                }
            }
        }
    }

    if !cfg.metrics.latency_buckets.is_empty() {
        if cfg.metrics.latency_buckets.len() > 64 {
            errors.push("metrics.latency_buckets must contain at most 64 buckets".into());
        }
        let mut prev = 0.0f64;
        for (idx, &bound) in cfg.metrics.latency_buckets.iter().enumerate() {
            if !bound.is_finite() || bound < 1e-6 {
                errors.push(format!(
                    "metrics.latency_buckets[{idx}] must be a positive finite number (>= 1e-6 seconds)"
                ));
            } else if bound <= prev {
                errors.push(format!(
                    "metrics.latency_buckets[{idx}] ({bound}) must be strictly greater than previous bound ({prev})"
                ));
            } else {
                prev = bound;
            }
        }
    }

    if !cfg.tracing.sample_ratio.is_finite()
        || cfg.tracing.sample_ratio < 0.0
        || cfg.tracing.sample_ratio > 1.0
    {
        errors.push("tracing.sample_ratio must be a finite number between 0.0 and 1.0".into());
    }
    if let Some(ep) = &cfg.tracing.otlp_endpoint {
        let trimmed = ep.trim();
        let safe_ep = crate::config::redact_url_userinfo(trimmed);
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            errors.push(format!(
                "tracing.otlp_endpoint '{safe_ep}' must start with http:// or https://"
            ));
        } else {
            match trimmed.parse::<http::Uri>() {
                Ok(uri) if uri.authority().is_some() => {}
                _ => errors.push(format!(
                    "tracing.otlp_endpoint '{safe_ep}' is not a valid HTTP/HTTPS URI"
                )),
            }
        }
    }
    if let Some(svc) = &cfg.tracing.service_name {
        if svc.trim().is_empty() {
            errors.push("tracing.service_name must not be empty".into());
        }
    }
    for (k, v) in &cfg.tracing.headers {
        if k.trim().is_empty() || HeaderName::from_bytes(k.as_bytes()).is_err() {
            errors.push(format!(
                "tracing.headers contains invalid header name '{k}'"
            ));
        }
        if HeaderValue::from_str(v).is_err() {
            errors.push(format!(
                "tracing.headers contains invalid header value for '{k}'"
            ));
        }
    }

    if let Some(cluster) = &cfg.cluster {
        validate_cluster(cluster, &mut errors);
    }

    if let Some(cors) = &cfg.cors {
        validate_cors("cors", cors, &mut errors);
    }

    if let Some(rl) = &cfg.rate_limit {
        validate_rate_limit("rate_limit", rl, &mut errors);
    }

    if let Some(auth) = &cfg.auth {
        validate_auth("auth", auth, listener_mtls_enabled, &mut errors);
    }

    validate_header_names("input_headers", &cfg.input_headers, true, &mut errors);
    validate_header_map("request_headers", &cfg.request_headers, &mut errors);
    validate_header_names(
        "remove_request_headers",
        &cfg.remove_request_headers,
        false,
        &mut errors,
    );
    validate_header_map("response_headers", &cfg.response_headers, &mut errors);
    validate_header_map(
        "set_response_headers",
        &cfg.set_response_headers,
        &mut errors,
    );
    validate_header_names(
        "remove_response_headers",
        &cfg.remove_response_headers,
        false,
        &mut errors,
    );

    if cfg.endpoints.is_empty() && cfg.default_backend.is_none() && cfg.l4.is_empty() {
        errors.push("endpoints must contain at least one endpoint definition (or configure default_backend / l4)".into());
    }

    let parsed_http_listen = cfg
        .server
        .http_listen
        .as_deref()
        .map(str::parse::<SocketAddr>);

    fn socket_addrs_overlap(a: SocketAddr, b: SocketAddr) -> bool {
        if a.port() != b.port() {
            return false;
        }
        let (ai, bi) = (a.ip().to_canonical(), b.ip().to_canonical());
        if ai == bi {
            return true;
        }
        // IPv6 unspecified `[::]` can overlap IPv4 on dual-stack (IPV6_V6ONLY=0) systems;
        // IPv4 unspecified `0.0.0.0` (including canonicalized `[::ffff:0.0.0.0]`) only overlaps
        // IPv4 addresses (not specific IPv6).
        let is_v6_unspec = |ip: IpAddr| matches!(ip, IpAddr::V6(v6) if v6.is_unspecified());
        if is_v6_unspec(ai) || is_v6_unspec(bi) {
            return true;
        }
        matches!((ai, bi), (IpAddr::V4(x), IpAddr::V4(y)) if x.is_unspecified() || y.is_unspecified())
    }

    fn is_valid_l4_backend(raw: &str) -> bool {
        if raw.is_empty()
            || raw != raw.trim()
            || raw.contains("://")
            || raw.contains('/')
            || raw.chars().any(char::is_whitespace)
        {
            return false;
        }
        if let Ok(sa) = raw.parse::<SocketAddr>() {
            return sa.port() > 0;
        }
        let Some((host, port_str)) = raw.rsplit_once(':') else {
            return false;
        };
        if host.is_empty() || host.contains(':') {
            return false;
        }
        port_str.parse::<u16>().is_ok_and(|p| p > 0)
    }

    // Validate L4 global limits and graceful drain timeout
    if cfg.l4.max_tcp_connections == 0 || cfg.l4.max_tcp_connections > 1_000_000 {
        errors.push(format!(
            "l4.max_tcp_connections ({}) must be between 1 and 1000000",
            cfg.l4.max_tcp_connections
        ));
    }
    if cfg.l4.max_udp_sessions == 0 || cfg.l4.max_udp_sessions > 1_000_000 {
        errors.push(format!(
            "l4.max_udp_sessions ({}) must be between 1 and 1000000",
            cfg.l4.max_udp_sessions
        ));
    }
    if cfg.l4.max_udp_sessions_per_port == 0 || cfg.l4.max_udp_sessions_per_port > 1_000_000 {
        errors.push(format!(
            "l4.max_udp_sessions_per_port ({}) must be between 1 and 1000000",
            cfg.l4.max_udp_sessions_per_port
        ));
    }
    if cfg.l4.tcp_drain_timeout > std::time::Duration::from_secs(300) {
        errors.push(format!(
            "l4.tcp_drain_timeout ({:?}) must not exceed 300s",
            cfg.l4.tcp_drain_timeout
        ));
    }

    // Validate L4 TCP and UDP proxy configurations
    let mut seen_l4_tcp: Vec<SocketAddr> = Vec::new();
    for (idx, tcp) in cfg.l4.tcp.iter().enumerate() {
        let prefix = format!("l4.tcp[{idx}]");
        match tcp.listen.parse::<SocketAddr>() {
            Ok(addr) => {
                if addr.port() == 0 {
                    errors.push(format!(
                        "{prefix}: listen address '{addr}' must specify a non-zero port"
                    ));
                } else {
                    if let Some(prev) = seen_l4_tcp
                        .iter()
                        .copied()
                        .find(|&p| socket_addrs_overlap(p, addr))
                    {
                        errors.push(format!(
                            "{prefix}: listen address '{addr}' conflicts with previous l4.tcp listener '{prev}'"
                        ));
                    } else {
                        seen_l4_tcp.push(addr);
                    }
                    if parsed_listen
                        .as_ref()
                        .is_ok_and(|&l| socket_addrs_overlap(l, addr))
                    {
                        errors.push(format!(
                            "{prefix}: listen address '{addr}' conflicts with server.listen"
                        ));
                    }
                    if parsed_http_listen
                        .as_ref()
                        .is_some_and(|r| r.as_ref().is_ok_and(|&l| socket_addrs_overlap(l, addr)))
                    {
                        errors.push(format!(
                            "{prefix}: listen address '{addr}' conflicts with server.http_listen"
                        ));
                    }
                    if parsed_admin_listen
                        .as_ref()
                        .is_some_and(|r| r.as_ref().is_ok_and(|&l| socket_addrs_overlap(l, addr)))
                    {
                        errors.push(format!(
                            "{prefix}: listen address '{addr}' conflicts with server.admin_listen"
                        ));
                    }
                }
            }
            Err(_) => {
                errors.push(format!(
                    "{prefix}: listen '{}' is not a valid socket address (expected ip:port)",
                    tcp.listen
                ));
            }
        }
        if tcp.backends.is_empty() {
            errors.push(format!("{prefix}: backends must not be empty"));
        }
        for (b_idx, b) in tcp.backends.iter().enumerate() {
            if !is_valid_l4_backend(b) {
                errors.push(format!(
                    "{prefix}.backends[{b_idx}]: '{}' must be a valid host:port address with port > 0",
                    b
                ));
            }
        }
    }

    let mut seen_l4_udp: Vec<SocketAddr> = Vec::new();
    for (idx, udp) in cfg.l4.udp.iter().enumerate() {
        let prefix = format!("l4.udp[{idx}]");
        match udp.listen.parse::<SocketAddr>() {
            Ok(addr) => {
                if addr.port() == 0 {
                    errors.push(format!(
                        "{prefix}: listen address '{addr}' must specify a non-zero port"
                    ));
                } else {
                    if let Some(prev) = seen_l4_udp
                        .iter()
                        .copied()
                        .find(|&p| socket_addrs_overlap(p, addr))
                    {
                        errors.push(format!(
                            "{prefix}: listen address '{addr}' conflicts with previous l4.udp listener '{prev}'"
                        ));
                    } else {
                        seen_l4_udp.push(addr);
                    }
                    if cfg.server.is_http3_enabled()
                        && parsed_listen
                            .as_ref()
                            .is_ok_and(|&l| socket_addrs_overlap(l, addr))
                    {
                        errors.push(format!(
                            "{prefix}: UDP listen address '{addr}' conflicts with server.http3 on server.listen"
                        ));
                    }
                }
            }
            Err(_) => {
                errors.push(format!(
                    "{prefix}: listen '{}' is not a valid socket address (expected ip:port)",
                    udp.listen
                ));
            }
        }
        if udp.backends.is_empty() {
            errors.push(format!("{prefix}: backends must not be empty"));
        }
        for (b_idx, b) in udp.backends.iter().enumerate() {
            if !is_valid_l4_backend(b) {
                errors.push(format!(
                    "{prefix}.backends[{b_idx}]: '{}' must be a valid host:port address with port > 0",
                    b
                ));
            }
        }
    }

    let mut seen_routes: HashSet<RouteConflictKey> = HashSet::new();

    for (ep_idx, ep) in cfg.endpoints.iter().enumerate() {
        let prefix = format!("endpoints[{ep_idx}] ({})", ep.path);

        if !ep.path.starts_with('/') {
            errors.push(format!("{prefix}: path must start with '/'"));
        }

        if ep.path.chars().any(|c| c.is_control() || c.is_whitespace())
            || ep.path.contains('?')
            || ep.path.contains('#')
        {
            errors.push(format!(
                "{prefix}: path '{}' must not contain control characters, whitespace, '?', or '#'",
                ep.path
            ));
        }

        if ep.path_type != PathType::Template {
            if ep.path.contains('{') || ep.path.contains('}') {
                errors.push(format!(
                    "{prefix}: path_type '{:?}' must not contain template braces '{{' or '}}'",
                    ep.path_type
                ));
            }
            if !is_valid_path_prefix(&ep.path) {
                errors.push(format!(
                    "{prefix}: path '{}' must not contain whitespace, '?', or '#'",
                    ep.path
                ));
            }
        }

        let norm_route_path = if ep.path_type == PathType::Prefix {
            super::compiled::normalize_k8s_prefix(&ep.path)
        } else {
            ep.path.clone()
        };

        let method_upper = ep.method.to_uppercase();
        if method_upper != "ANY" && Method::from_bytes(method_upper.as_bytes()).is_err() {
            errors.push(format!("{prefix}: invalid HTTP method '{}'", ep.method));
        }

        let is_prefix = ep.path_type == PathType::Prefix;
        let route_protocols = canonical_route_protocols(ep.listener_protocol);

        let mut seen_hdr_match_names: HashSet<String> = HashSet::new();
        let mut norm_hdr_matches: Vec<(String, String)> =
            Vec::with_capacity(ep.match_headers.len());
        for (h_idx, hm) in ep.match_headers.iter().enumerate() {
            if hm.name.is_empty() || HeaderName::from_bytes(hm.name.as_bytes()).is_err() {
                errors.push(format!(
                    "{prefix}.match_headers[{h_idx}]: invalid header name '{}'",
                    hm.name
                ));
            } else {
                let lower = hm.name.to_ascii_lowercase();
                if !seen_hdr_match_names.insert(lower.clone()) {
                    errors.push(format!(
                        "{prefix}.match_headers[{h_idx}]: duplicate header matcher name '{}'",
                        hm.name
                    ));
                }
                if HeaderValue::from_str(&hm.value).is_err() {
                    errors.push(format!(
                        "{prefix}.match_headers[{h_idx}]: invalid header value for '{}'",
                        hm.name
                    ));
                }
                norm_hdr_matches.push((lower, hm.value.clone()));
            }
        }
        norm_hdr_matches.sort();

        let mut seen_qp_match_names: HashSet<&str> = HashSet::new();
        let mut norm_qp_matches: Vec<(String, String)> =
            Vec::with_capacity(ep.match_query_params.len());
        for (q_idx, qm) in ep.match_query_params.iter().enumerate() {
            if qm.name.is_empty() {
                errors.push(format!(
                    "{prefix}.match_query_params[{q_idx}]: query parameter name must not be empty"
                ));
            } else if qm.name.bytes().any(|b| b <= 0x1f || b == 0x7f)
                || qm.value.bytes().any(|b| b <= 0x1f || b == 0x7f)
            {
                errors.push(format!(
                    "{prefix}.match_query_params[{q_idx}]: query parameter name/value must not contain control characters"
                ));
            } else {
                if !seen_qp_match_names.insert(qm.name.as_str()) {
                    errors.push(format!(
                        "{prefix}.match_query_params[{q_idx}]: duplicate query parameter matcher name '{}'",
                        qm.name
                    ));
                }
                norm_qp_matches.push((qm.name.clone(), qm.value.clone()));
            }
        }
        norm_qp_matches.sort();

        if ep.hosts.is_empty() {
            let mut dup = false;
            for &protocol in route_protocols {
                if !seen_routes.insert(RouteConflictKey {
                    host: None,
                    protocol,
                    method: method_upper.clone(),
                    is_prefix,
                    path: norm_route_path.clone(),
                    match_headers: norm_hdr_matches.clone(),
                    match_query_params: norm_qp_matches.clone(),
                }) {
                    dup = true;
                }
            }
            if dup {
                errors.push(format!(
                    "{prefix}: duplicate route for {} {}",
                    method_upper, ep.path
                ));
            }
        } else {
            let mut ep_seen_hosts: HashSet<String> = HashSet::with_capacity(ep.hosts.len());
            for (h_idx, raw_host) in ep.hosts.iter().enumerate() {
                match normalize_route_host(raw_host) {
                    Ok(norm) => {
                        if !ep_seen_hosts.insert(norm.clone()) {
                            errors.push(format!(
                                "{prefix}.hosts[{h_idx}]: duplicate host '{raw_host}' on the same endpoint"
                            ));
                        } else {
                            let mut dup = false;
                            for &protocol in route_protocols {
                                if !seen_routes.insert(RouteConflictKey {
                                    host: Some(norm.clone()),
                                    protocol,
                                    method: method_upper.clone(),
                                    is_prefix,
                                    path: norm_route_path.clone(),
                                    match_headers: norm_hdr_matches.clone(),
                                    match_query_params: norm_qp_matches.clone(),
                                }) {
                                    dup = true;
                                }
                            }
                            if dup {
                                errors.push(format!(
                                    "{prefix}: duplicate route for {} {norm}{}",
                                    method_upper, ep.path
                                ));
                            }
                        }
                    }
                    Err(msg) => {
                        errors.push(format!("{prefix}.hosts[{h_idx}] ('{raw_host}'): {msg}"));
                    }
                }
            }
        }

        if let Some(t) = ep.timeout {
            check_duration_bounds(&format!("{prefix}.timeout"), t, false, &mut errors);
        }

        if let Some(max_b) = ep.max_body_bytes {
            if max_b == 0 {
                errors.push(format!("{prefix}: max_body_bytes must be greater than 0"));
            }
        }

        if let Some(hdrs) = &ep.input_headers {
            validate_header_names(&format!("{prefix}.input_headers"), hdrs, true, &mut errors);
        }

        if let Some(ttl) = ep.cache_ttl {
            check_duration_bounds(&format!("{prefix}.cache_ttl"), ttl, false, &mut errors);
        }

        if let Some(cm) = ep.cache_max_bytes {
            if cm == 0 {
                errors.push(format!("{prefix}: cache_max_bytes must be greater than 0"));
            } else if cm > cfg.server.cache_total_max_bytes {
                errors.push(format!(
                    "{prefix}: cache_max_bytes ({cm}) must not exceed server.cache_total_max_bytes ({})",
                    cfg.server.cache_total_max_bytes
                ));
            }
        }
        if let Some(comp) = &ep.compression {
            validate_compression_default_encoding(&prefix, comp, &mut errors);
        }

        if let Some(swr) = ep.cache_stale_while_revalidate {
            check_duration_bounds(
                &format!("{prefix}.cache_stale_while_revalidate"),
                swr,
                true,
                &mut errors,
            );
            if !swr.is_zero() && ep.cache_ttl.is_none() {
                errors.push(format!(
                    "{prefix}: cache_stale_while_revalidate requires cache_ttl to be set"
                ));
            }
        }

        if let Some(cors) = &ep.cors {
            validate_cors(&format!("{prefix}.cors"), cors, &mut errors);
        }

        if let Some(rl) = &ep.rate_limit {
            validate_rate_limit(&format!("{prefix}.rate_limit"), rl, &mut errors);
        }

        // Validate effective rate_limit identity strategy against effective auth
        {
            let effective_rl = match &ep.rate_limit {
                Some(rl) if rl.disabled => None,
                Some(rl) => Some(rl),
                None => cfg.rate_limit.as_ref().filter(|rl| !rl.disabled),
            };
            let effective_auth = match &ep.auth {
                Some(a) if a.disabled => None,
                Some(a) => Some(a),
                None => cfg.auth.as_ref().filter(|a| !a.disabled),
            };
            validate_rate_limit_auth_compat(
                &prefix,
                false,
                effective_rl,
                effective_auth,
                &mut errors,
            );
        }

        if let Some(auth) = &ep.auth {
            validate_auth(
                &format!("{prefix}.auth"),
                auth,
                listener_mtls_enabled,
                &mut errors,
            );
        }

        if let Some(authz) = &ep.authorization {
            let effective_auth = match &ep.auth {
                Some(a) if a.disabled => None,
                Some(a) => Some(a),
                None => cfg.auth.as_ref().filter(|a| !a.disabled),
            };
            let has_claims_auth =
                effective_auth.is_some_and(|a| a.jwt.is_some() || a.introspection.is_some());
            if !has_claims_auth {
                errors.push(format!(
                    "{prefix}.authorization requires effective 'jwt' or 'introspection' authentication (endpoint or global)"
                ));
            }
            if authz.scopes_all.is_empty()
                && authz.scopes_any.is_empty()
                && authz.roles_all.is_empty()
                && authz.roles_any.is_empty()
            {
                errors.push(format!(
                    "{prefix}.authorization must specify at least one of scopes_all, scopes_any, roles_all, or roles_any"
                ));
            }
            for (field, vals) in [
                ("scopes_all", &authz.scopes_all),
                ("scopes_any", &authz.scopes_any),
                ("roles_all", &authz.roles_all),
                ("roles_any", &authz.roles_any),
            ] {
                for (i, v) in vals.iter().enumerate() {
                    if v.trim().is_empty() {
                        errors.push(format!(
                            "{prefix}.authorization.{field}[{i}] must not be empty"
                        ));
                    }
                }
            }
            if !is_valid_field_path(&authz.roles_claim) {
                errors.push(format!(
                    "{prefix}.authorization.roles_claim '{}' is not a valid dot-separated claim path",
                    authz.roles_claim
                ));
            }
            if !is_valid_field_path(&authz.scope_claim) {
                errors.push(format!(
                    "{prefix}.authorization.scope_claim '{}' is not a valid dot-separated claim path",
                    authz.scope_claim
                ));
            }
        }

        validate_header_map(
            &format!("{prefix}.request_headers"),
            &ep.request_headers,
            &mut errors,
        );
        validate_header_map(
            &format!("{prefix}.add_request_headers"),
            &ep.add_request_headers,
            &mut errors,
        );
        validate_header_names(
            &format!("{prefix}.remove_request_headers"),
            &ep.remove_request_headers,
            false,
            &mut errors,
        );
        validate_header_map(
            &format!("{prefix}.response_headers"),
            &ep.response_headers,
            &mut errors,
        );
        validate_header_map(
            &format!("{prefix}.set_response_headers"),
            &ep.set_response_headers,
            &mut errors,
        );
        validate_header_names(
            &format!("{prefix}.remove_response_headers"),
            &ep.remove_response_headers,
            false,
            &mut errors,
        );

        if let Some(code) = ep.static_status {
            if !(400..=599).contains(&code) {
                errors.push(format!(
                    "{prefix}: static_status {code} must be between 400 and 599"
                ));
            }
            if !ep.backends.is_empty() {
                errors.push(format!(
                    "{prefix}: cannot configure both 'static_status' and 'backends' on the same endpoint"
                ));
            }
            if ep.redirect.is_some() {
                errors.push(format!(
                    "{prefix}: cannot configure both 'static_status' and 'redirect' on the same endpoint"
                ));
            }
            if ep.static_files.is_some() {
                errors.push(format!(
                    "{prefix}: cannot configure both 'static_status' and 'static_files' on the same endpoint"
                ));
            }
            if ep.cache_ttl.is_some()
                || ep.cache_max_bytes.is_some()
                || ep.cache_stale_while_revalidate.is_some()
            {
                errors.push(format!(
                    "{prefix}: cannot configure response caching on a 'static_status' endpoint"
                ));
            }
        } else if let Some(sf) = &ep.static_files {
            if !ep.backends.is_empty() {
                errors.push(format!(
                    "{prefix}: cannot configure both 'static_files' and 'backends' on the same endpoint"
                ));
            }
            if ep.redirect.is_some() {
                errors.push(format!(
                    "{prefix}: cannot configure both 'static_files' and 'redirect' on the same endpoint"
                ));
            }
            if ep.cache_ttl.is_some()
                || ep.cache_max_bytes.is_some()
                || ep.cache_stale_while_revalidate.is_some()
            {
                errors.push(format!(
                    "{prefix}: cannot configure response caching on a 'static_files' endpoint (use static_files.max_memory_cache_bytes)"
                ));
            }
            validate_static_files(&prefix, &ep.method, &ep.path, ep.path_type, sf, &mut errors);
        } else if let Some(redir) = &ep.redirect {
            if !ep.backends.is_empty() {
                errors.push(format!(
                    "{prefix}: cannot configure both 'redirect' and 'backends' on the same endpoint"
                ));
            }
            if ep.cache_ttl.is_some()
                || ep.cache_max_bytes.is_some()
                || ep.cache_stale_while_revalidate.is_some()
            {
                errors.push(format!(
                    "{prefix}: cannot configure response caching (cache_ttl/cache_max_bytes/cache_stale_while_revalidate) on a 'redirect' endpoint"
                ));
            }
            validate_redirect(
                &format!("{prefix}.redirect"),
                redir,
                ep.path_type,
                &mut errors,
            );
        } else {
            if ep.backends.is_empty() {
                errors.push(format!(
                    "{prefix}: must define at least one backend (or configure 'redirect' or 'static_files')"
                ));
            }

            if ep.output_encoding == OutputEncoding::NoOp && ep.backends.len() != 1 {
                errors.push(format!(
                    "{prefix}: output_encoding 'no-op' requires exactly 1 backend (found {})",
                    ep.backends.len()
                ));
            }
        }

        let route_params = extract_route_params(&ep.path);

        for (b_idx, backend) in ep.backends.iter().enumerate() {
            let b_prefix = format!("{prefix}.backends[{b_idx}]");
            validate_backend(&b_prefix, backend, &ep.path, &route_params, &mut errors);
        }

        if let Some(mirror) = &ep.mirror {
            if !mirror.percentage.is_finite() || !(0.0..=100.0).contains(&mirror.percentage) {
                errors.push(format!(
                    "{prefix}.mirror.percentage ({}) must be a finite number between 0.0 and 100.0",
                    mirror.percentage
                ));
            }
            if ep.redirect.is_some() || ep.static_status.is_some() || ep.static_files.is_some() {
                errors.push(format!(
                    "{prefix}: cannot configure 'mirror' on a 'redirect', 'static_status', or 'static_files' endpoint"
                ));
            }
            validate_backend(
                &format!("{prefix}.mirror.backend"),
                &mirror.backend,
                &ep.path,
                &route_params,
                &mut errors,
            );
        }
    }

    if let Some(default_backend) = &cfg.default_backend {
        let empty_params = HashSet::new();
        validate_backend(
            "default_backend",
            default_backend,
            "/",
            &empty_params,
            &mut errors,
        );
        validate_rate_limit_auth_compat(
            "default_backend",
            true,
            cfg.rate_limit.as_ref().filter(|rl| !rl.disabled),
            cfg.auth.as_ref().filter(|a| !a.disabled),
            &mut errors,
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::Validation(errors))
    }
}

fn validate_backend(
    b_prefix: &str,
    backend: &super::BackendConfig,
    route_path: &str,
    route_params: &HashSet<String>,
    errors: &mut Vec<String>,
) {
    if backend.hosts.is_empty() && backend.discovery.is_none() {
        errors.push(format!(
            "{b_prefix}: must configure either 'hosts' or 'discovery'"
        ));
    }
    if !backend.hosts.is_empty() && backend.discovery.is_some() {
        errors.push(format!(
            "{b_prefix}: cannot set both 'hosts' and 'discovery' on the same backend"
        ));
    }

    if let Some(disc) = &backend.discovery {
        let dns = disc.dns.trim();
        if dns.is_empty()
            || dns.contains("://")
            || dns.contains('/')
            || dns.contains(':')
            || dns.contains('?')
            || dns.contains('#')
            || dns.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            errors.push(format!(
                "{b_prefix}.discovery.dns '{}' is not a valid hostname",
                disc.dns
            ));
        }
        if disc.port == 0 {
            errors.push(format!("{b_prefix}.discovery.port must be >= 1"));
        }
        let scheme_lower = disc.scheme.to_lowercase();
        if scheme_lower != "http" && scheme_lower != "https" {
            errors.push(format!(
                "{b_prefix}.discovery.scheme '{}' must be 'http' or 'https'",
                disc.scheme
            ));
        }
        check_duration_bounds(
            &format!("{b_prefix}.discovery.refresh_interval"),
            disc.refresh_interval,
            false,
            errors,
        );
        if scheme_lower == "https"
            && backend
                .tls
                .as_ref()
                .is_none_or(|t| !t.insecure_skip_verify && t.server_name.is_none())
            && rustls::pki_types::ServerName::try_from(dns.to_string()).is_err()
        {
            errors.push(format!(
                "{b_prefix}.discovery.dns '{}' is not a valid TLS server_name for scheme 'https'",
                disc.dns
            ));
        }
    }

    for (h_idx, entry) in backend.hosts.iter().enumerate() {
        let host = entry.url();
        let safe_host = crate::config::redact_url_userinfo(host);
        if !host.starts_with("http://") && !host.starts_with("https://") {
            errors.push(format!(
                "{b_prefix}: host '{safe_host}' must start with http:// or https://"
            ));
        } else {
            match host.parse::<Uri>() {
                Ok(uri) if uri.query().is_some() => {
                    errors.push(format!(
                        "{b_prefix}: host '{safe_host}' must not include a query string"
                    ));
                }
                Ok(_) => {}
                Err(_) => {
                    errors.push(format!("{b_prefix}: host '{safe_host}' is not a valid URI"));
                }
            }
        }
        if entry.weight() == 0 {
            errors.push(format!("{b_prefix}.hosts[{h_idx}].weight must be >= 1"));
        }
    }

    if let Some(url_pattern) = &backend.url_pattern {
        if !url_pattern.starts_with('/') {
            errors.push(format!(
                "{b_prefix}: url_pattern '{url_pattern}' must start with '/'"
            ));
        }
        if url_pattern.contains('#')
            || url_pattern
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            errors.push(format!(
                "{b_prefix}: url_pattern '{url_pattern}' must not contain '#', whitespace, or control characters"
            ));
        }

        for param in extract_url_pattern_params(url_pattern) {
            if param.is_empty() || !route_params.contains(&param) {
                errors.push(format!(
                    "{b_prefix}: url_pattern '{url_pattern}' references undeclared route parameter '{{{param}}}' (not in route '{route_path}')"
                ));
            }
        }
    }

    if let Some(sp) = &backend.strip_prefix {
        if !is_valid_path_prefix(sp) {
            errors.push(format!(
                "{b_prefix}.strip_prefix '{sp}' must start with '/' and must not contain '?', '#', or whitespace"
            ));
        }
    }

    if let Some(ap) = &backend.add_prefix {
        if !is_valid_path_prefix(ap) {
            errors.push(format!(
                "{b_prefix}.add_prefix '{ap}' must start with '/' and must not contain '?', '#', or whitespace"
            ));
        }
    }

    if let Some(m) = &backend.method {
        if Method::from_bytes(m.to_uppercase().as_bytes()).is_err() {
            errors.push(format!("{b_prefix}: invalid HTTP method '{m}'"));
        }
    }

    if let Some(t) = backend.timeout {
        check_duration_bounds(&format!("{b_prefix}.timeout"), t, false, errors);
    }

    if !backend.allow.is_empty() && !backend.deny.is_empty() {
        errors.push(format!(
            "{b_prefix}: cannot set both 'allow' and 'deny' on the same backend"
        ));
    }

    if let Some(target) = &backend.target {
        if !is_valid_field_path(target) {
            errors.push(format!("{b_prefix}.target: invalid field path '{target}'"));
        }
    }

    for path in &backend.allow {
        if !is_valid_field_path(path) {
            errors.push(format!("{b_prefix}.allow: invalid field path '{path}'"));
        }
    }

    for path in &backend.deny {
        if !is_valid_field_path(path) {
            errors.push(format!("{b_prefix}.deny: invalid field path '{path}'"));
        }
    }

    for (from, to) in &backend.mapping {
        if !is_valid_field_path(from) {
            errors.push(format!(
                "{b_prefix}.mapping: invalid source field path '{from}'"
            ));
        }
        if !is_valid_field_path(to) {
            errors.push(format!(
                "{b_prefix}.mapping: invalid target field path '{to}'"
            ));
        }
    }

    validate_header_map(
        &format!("{b_prefix}.extra_headers"),
        &backend.extra_headers,
        errors,
    );
    validate_header_names(
        &format!("{b_prefix}.remove_request_headers"),
        &backend.remove_request_headers,
        false,
        errors,
    );

    if let Some(cb) = &backend.circuit_breaker {
        if cb.max_errors == 0 {
            errors.push(format!(
                "{b_prefix}.circuit_breaker.max_errors must be >= 1"
            ));
        }
        check_duration_bounds(
            &format!("{b_prefix}.circuit_breaker.timeout"),
            cb.timeout,
            false,
            errors,
        );
        if let Some(code) = cb.response_code {
            if !(200..=599).contains(&code) {
                errors.push(format!(
                    "{b_prefix}.circuit_breaker.response_code ({code}) must be between 200 and 599"
                ));
            }
        }
    }

    for (i, &code) in backend.retry_on_status.iter().enumerate() {
        if !(100..=599).contains(&code) {
            errors.push(format!(
                "{b_prefix}.retry_on_status[{i}] ({code}) must be between 100 and 599"
            ));
        }
    }

    check_duration_bounds(
        &format!("{b_prefix}.retry_backoff"),
        backend.retry_backoff,
        true,
        errors,
    );

    if let Some(rb) = &backend.retry_budget {
        if !rb.ratio.is_finite() || rb.ratio <= 0.0 || rb.ratio > 1.0 {
            errors.push(format!(
                "{b_prefix}.retry_budget.ratio must be a finite number in (0.0, 1.0]"
            ));
        }
    }

    if backend.http1_only && backend.http2_only {
        errors.push(format!(
            "{b_prefix}: cannot set both 'http1_only: true' and 'http2_only: true'"
        ));
    }
    if let Some(d) = backend.connect_timeout {
        check_duration_bounds(&format!("{b_prefix}.connect_timeout"), d, false, errors);
    }
    if let Some(d) = backend.pool_idle_timeout {
        check_duration_bounds(&format!("{b_prefix}.pool_idle_timeout"), d, true, errors);
    }
    if let Some(d) = backend.http2_keep_alive_interval {
        check_duration_bounds(
            &format!("{b_prefix}.http2_keep_alive_interval"),
            d,
            true,
            errors,
        );
    }
    if let Some(d) = backend.http2_keep_alive_timeout {
        check_duration_bounds(
            &format!("{b_prefix}.http2_keep_alive_timeout"),
            d,
            false,
            errors,
        );
    }

    if let Some(tls) = &backend.tls {
        if tls.client_cert_file.is_some() != tls.client_key_file.is_some() {
            errors.push(format!(
                "{b_prefix}.tls: client_cert_file and client_key_file must both be set together for mTLS"
            ));
        }
        if let Some(p) = &tls.ca_file {
            if p.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.ca_file must not be empty"));
            }
        }
        for (i, p) in tls.ca_files.iter().enumerate() {
            if p.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.ca_files[{i}] must not be empty"));
            }
        }
        for (i, pem) in tls.ca_pems.iter().enumerate() {
            if !pem.contains("-----BEGIN ") {
                errors.push(format!(
                    "{b_prefix}.tls.ca_pems[{i}] must contain PEM-encoded certificate data"
                ));
            }
        }
        if let Some(p) = &tls.client_cert_file {
            if p.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.client_cert_file must not be empty"));
            }
        }
        if let Some(p) = &tls.client_key_file {
            if p.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.client_key_file must not be empty"));
            }
        }
        if let Some(sn) = &tls.server_name {
            if sn.trim().is_empty() {
                errors.push(format!("{b_prefix}.tls.server_name must not be empty"));
            } else if rustls::pki_types::ServerName::try_from(sn.clone()).is_err() {
                errors.push(format!(
                    "{b_prefix}.tls.server_name '{sn}' is not a valid DNS name or IP"
                ));
            }
        }
    }

    if backend.host_header.is_some() && backend.preserve_host {
        errors.push(format!(
            "{b_prefix}: cannot set both 'host_header' and 'preserve_host: true'"
        ));
    }
    if let Some(hh) = &backend.host_header {
        if hh.trim().is_empty()
            || hh.parse::<http::uri::Authority>().is_err()
            || HeaderValue::from_str(hh).is_err()
        {
            errors.push(format!(
                "{b_prefix}.host_header '{hh}' is not a valid Host value"
            ));
        }
    }

    if let Some(hc) = &backend.health_check {
        if !hc.path.starts_with('/') {
            errors.push(format!(
                "{b_prefix}.health_check.path '{}' must start with '/'",
                hc.path
            ));
        }
        check_duration_bounds(
            &format!("{b_prefix}.health_check.interval"),
            hc.interval,
            false,
            errors,
        );
        check_duration_bounds(
            &format!("{b_prefix}.health_check.timeout"),
            hc.timeout,
            false,
            errors,
        );
        if hc.healthy_threshold == 0 {
            errors.push(format!(
                "{b_prefix}.health_check.healthy_threshold must be >= 1"
            ));
        }
        if hc.unhealthy_threshold == 0 {
            errors.push(format!(
                "{b_prefix}.health_check.unhealthy_threshold must be >= 1"
            ));
        }
        if !(100..=599).contains(&hc.expected_status) {
            errors.push(format!(
                "{b_prefix}.health_check.expected_status {} must be between 100 and 599",
                hc.expected_status
            ));
        }
        if let Some(sc) = &hc.scheme {
            if !sc.eq_ignore_ascii_case("http") && !sc.eq_ignore_ascii_case("https") {
                errors.push(format!(
                    "{b_prefix}.health_check.scheme '{sc}' must be 'http' or 'https'"
                ));
            }
        }
        if let Some(port) = hc.port {
            if port == 0 {
                errors.push(format!("{b_prefix}.health_check.port must be >= 1"));
            }
        }
        if let Some(host) = &hc.hostname {
            if host.trim().is_empty()
                || host.parse::<http::uri::Authority>().is_err()
                || HeaderValue::from_str(host).is_err()
            {
                errors.push(format!(
                    "{b_prefix}.health_check.hostname '{host}' is not a valid Host value"
                ));
            }
        }
        for (k, v) in &hc.headers {
            match http::header::HeaderName::from_bytes(k.as_bytes()) {
                Ok(hn) => {
                    if hn == http::header::HOST {
                        let trimmed = v.trim();
                        if trimmed.is_empty() || trimmed.parse::<http::uri::Authority>().is_err() {
                            errors.push(format!(
                                "{b_prefix}.health_check.headers['{k}'] '{v}' is not a valid Host value"
                            ));
                        }
                    }
                }
                Err(_) => {
                    errors.push(format!(
                        "{b_prefix}.health_check.headers key '{k}' is not a valid HTTP header name"
                    ));
                }
            }
            if HeaderValue::from_str(v).is_err() {
                errors.push(format!(
                    "{b_prefix}.health_check.headers['{k}'] is not a valid HTTP header value"
                ));
            }
        }
    }

    if let Some(od) = &backend.outlier_detection {
        if od.consecutive_failures == 0 {
            errors.push(format!(
                "{b_prefix}.outlier_detection.consecutive_failures must be >= 1"
            ));
        }
        check_duration_bounds(
            &format!("{b_prefix}.outlier_detection.base_ejection_time"),
            od.base_ejection_time,
            false,
            errors,
        );
        check_duration_bounds(
            &format!("{b_prefix}.outlier_detection.max_ejection_time"),
            od.max_ejection_time,
            false,
            errors,
        );
        if od.max_ejection_time < od.base_ejection_time {
            errors.push(format!(
                "{b_prefix}.outlier_detection.max_ejection_time must be >= base_ejection_time"
            ));
        }
        if let Some(decay) = od.ejection_decay {
            check_duration_bounds(
                &format!("{b_prefix}.outlier_detection.ejection_decay"),
                decay,
                false,
                errors,
            );
        }
    }
}

fn validate_redirect(
    prefix: &str,
    redir: &RedirectConfig,
    path_type: PathType,
    errors: &mut Vec<String>,
) {
    if !matches!(redir.status_code, 301 | 302 | 307 | 308) {
        errors.push(format!(
            "{prefix}.status_code {} must be one of 301, 302, 307, or 308",
            redir.status_code
        ));
    }
    if let Some(scheme) = &redir.scheme {
        if !matches!(scheme.as_str(), "http" | "https") {
            errors.push(format!(
                "{prefix}.scheme '{scheme}' must be 'http' or 'https'"
            ));
        }
    }
    if let Some(hostname) = &redir.hostname {
        match normalize_route_host(hostname) {
            Ok(norm) if norm.starts_with("*.") => {
                errors.push(format!(
                    "{prefix}.hostname '{hostname}' must not be a wildcard"
                ));
            }
            Ok(_) => {}
            Err(msg) => {
                errors.push(format!("{prefix}.hostname '{hostname}': {msg}"));
            }
        }
    }
    if redir.port == Some(0) {
        errors.push(format!("{prefix}.port must be between 1 and 65535"));
    }
    if redir.path.is_some() && redir.replace_prefix.is_some() {
        errors.push(format!(
            "{prefix}: cannot set both 'path' and 'replace_prefix'"
        ));
    }
    if let Some(p) = &redir.path {
        if !is_valid_path_prefix(p) {
            errors.push(format!(
                "{prefix}.path '{p}' must be a valid path starting with '/'"
            ));
        }
    }
    if let Some(rp) = &redir.replace_prefix {
        if path_type != PathType::Prefix {
            errors.push(format!(
                "{prefix}.replace_prefix requires endpoint path_type: 'prefix'"
            ));
        }
        if !is_valid_path_prefix(rp) {
            errors.push(format!(
                "{prefix}.replace_prefix '{rp}' must be a valid path starting with '/'"
            ));
        }
    }
}

fn validate_static_files(
    prefix: &str,
    method: &str,
    ep_path: &str,
    path_type: PathType,
    sf: &StaticFilesConfig,
    errors: &mut Vec<String>,
) {
    let sf_prefix = format!("{prefix}.static_files");
    let upper_method = method.to_ascii_uppercase();
    if !matches!(upper_method.as_str(), "GET" | "HEAD" | "ANY") {
        errors.push(format!(
            "{prefix}: static_files endpoints only support GET, HEAD, or ANY method (got '{method}')"
        ));
    }
    if path_type == PathType::Template && !extract_route_params(ep_path).is_empty() {
        errors.push(format!(
            "{prefix}: static_files endpoint path '{ep_path}' must not contain template parameters (use path_type: 'prefix')"
        ));
    }
    if sf.root.trim().is_empty() || sf.root.contains('\0') {
        errors.push(format!(
            "{sf_prefix}.root must be a non-empty filesystem directory path"
        ));
    } else {
        let p = std::path::Path::new(&sf.root);
        match std::fs::metadata(p) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                errors.push(format!("{sf_prefix}.root '{}' is not a directory", sf.root));
            }
            Err(e) => {
                errors.push(format!(
                    "{sf_prefix}.root '{}' is not accessible: {e}",
                    sf.root
                ));
            }
        }
    }
    if !sf.index.is_empty()
        && crate::proxy::l7::static_files::parse_safe_relative_path(&sf.index).is_none()
    {
        errors.push(format!(
            "{sf_prefix}.index '{}' must be a safe relative path without '..', leading '/', or control characters",
            sf.index
        ));
    }
    if let Some(fb) = &sf.spa_fallback {
        if crate::proxy::l7::static_files::parse_safe_relative_path(fb).is_none() {
            errors.push(format!(
                "{sf_prefix}.spa_fallback '{fb}' must be a non-empty safe relative path without '..', leading '/', or control characters"
            ));
        }
    }
    if let Some(cc) = &sf.cache_control {
        if cc.is_empty() || HeaderValue::from_str(cc).is_err() {
            errors.push(format!(
                "{sf_prefix}.cache_control '{cc}' must be a non-empty valid HTTP header value"
            ));
        }
    }
    if let Some(icc) = &sf.immutable_cache_control {
        if icc.is_empty() || HeaderValue::from_str(icc).is_err() {
            errors.push(format!(
                "{sf_prefix}.immutable_cache_control '{icc}' must be a non-empty valid HTTP header value"
            ));
        }
    }
    for (i, p) in sf.immutable_prefixes.iter().enumerate() {
        if !is_valid_path_prefix(p)
            || p.contains("//")
            || p.contains('\\')
            || p.split('/').any(|seg| seg == "." || seg == "..")
        {
            errors.push(format!(
                "{sf_prefix}.immutable_prefixes[{i}] ('{p}') must be a clean normalized path starting with '/' (no '//', '\\', or dot segments)"
            ));
        }
    }
    for (i, ext) in sf.immutable_extensions.iter().enumerate() {
        if ext.is_empty() || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
            errors.push(format!(
                "{sf_prefix}.immutable_extensions[{i}] ('{ext}') must be a non-empty ASCII alphanumeric extension without leading '.'"
            ));
        }
    }
}

fn is_valid_field_path(path: &str) -> bool {
    !path.is_empty() && path.split('.').all(|seg| !seg.is_empty())
}

pub(crate) fn is_valid_path_prefix(prefix: &str) -> bool {
    prefix.starts_with('/')
        && !prefix.contains('?')
        && !prefix.contains('#')
        && !prefix.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

/// Extract declared parameter names from a route path (supports `{name}` and `{*wildcard}`).
fn extract_route_params(path: &str) -> HashSet<String> {
    let mut params = HashSet::new();
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            // Skip escaped literal `{{` in matchit route syntax
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            if let Some(end_rel) = path[i + 1..].find('}') {
                let raw = path[i + 1..i + 1 + end_rel].trim();
                let name = raw.strip_prefix('*').unwrap_or(raw).trim();
                if !name.is_empty() {
                    params.insert(name.to_string());
                }
                i = i + 1 + end_rel + 1;
                continue;
            }
        }
        i += 1;
    }
    params
}

/// Extract `{param}` placeholders referenced by a backend `url_pattern` (matching `CompiledUrlTemplate`).
fn extract_url_pattern_params(pattern: &str) -> Vec<String> {
    let mut params = Vec::new();
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if let Some(end_rel) = pattern[i + 1..].find('}') {
                let name = pattern[i + 1..i + 1 + end_rel].trim().to_string();
                params.push(name);
                i = i + 1 + end_rel + 1;
                continue;
            }
        }
        i += 1;
    }
    params
}

fn validate_cluster(cluster: &ClusterConfig, errors: &mut Vec<String>) {
    if !cluster.enabled {
        return;
    }

    let url = &cluster.redis.url;
    if url != url.trim() {
        errors.push(format!(
            "cluster.redis.url '{}' must not have leading or trailing whitespace",
            super::redact_url_userinfo(url)
        ));
    } else if !(url.starts_with("redis://") || url.starts_with("rediss://")) {
        errors.push(format!(
            "cluster.redis.url '{}' must start with redis:// or rediss://",
            super::redact_url_userinfo(url)
        ));
    } else if redis::IntoConnectionInfo::into_connection_info(url.as_str()).is_err() {
        errors.push(format!(
            "cluster.redis.url '{}' is not a valid Redis URI",
            super::redact_url_userinfo(url)
        ));
    }

    check_duration_bounds(
        "cluster.redis.timeout",
        cluster.redis.timeout,
        false,
        errors,
    );
    if cluster.redis.pool_size == 0 {
        errors.push("cluster.redis.pool_size must be >= 1".into());
    }
    if cluster.rate_limit.max_batch == 0 {
        errors.push("cluster.rate_limit.max_batch must be >= 1".into());
    }
    check_duration_bounds(
        "cluster.rate_limit.settle_interval",
        cluster.rate_limit.settle_interval,
        false,
        errors,
    );
    if cluster.cache.max_entry_bytes == 0 {
        errors.push("cluster.cache.max_entry_bytes must be greater than 0".into());
    }
    if cluster.health.max_remote_ejection_percent > 100 {
        errors.push("cluster.health.max_remote_ejection_percent must be <= 100".into());
    }
}

fn validate_cors(prefix: &str, cors: &CorsConfig, errors: &mut Vec<String>) {
    if cors.disabled {
        return;
    }
    if cors.allow_credentials && cors.allow_origins.iter().any(|o| o.trim() == "*") {
        errors.push(format!(
            "{prefix}: cannot combine allow_origins '*' with allow_credentials: true"
        ));
    }
    for (i, pat) in cors.allow_origin_regexes.iter().enumerate() {
        if let Err(e) = crate::regex_engine::SimpleRegex::new(pat) {
            errors.push(format!(
                "{prefix}.allow_origin_regexes[{i}] invalid regex '{pat}': {e}"
            ));
        }
    }
    if HeaderValue::from_str(&cors.allow_methods.join(", ")).is_err() {
        errors.push(format!(
            "{prefix}.allow_methods contains invalid header characters"
        ));
    }
    if HeaderValue::from_str(&cors.allow_headers.join(", ")).is_err() {
        errors.push(format!(
            "{prefix}.allow_headers contains invalid header characters"
        ));
    }
    if !cors.expose_headers.is_empty()
        && HeaderValue::from_str(&cors.expose_headers.join(", ")).is_err()
    {
        errors.push(format!(
            "{prefix}.expose_headers contains invalid header characters"
        ));
    }
    check_duration_bounds(&format!("{prefix}.max_age"), cors.max_age, true, errors);
}

fn validate_rate_limit(prefix: &str, rl: &RateLimitConfig, errors: &mut Vec<String>) {
    if rl.disabled {
        return;
    }
    if !rl.per_second.is_finite() || rl.per_second <= 0.0 {
        errors.push(format!(
            "{prefix}.per_second must be a positive finite number"
        ));
    }
    if let Some(burst) = rl.burst {
        if burst == 0 {
            errors.push(format!("{prefix}.burst must be >= 1"));
        }
    }
    if rl.overflow_multiplier == 0 {
        errors.push(format!("{prefix}.overflow_multiplier must be >= 1"));
    }
    match rl.strategy {
        RateLimitStrategy::Header => match rl.header.as_deref().map(str::trim) {
            Some(h) if !h.is_empty() => {
                if HeaderName::from_bytes(h.as_bytes()).is_err() {
                    errors.push(format!(
                        "{prefix}.header '{h}' is not a valid HTTP header name"
                    ));
                }
            }
            _ => {
                errors.push(format!(
                    "{prefix}.header must be set when strategy is 'header'"
                ));
            }
        },
        RateLimitStrategy::JwtClaim => match rl.claim.as_deref().map(str::trim) {
            Some(c) if is_valid_field_path(c) => {}
            Some(c) => {
                errors.push(format!(
                    "{prefix}.claim '{c}' is not a valid dot-separated claim path"
                ));
            }
            None => {
                errors.push(format!(
                    "{prefix}.claim must be set when strategy is 'jwt_claim'"
                ));
            }
        },
        _ => {}
    }
}

fn validate_auth(
    prefix: &str,
    auth: &AuthConfig,
    listener_mtls_enabled: bool,
    errors: &mut Vec<String>,
) {
    if auth.disabled {
        return;
    }
    if auth.api_key.is_none()
        && auth.jwt.is_none()
        && auth.introspection.is_none()
        && auth.mtls.is_none()
    {
        errors.push(format!(
            "{prefix}: must configure at least one of 'api_key', 'jwt', 'introspection', or 'mtls'"
        ));
    }
    if auth.jwt.is_some() && auth.introspection.is_some() {
        errors.push(format!(
            "{prefix}: 'jwt' and 'introspection' are mutually exclusive on the same auth block"
        ));
    }
    if let Some(mtls) = &auth.mtls {
        for (idx, s) in mtls.allowed_subjects.iter().enumerate() {
            if s.trim().is_empty() {
                errors.push(format!(
                    "{prefix}.mtls.allowed_subjects[{idx}] must not be empty"
                ));
            }
        }
        for (idx, s) in mtls.allowed_sans.iter().enumerate() {
            if s.trim().is_empty() {
                errors.push(format!(
                    "{prefix}.mtls.allowed_sans[{idx}] must not be empty"
                ));
            }
        }
        if !mtls.required && mtls.allowed_subjects.is_empty() && mtls.allowed_sans.is_empty() {
            errors.push(format!(
                "{prefix}.mtls must set 'required: true' or configure non-empty 'allowed_subjects' / 'allowed_sans' (empty mtls block would fail open)"
            ));
        }
        if (mtls.required || !mtls.allowed_subjects.is_empty() || !mtls.allowed_sans.is_empty())
            && !listener_mtls_enabled
        {
            errors.push(format!(
                "{prefix}.mtls requires server.tls.client_auth with mode 'optional' or 'required'"
            ));
        }
    }
    if let Some(ak) = &auth.api_key {
        if ak.keys.is_empty() {
            errors.push(format!("{prefix}.api_key.keys must not be empty"));
        }
        for (idx, k) in ak.keys.iter().enumerate() {
            if k.trim().is_empty() {
                errors.push(format!("{prefix}.api_key.keys[{idx}] must not be empty"));
            }
        }
        if HeaderName::from_bytes(ak.header.as_bytes()).is_err() {
            errors.push(format!(
                "{prefix}.api_key.header '{}' is not a valid header name",
                ak.header
            ));
        }
    }
    if let Some(jwt) = &auth.jwt {
        let has_secret = jwt.secret.as_deref().is_some_and(|s| !s.is_empty());
        let has_jwks = jwt.jwks_url.as_deref().is_some_and(|s| !s.is_empty());
        if !has_secret && !has_jwks {
            errors.push(format!(
                "{prefix}.jwt: must configure either 'secret' or 'jwks_url'"
            ));
        }
        if has_secret && has_jwks {
            errors.push(format!(
                "{prefix}.jwt: cannot set both 'secret' and 'jwks_url'"
            ));
        }
        if let Some(url) = &jwt.jwks_url {
            let redacted_url = super::redact_url_userinfo(url);
            if !url.starts_with("http://") && !url.starts_with("https://") {
                errors.push(format!(
                    "{prefix}.jwt.jwks_url '{redacted_url}' must start with http:// or https://"
                ));
            } else if url
                .parse::<Uri>()
                .ok()
                .is_none_or(|u| u.authority().is_none())
            {
                errors.push(format!(
                    "{prefix}.jwt.jwks_url '{redacted_url}' is not a valid URI"
                ));
            }
            check_duration_bounds(
                &format!("{prefix}.jwt.jwks_refresh_interval"),
                jwt.jwks_refresh_interval,
                false,
                errors,
            );
        }
        let alg = jwt.algorithm.to_uppercase();
        if !SUPPORTED_JWT_ALGS.contains(&alg.as_str()) {
            errors.push(format!(
                "{prefix}.jwt.algorithm '{}' is unsupported (supported: {})",
                jwt.algorithm,
                SUPPORTED_JWT_ALGS.join(", ")
            ));
        } else if matches!(alg.as_str(), "HS256" | "HS384" | "HS512") {
            if has_jwks {
                errors.push(format!(
                    "{prefix}.jwt: jwks_url requires an asymmetric algorithm (RS256/RS384/RS512/ES256/ES384), got {alg}"
                ));
            }
            if let Some(secret) = &jwt.secret {
                if !secret.is_empty() && secret.len() < 32 {
                    errors.push(format!(
                        "{prefix}.jwt.secret must be at least 32 bytes for {alg} (got {} bytes)",
                        secret.len()
                    ));
                }
            }
        }
        if HeaderName::from_bytes(jwt.header.as_bytes()).is_err() {
            errors.push(format!(
                "{prefix}.jwt.header '{}' is not a valid header name",
                jwt.header
            ));
        }
        for hdr in jwt.propagate_claims.values() {
            if HeaderName::from_bytes(hdr.as_bytes()).is_err() {
                errors.push(format!(
                    "{prefix}.jwt.propagate_claims contains invalid header name '{hdr}'"
                ));
            }
        }
    }
    if let Some(intro) = &auth.introspection {
        let redacted_intro_url = super::redact_url_userinfo(&intro.url);
        if !intro.url.starts_with("http://") && !intro.url.starts_with("https://") {
            errors.push(format!(
                "{prefix}.introspection.url '{redacted_intro_url}' must start with http:// or https://"
            ));
        } else if intro
            .url
            .parse::<Uri>()
            .ok()
            .is_none_or(|u| u.authority().is_none())
        {
            errors.push(format!(
                "{prefix}.introspection.url '{redacted_intro_url}' is not a valid URI"
            ));
        }
        if intro.client_id.trim().is_empty() {
            errors.push(format!(
                "{prefix}.introspection.client_id must not be empty"
            ));
        }
        if intro.client_secret.trim().is_empty() {
            errors.push(format!(
                "{prefix}.introspection.client_secret must not be empty"
            ));
        }
        check_duration_bounds(
            &format!("{prefix}.introspection.timeout"),
            intro.timeout,
            false,
            errors,
        );
        check_duration_bounds(
            &format!("{prefix}.introspection.cache_ttl"),
            intro.cache_ttl,
            false,
            errors,
        );
        check_duration_bounds(
            &format!("{prefix}.introspection.negative_cache_ttl"),
            intro.negative_cache_ttl,
            true,
            errors,
        );
        if intro.cache_max_entries == 0 {
            errors.push(format!(
                "{prefix}.introspection.cache_max_entries must be >= 1"
            ));
        }
        if HeaderName::from_bytes(intro.header.as_bytes()).is_err() {
            errors.push(format!(
                "{prefix}.introspection.header '{}' is not a valid header name",
                intro.header
            ));
        }
        for hdr in intro.propagate_claims.values() {
            if HeaderName::from_bytes(hdr.as_bytes()).is_err() {
                errors.push(format!(
                    "{prefix}.introspection.propagate_claims contains invalid header name '{hdr}'"
                ));
            }
        }
        if let Some(cb) = &intro.circuit_breaker {
            if cb.max_errors == 0 {
                errors.push(format!(
                    "{prefix}.introspection.circuit_breaker.max_errors must be >= 1"
                ));
            }
            check_duration_bounds(
                &format!("{prefix}.introspection.circuit_breaker.timeout"),
                cb.timeout,
                false,
                errors,
            );
            if let Some(code) = cb.response_code {
                if !(200..=599).contains(&code) {
                    errors.push(format!(
                        "{prefix}.introspection.circuit_breaker.response_code ({code}) must be between 200 and 599"
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::GatewayConfig;

    #[test]
    fn rejects_empty_api_keys_and_short_hmac_secrets() {
        let yaml_empty_key = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
auth:
  api_key:
    keys: [""]
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_empty_key)
            .unwrap_err()
            .to_string();
        assert!(err.contains("api_key.keys[0]"), "got: {err}");

        let yaml_short_jwt = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
auth:
  jwt:
    secret: "too-short-secret"
    algorithm: "HS256"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_short_jwt)
            .unwrap_err()
            .to_string();
        assert!(err.contains("at least 32 bytes"), "got: {err}");

        let yaml_ok_jwt = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
auth:
  jwt:
    secret: "0123456789abcdef0123456789abcdef"
    algorithm: "HS256"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        assert!(GatewayConfig::from_yaml_str(yaml_ok_jwt).is_ok());
    }

    #[test]
    fn rejects_cors_wildcard_with_credentials() {
        let yaml_global = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cors:
  allow_origins: ["*"]
  allow_credentials: true
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_global)
            .unwrap_err()
            .to_string();
        assert!(err.contains("allow_credentials"), "got: {err}");

        let yaml_endpoint = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    cors:
      allow_origins: ["https://ok.example", "*"]
      allow_credentials: true
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_endpoint)
            .unwrap_err()
            .to_string();
        assert!(err.contains("endpoints[0]"), "got: {err}");
        assert!(err.contains("allow_credentials"), "got: {err}");
    }

    #[test]
    fn validates_admin_listen_address() {
        let yaml_bad = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  admin_listen: "not-a-socket"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_bad)
            .unwrap_err()
            .to_string();
        assert!(err.contains("server.admin_listen"), "got: {err}");

        let yaml_same = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  admin_listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_same)
            .unwrap_err()
            .to_string();
        assert!(err.contains("identical to server.listen"), "got: {err}");
    }

    #[test]
    fn debug_formatting_redacts_secrets_and_validates_retry_and_connect_timeout() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  connect_timeout: "1s"
  upstream_tcp_keepalive: "30s"
  upstream_http2_keep_alive_interval: "15s"
  upstream_http2_keep_alive_timeout: "5s"
tracing:
  enabled: false
  headers:
    Authorization: "Bearer super-secret-otlp-token"
auth:
  api_key:
    keys: ["super-secret-api-key-1"]
  jwt:
    secret: "super-secret-jwt-hmac-key-0123456789"
    algorithm: "HS256"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
        retry_on_status: [429, 502, 503, 504]
        retry_budget:
          ratio: 0.25
          min_retries_per_sec: 5
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("super-secret-api-key-1"),
            "leaked api_key: {dbg}"
        );
        assert!(
            !dbg.contains("super-secret-jwt-hmac-key"),
            "leaked jwt secret: {dbg}"
        );
        assert!(
            !dbg.contains("super-secret-otlp-token"),
            "leaked tracing header: {dbg}"
        );

        let bad_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  connect_timeout: "0s"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
        retry_on_status: [999]
        retry_budget:
          ratio: 1.5
"#;
        let err = GatewayConfig::from_yaml_str(bad_yaml)
            .unwrap_err()
            .to_string();
        assert!(err.contains("server.connect_timeout"), "got: {err}");
        assert!(err.contains("retry_on_status"), "got: {err}");
        assert!(err.contains("retry_budget.ratio"), "got: {err}");
    }

    #[test]
    fn validates_path_and_header_manipulation_fields() {
        let ok_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
request_headers:
  X-Gateway-Env: "prod"
remove_request_headers: ["Cookie"]
set_response_headers:
  X-Frame-Options: "DENY"
remove_response_headers: ["Server", "X-Powered-By"]
endpoints:
  - path: "/api/v1/{*rest}"
    method: "ANY"
    output_encoding: "no-op"
    input_headers: ["*"]
    request_headers:
      X-Service: "users"
    remove_request_headers: ["X-Debug"]
    set_response_headers:
      Cache-Control: "no-store"
    remove_response_headers: ["X-Internal"]
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        strip_prefix: "/api/v1"
        add_prefix: "/internal/v2"
        remove_request_headers: ["X-Secret"]
"#;
        assert!(GatewayConfig::from_yaml_str(ok_yaml).is_ok());

        let bad_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
remove_request_headers: ["bad header"]
remove_response_headers: ["bad resp"]
endpoints:
  - path: "/api/{*rest}"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        strip_prefix: "no-leading-slash"
        add_prefix: "/has?query"
"#;
        let err = GatewayConfig::from_yaml_str(bad_yaml)
            .unwrap_err()
            .to_string();
        assert!(err.contains("remove_request_headers"), "got: {err}");
        assert!(err.contains("remove_response_headers"), "got: {err}");
        assert!(err.contains("strip_prefix"), "got: {err}");
        assert!(err.contains("add_prefix"), "got: {err}");
    }

    #[test]
    fn validates_identity_rate_limit_and_weighted_hosts() {
        let ok_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/by-header"
    rate_limit:
      per_second: 10
      strategy: "header"
      header: "X-Tenant-Id"
    backends:
      - lb_strategy: "least_connections"
        hosts:
          - url: "http://127.0.0.1:9001"
            weight: 90
          - url: "http://127.0.0.1:9002"
            weight: 10
  - path: "/by-key"
    auth:
      api_key:
        keys: ["k1"]
    rate_limit:
      per_second: 10
      strategy: "api_key"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - path: "/by-claim"
    auth:
      jwt:
        secret: "0123456789abcdef0123456789abcdef"
        algorithm: "HS256"
    rate_limit:
      per_second: 10
      strategy: "jwt_claim"
      claim: "tenant.id"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        assert!(GatewayConfig::from_yaml_str(ok_yaml).is_ok());

        let bad_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/bad-header"
    rate_limit:
      per_second: 10
      strategy: "header"
    backends:
      - hosts:
          - url: "http://127.0.0.1:9001"
            weight: 0
  - path: "/bad-key"
    rate_limit:
      per_second: 10
      strategy: "api_key"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - path: "/bad-claim"
    rate_limit:
      per_second: 10
      strategy: "jwt_claim"
      claim: "bad..claim"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        let err = GatewayConfig::from_yaml_str(bad_yaml)
            .unwrap_err()
            .to_string();
        assert!(err.contains("header must be set"), "got: {err}");
        assert!(err.contains("weight must be >= 1"), "got: {err}");
        assert!(err.contains("requires effective 'api_key'"), "got: {err}");
        assert!(
            err.contains("not a valid dot-separated claim path"),
            "got: {err}"
        );
        assert!(
            err.contains("requires effective 'jwt' or 'introspection'"),
            "got: {err}"
        );
    }

    #[test]
    fn rejects_undeclared_url_pattern_params() {
        let yaml_bad = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/users/{id}"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/users/{user_id}"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_bad)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("undeclared route parameter '{user_id}'"),
            "got: {err}"
        );

        let yaml_ok = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/users/{id}/files/{*rest}"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/v2/{rest}?owner={id}"
"#;
        assert!(GatewayConfig::from_yaml_str(yaml_ok).is_ok());

        let yaml_zero_total = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  cache_total_max_bytes: 0
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_zero_total)
            .unwrap_err()
            .to_string();
        assert!(err.contains("server.cache_total_max_bytes"), "got: {err}");
    }

    #[test]
    fn validates_backend_tls_config() {
        let yaml_half_mtls = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["https://127.0.0.1:9443"]
        url_pattern: "/a"
        tls:
          client_cert_file: "/tmp/client.pem"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_half_mtls)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("client_cert_file and client_key_file"),
            "got: {err}"
        );

        let yaml_bad_sni = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["https://127.0.0.1:9443"]
        url_pattern: "/a"
        tls:
          server_name: "bad host name!"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_bad_sni)
            .unwrap_err()
            .to_string();
        assert!(err.contains("server_name"), "got: {err}");
    }

    #[test]
    fn validates_backend_host_override() {
        let yaml_both = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
        host_header: "api.internal"
        preserve_host: true
"#;
        let err = GatewayConfig::from_yaml_str(yaml_both)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("host_header") && err.contains("preserve_host"),
            "got: {err}"
        );

        let yaml_bad = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
        host_header: "bad host/path"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_bad)
            .unwrap_err()
            .to_string();
        assert!(err.contains("host_header"), "got: {err}");
    }

    #[test]
    fn validates_health_check_and_outlier_detection() {
        let yaml_bad = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
        health_check:
          path: "no-slash"
          interval: "0s"
          timeout: "0s"
          healthy_threshold: 0
          unhealthy_threshold: 0
          expected_status: 99
        outlier_detection:
          consecutive_failures: 0
          base_ejection_time: "10s"
          max_ejection_time: "5s"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_bad)
            .unwrap_err()
            .to_string();
        assert!(err.contains("health_check.path"), "got: {err}");
        assert!(err.contains("health_check.interval"), "got: {err}");
        assert!(err.contains("health_check.timeout"), "got: {err}");
        assert!(err.contains("health_check.healthy_threshold"), "got: {err}");
        assert!(
            err.contains("health_check.unhealthy_threshold"),
            "got: {err}"
        );
        assert!(err.contains("health_check.expected_status"), "got: {err}");
        assert!(
            err.contains("outlier_detection.consecutive_failures"),
            "got: {err}"
        );
        assert!(
            err.contains("outlier_detection.max_ejection_time"),
            "got: {err}"
        );
    }

    #[test]
    fn validates_backend_discovery_and_hosts_exclusivity() {
        let yaml_neither = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_neither)
            .unwrap_err()
            .to_string();
        assert!(err.contains("either 'hosts' or 'discovery'"), "got: {err}");

        let yaml_both = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        discovery:
          dns: "svc.internal"
          port: 8080
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_both)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot set both 'hosts' and 'discovery'"),
            "got: {err}"
        );

        let yaml_bad_disc = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - discovery:
          dns: "http://bad/host"
          port: 0
          scheme: "ftp"
          refresh_interval: "0s"
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_bad_disc)
            .unwrap_err()
            .to_string();
        assert!(err.contains("discovery.dns"), "got: {err}");
        assert!(err.contains("discovery.port"), "got: {err}");
        assert!(err.contains("discovery.scheme"), "got: {err}");
        assert!(err.contains("discovery.refresh_interval"), "got: {err}");
    }

    #[test]
    fn validates_rate_limit_overflow_multiplier() {
        let yaml_zero = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
rate_limit:
  per_second: 10
  strategy: "ip"
  overflow_multiplier: 0
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_zero)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("rate_limit.overflow_multiplier must be >= 1"),
            "got: {err}"
        );

        let yaml_default = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
rate_limit:
  per_second: 10
  strategy: "ip"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml_default).unwrap();
        assert_eq!(cfg.rate_limit.unwrap().overflow_multiplier, 10);
    }

    #[test]
    fn validates_server_write_timeout() {
        let yaml_zero = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  write_timeout: "0s"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_zero)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("server.write_timeout must be greater than 0"),
            "got: {err}"
        );

        let yaml_default = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml_default).unwrap();
        assert_eq!(cfg.server.write_timeout, std::time::Duration::from_secs(60));
    }

    #[test]
    fn validates_metrics_latency_buckets() {
        let yaml_bad = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
metrics:
  latency_buckets: [0.1, 0.05, -1.0]
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_bad)
            .unwrap_err()
            .to_string();
        assert!(err.contains("strictly greater"), "got: {err}");
        assert!(err.contains("positive finite"), "got: {err}");

        let yaml_ok = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
metrics:
  latency_buckets: [0.005, 0.05, 0.5]
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml_ok).unwrap();
        assert_eq!(cfg.metrics.latency_buckets, vec![0.005, 0.05, 0.5]);
    }

    #[test]
    fn validates_tracing_config() {
        let yaml_bad = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
tracing:
  enabled: true
  otlp_endpoint: "ftp://collector:4317"
  service_name: "   "
  sample_ratio: 1.5
  headers:
    "bad header": "val"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_bad)
            .unwrap_err()
            .to_string();
        assert!(err.contains("tracing.sample_ratio"), "got: {err}");
        assert!(err.contains("tracing.otlp_endpoint"), "got: {err}");
        assert!(err.contains("tracing.service_name"), "got: {err}");
        assert!(err.contains("tracing.headers"), "got: {err}");

        let yaml_ok = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
tracing:
  enabled: true
  otlp_endpoint: "http://127.0.0.1:4318/v1/traces"
  protocol: "http"
  service_name: "axle-edge"
  sample_ratio: 0.25
  trust_incoming_trace: true
  headers:
    authorization: "Bearer tok"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml_ok).unwrap();
        assert!(cfg.tracing.enabled);
        assert_eq!(
            cfg.tracing.protocol,
            Some(crate::config::OtlpProtocol::Http)
        );
        assert!(cfg.tracing.trust_incoming_trace);
        assert_eq!(cfg.tracing.sample_ratio, 0.25);
    }

    #[test]
    fn validates_listener_mtls_and_endpoint_auth_mtls() {
        let yaml_missing_ca = r#"
version: 1
server:
  listen: "127.0.0.1:8443"
  tls:
    cert_path: "/tmp/s.crt"
    key_path: "/tmp/s.key"
    client_auth:
      mode: "required"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_missing_ca)
            .unwrap_err()
            .to_string();
        assert!(err.contains("client_auth.ca_file"), "got: {err}");

        let yaml_mtls_without_listener = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    auth:
      mtls:
        required: true
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_mtls_without_listener)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("requires server.tls.client_auth"),
            "got: {err}"
        );

        let yaml_ok = r#"
version: 1
server:
  listen: "127.0.0.1:8443"
  tls:
    cert_path: "/tmp/s.crt"
    key_path: "/tmp/s.key"
    client_auth:
      mode: "optional"
      ca_file: "/tmp/ca.pem"
endpoints:
  - path: "/a"
    auth:
      mtls:
        required: true
        allowed_sans: ["svc-a.internal"]
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml_ok).unwrap();
        assert_eq!(
            cfg.server.tls.unwrap().client_auth.unwrap().mode,
            crate::config::ClientAuthMode::Optional
        );
    }

    #[test]
    fn validates_endpoint_authorization() {
        let yaml_no_auth = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/admin"
    authorization:
      roles_any: ["admin"]
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/admin"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_no_auth)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("authorization requires effective"),
            "got: {err}"
        );

        let yaml_disabled_auth = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
auth:
  jwt:
    secret: "0123456789abcdef0123456789abcdef"
endpoints:
  - path: "/admin"
    auth:
      disabled: true
    authorization:
      scopes_all: ["read"]
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/admin"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_disabled_auth)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("authorization requires effective"),
            "got: {err}"
        );

        let yaml_empty_rules = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
auth:
  jwt:
    secret: "0123456789abcdef0123456789abcdef"
endpoints:
  - path: "/admin"
    authorization:
      roles_claim: "realm_access..roles"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/admin"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_empty_rules)
            .unwrap_err()
            .to_string();
        assert!(err.contains("must specify at least one"), "got: {err}");
        assert!(err.contains("roles_claim"), "got: {err}");

        let yaml_ok = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
auth:
  jwt:
    secret: "0123456789abcdef0123456789abcdef"
endpoints:
  - path: "/admin"
    authorization:
      scopes_all: ["orders:write"]
      roles_any: ["admin", "ops"]
      roles_claim: "realm_access.roles"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/admin"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml_ok).unwrap();
        let authz = cfg.endpoints[0].authorization.as_ref().unwrap();
        assert_eq!(authz.roles_claim, "realm_access.roles");
        assert_eq!(authz.scope_claim, "scope");
    }

    #[test]
    fn validates_introspection_config_and_mutual_exclusion() {
        let yaml_both = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
auth:
  jwt:
    secret: "0123456789abcdef0123456789abcdef"
  introspection:
    url: "https://idp.example.com/introspect"
    client_id: "gw"
    client_secret: "secret"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_both)
            .unwrap_err()
            .to_string();
        assert!(err.contains("mutually exclusive"), "got: {err}");

        let yaml_ok = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
auth:
  introspection:
    url: "http://127.0.0.1:9999/introspect"
    client_id: "axle-gw"
    client_secret: "top-secret"
    client_auth: "post"
    token_type_hint: "access_token"
    timeout: "2s"
    cache_ttl: "30s"
    cache_max_entries: 500
    negative_cache_ttl: "3s"
endpoints:
  - path: "/a"
    authorization:
      scopes_all: ["api:read"]
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml_ok).unwrap();
        let intro = cfg.auth.unwrap().introspection.unwrap();
        assert_eq!(intro.cache_max_entries, 500);
        // Debug representation must never leak client_secret
        assert!(!format!("{intro:?}").contains("top-secret"));
    }

    #[test]
    fn validates_cache_stale_while_revalidate() {
        let yaml_missing_ttl = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    cache_stale_while_revalidate: "5s"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_missing_ttl)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cache_stale_while_revalidate requires cache_ttl"),
            "got: {err}"
        );

        let yaml_ok = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  cache_stale_while_revalidate: "10s"
endpoints:
  - path: "/a"
    cache_ttl: "30s"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
  - path: "/b"
    cache_ttl: "30s"
    cache_stale_while_revalidate: "0s"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/b"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml_ok).unwrap();
        assert_eq!(
            cfg.server.cache_stale_while_revalidate,
            Some(std::time::Duration::from_secs(10))
        );
        assert_eq!(
            cfg.endpoints[1].cache_stale_while_revalidate,
            Some(std::time::Duration::ZERO)
        );
    }

    #[test]
    fn cluster_absent_is_none() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        assert!(cfg.cluster.is_none());
    }

    #[test]
    fn cluster_defaults_applied() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "redis://127.0.0.1:6379"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let cluster = cfg.cluster.expect("cluster config should be Some");
        assert!(cluster.enabled);
        assert!(cluster.active());
        assert_eq!(cluster.redis.url, "redis://127.0.0.1:6379");
        assert_eq!(cluster.redis.username, None);
        assert_eq!(cluster.redis.password, None);
        assert_eq!(cluster.redis.key_prefix, "axle:");
        assert_eq!(cluster.redis.timeout, std::time::Duration::from_millis(50));
        assert_eq!(cluster.redis.pool_size, 8);
        assert!(cluster.rate_limit.enabled);
        assert_eq!(
            cluster.rate_limit.mode,
            crate::config::ClusterRateLimitMode::Exact
        );
        assert_eq!(cluster.rate_limit.max_batch, 16);
        assert_eq!(
            cluster.rate_limit.settle_interval,
            std::time::Duration::from_millis(50)
        );
        assert!(cluster.cache.enabled);
        assert_eq!(cluster.cache.max_entry_bytes, 1_048_576);
        assert!(cluster.introspection.enabled);
        assert!(cluster.circuit_breaker.enabled);
        assert!(cluster.health.enabled);
        assert_eq!(cluster.health.max_remote_ejection_percent, 50);
    }

    #[test]
    fn cluster_empty_credentials_are_none() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "rediss://redis.internal:6379"
    username: ""
    password: ""
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let cluster = cfg.cluster.unwrap();
        assert_eq!(cluster.redis.username, None);
        assert_eq!(cluster.redis.password, None);
    }

    #[test]
    fn cluster_non_empty_credentials_deserialize_to_some() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "rediss://redis.internal:6379"
    username: "axle-acl"
    password: "axle-password"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let cluster = cfg.cluster.unwrap();
        assert_eq!(cluster.redis.username.as_deref(), Some("axle-acl"));
        assert_eq!(cluster.redis.password.as_deref(), Some("axle-password"));
    }

    #[test]
    fn cluster_rejects_hostless_redis_url() {
        for url in ["redis://", "rediss://"] {
            let yaml = format!(
                r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "{url}"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#
            );
            let err = GatewayConfig::from_yaml_str(&yaml)
                .expect_err(&format!("hostless url '{url}' must be rejected"))
                .to_string();
            assert!(err.contains("cluster.redis.url"), "got: {err}");
        }
    }

    #[test]
    fn cluster_rejects_bad_scheme() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "http://x"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml).unwrap_err().to_string();
        assert!(err.contains("cluster.redis.url"), "got: {err}");
    }

    #[test]
    fn cluster_rejects_zero_values() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "redis://127.0.0.1:6379"
    timeout: "0s"
    pool_size: 0
  rate_limit:
    max_batch: 0
    settle_interval: "0s"
  cache:
    max_entry_bytes: 0
  health:
    max_remote_ejection_percent: 101
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml).unwrap_err().to_string();
        assert!(err.contains("cluster.redis.timeout"), "got: {err}");
        assert!(err.contains("cluster.redis.pool_size"), "got: {err}");
        assert!(err.contains("cluster.rate_limit.max_batch"), "got: {err}");
        assert!(
            err.contains("cluster.rate_limit.settle_interval"),
            "got: {err}"
        );
        assert!(err.contains("cluster.cache.max_entry_bytes"), "got: {err}");
        assert!(
            err.contains("cluster.health.max_remote_ejection_percent"),
            "got: {err}"
        );
    }

    #[test]
    fn cluster_disabled_skips_redis_validation() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: false
  redis:
    url: ""
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let cluster = cfg.cluster.unwrap();
        assert!(!cluster.enabled);
        assert!(!cluster.active());
    }

    #[test]
    fn endpoint_cluster_mode_parses() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/a"
    rate_limit:
      per_second: 5
      cluster_mode: batched
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let rl = cfg.endpoints[0].rate_limit.as_ref().unwrap();
        assert_eq!(
            rl.cluster_mode,
            Some(crate::config::ClusterRateLimitMode::Batched)
        );
    }

    #[test]
    fn cluster_validation_error_redacts_url_credentials() {
        let yaml_bad_scheme = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "http://user:s3cret@host"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_bad_scheme)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cluster.redis.url"), "got: {err}");
        assert!(!err.contains("s3cret"), "error leaked credential: {err}");

        let yaml_malformed_uri = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "redis://:s3cret@bad host:6379"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_malformed_uri)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cluster.redis.url"), "got: {err}");
        assert!(!err.contains("s3cret"), "error leaked credential: {err}");

        let yaml_missing_host = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "redis://user:s3cret@"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(yaml_missing_host)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cluster.redis.url"), "got: {err}");
        assert!(!err.contains("s3cret"), "error leaked credential: {err}");
    }

    #[test]
    fn cluster_redis_config_debug_redacts_secrets() {
        let cfg = crate::config::ClusterRedisConfig {
            url: "redis://u:pw2@h:6379".to_string(),
            username: Some("u".to_string()),
            password: Some("s3cret".to_string()),
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("s3cret"), "Debug leaked password: {dbg}");
        assert!(!dbg.contains("pw2"), "Debug leaked url userinfo: {dbg}");
        assert!(
            dbg.contains("[REDACTED]"),
            "Debug should show [REDACTED]: {dbg}"
        );
        assert!(dbg.contains("h:6379"), "Debug should keep host:port: {dbg}");

        let cfg_plain = crate::config::ClusterRedisConfig {
            url: "redis://127.0.0.1:6379".to_string(),
            password: None,
            ..Default::default()
        };
        let dbg_plain = format!("{cfg_plain:?}");
        assert!(
            dbg_plain.contains("redis://127.0.0.1:6379"),
            "got: {dbg_plain}"
        );
        assert!(dbg_plain.contains("password: None"), "got: {dbg_plain}");
    }

    #[test]
    fn redact_url_userinfo_handles_unencoded_delimiters_in_password() {
        let cases = [
            (
                "redis://user:p/ss123@redis.internal:6379/0",
                "p/ss123",
                "redis://[REDACTED]@redis.internal:6379/0",
            ),
            (
                "redis://user:p?ss123@redis.internal:6379",
                "p?ss123",
                "redis://[REDACTED]@redis.internal:6379",
            ),
            (
                "rediss://user:p#ss123@redis.internal:6379/#insecure",
                "p#ss123",
                "rediss://[REDACTED]@redis.internal:6379/#insecure",
            ),
            (
                "redis://user:p/a?b#c@redis.internal:6379",
                "p/a?b#c",
                "redis://[REDACTED]@redis.internal:6379",
            ),
            (
                "redis://user:p@ss/word@redis.internal:6379",
                "ss/word",
                "redis://[REDACTED]@redis.internal:6379",
            ),
            (
                "redis://:p/ss?123@redis.internal:6379",
                "p/ss?123",
                "redis://[REDACTED]@redis.internal:6379",
            ),
        ];

        for (raw, secret, expected) in cases {
            let redacted = crate::config::redact_url_userinfo(raw);
            assert_eq!(redacted.as_ref(), expected, "raw={raw}");
            assert!(
                !redacted.contains(secret),
                "secret '{secret}' leaked in '{redacted}'"
            );

            // Also ensure validation error output never leaks the password.
            let yaml = format!(
                r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "{raw}"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#
            );
            let err = GatewayConfig::from_yaml_str(&yaml)
                .expect_err("unencoded password delimiter must fail URI validation")
                .to_string();
            assert!(
                !err.contains(secret),
                "validation error leaked secret '{secret}': {err}"
            );
            assert!(
                err.contains("[REDACTED]"),
                "validation error should include [REDACTED]: {err}"
            );
        }
    }

    #[test]
    fn cluster_accepts_rediss_insecure_fragment() {
        for url in [
            "rediss://127.0.0.1:6379/#insecure",
            "rediss://127.0.0.1:6379#insecure",
        ] {
            let yaml = format!(
                r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "{url}"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#
            );
            let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
            let cluster = cfg.cluster.unwrap();
            assert!(cluster.active());
            assert_eq!(cluster.redis.url, url);
        }

        let bad_fragment = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: "rediss://user:s3cret@127.0.0.1:6379/#unknown"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
        let err = GatewayConfig::from_yaml_str(bad_fragment)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cluster.redis.url"), "got: {err}");
        assert!(!err.contains("s3cret"), "error leaked credential: {err}");
    }

    #[test]
    fn cluster_rejects_redis_url_with_leading_or_trailing_whitespace() {
        for raw in [
            " redis://user:s3cret@127.0.0.1:6379",
            "redis://user:s3cret@127.0.0.1:6379 ",
            "\trediss://user:s3cret@redis.internal:6379\n",
        ] {
            let yaml = format!(
                r#"
version: 1
server:
  listen: "127.0.0.1:8080"
cluster:
  enabled: true
  redis:
    url: {raw:?}
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#
            );
            let err = GatewayConfig::from_yaml_str(&yaml)
                .expect_err(&format!("whitespace url {raw:?} must be rejected"))
                .to_string();
            assert!(err.contains("cluster.redis.url"), "got: {err}");
            assert!(
                err.contains("whitespace"),
                "expected whitespace error message, got: {err}"
            );
            assert!(
                !err.contains("s3cret"),
                "validation error leaked credential: {err}"
            );
            assert!(
                err.contains("[REDACTED]"),
                "validation error should redact userinfo: {err}"
            );
        }
    }

    #[test]
    fn endpoint_hosts_validation_accepts_valid_and_distinct_routes() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - hosts: ["API.Example.com", "localhost", "127.0.0.1", "[::1]"]
    path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - hosts: ["admin.example.com", "*.tenant.example.com"]
    path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9002"]
  - hosts: ["*.example.com"]
    path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9003"]
  - path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9004"]
"#;
        GatewayConfig::from_yaml_str(yaml).expect("valid host-scoped routes must pass validation");
    }

    #[test]
    fn endpoint_hosts_validation_rejects_duplicates_and_invalid_patterns() {
        let dup_across = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - hosts: ["api.example.com"]
    path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - hosts: ["API.EXAMPLE.COM"]
    path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9002"]
"#;
        let err = GatewayConfig::from_yaml_str(dup_across)
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate route"), "got: {err}");

        let dup_same = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - hosts: ["api.example.com", "API.example.com"]
    path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        let err = GatewayConfig::from_yaml_str(dup_same)
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate host"), "got: {err}");

        let dup_ipv6 = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - hosts: ["[::1]"]
    path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - hosts: ["[0:0:0:0:0:0:0:1]"]
    path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9002"]
"#;
        let err = GatewayConfig::from_yaml_str(dup_ipv6)
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate route"), "got: {err}");

        let overlong_label = format!("{}.example.com", "a".repeat(64));
        let overlong_host = format!("{}.com", "a.".repeat(126));
        for bad in [
            "",
            " api.example.com",
            "https://api.example.com",
            "api.example.com:8080",
            "[::1]:8080",
            "::1",
            "*.[::1]",
            "[::gggg]",
            "999.999.999.999",
            "*.999.999.999.999",
            "12345",
            "*.12345",
            "api.example.com/v1",
            "*",
            "*api.example.com",
            "a.*.example.com",
            "*.127.0.0.1",
            ".example.com",
            "example.com.",
            "a..b.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad_char!.example.com",
            overlong_label.as_str(),
            overlong_host.as_str(),
        ] {
            let yaml = format!(
                r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - hosts: [{bad:?}]
    path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#
            );
            assert!(
                GatewayConfig::from_yaml_str(&yaml).is_err(),
                "invalid host pattern {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn fase1_ingress_data_plane_validation() {
        // 1. proxy_protocol without trusted_proxies must be rejected (fail-closed)
        let pp_no_trusted = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  proxy_protocol: true
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        let err = GatewayConfig::from_yaml_str(pp_no_trusted)
            .unwrap_err()
            .to_string();
        assert!(err.contains("proxy_protocol"), "got: {err}");

        // 2. http_listen without tls must be rejected
        let http_no_tls = r#"
version: 1
server:
  listen: "127.0.0.1:8443"
  http_listen: "127.0.0.1:8080"
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        let err = GatewayConfig::from_yaml_str(http_no_tls)
            .unwrap_err()
            .to_string();
        assert!(err.contains("http_listen"), "got: {err}");

        // 3. https_redirect without http_listen must be rejected
        let hr_no_http = r#"
version: 1
server:
  listen: "127.0.0.1:8443"
  tls:
    cert_path: "/tmp/c.pem"
    key_path: "/tmp/k.pem"
  https_redirect:
    enabled: true
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        let err = GatewayConfig::from_yaml_str(hr_no_http)
            .unwrap_err()
            .to_string();
        assert!(err.contains("https_redirect"), "got: {err}");

        // 4. Multi-cert TLS validation: duplicate SNI host, IP literal, >1 default
        let tls_bad = r#"
version: 1
server:
  listen: "127.0.0.1:8443"
  tls:
    cert_path: "/tmp/default.pem"
    key_path: "/tmp/default.key"
    certificates:
      - hosts: ["a.example.com", "127.0.0.1"]
        cert_path: "/tmp/a.pem"
        key_path: "/tmp/a.key"
        default: true
      - hosts: ["A.EXAMPLE.COM"]
        cert_path: "/tmp/a2.pem"
        key_path: "/tmp/a2.key"
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        let err = GatewayConfig::from_yaml_str(tls_bad)
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate SNI host"), "got: {err}");
        assert!(err.contains("IP literals"), "got: {err}");
        assert!(
            err.contains("at most one default certificate"),
            "got: {err}"
        );

        // 5. Exact/Prefix disallow template braces; Exact + Prefix on same path allowed;
        //    Template + Exact on same path rejected as duplicate.
        let braces_in_prefix = r#"
version: 1
endpoints:
  - path: "/users/{id}"
    path_type: "prefix"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        assert!(GatewayConfig::from_yaml_str(braces_in_prefix).is_err());

        let exact_and_prefix = r#"
version: 1
endpoints:
  - path: "/api"
    path_type: "exact"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - path: "/api"
    path_type: "prefix"
    backends:
      - hosts: ["http://127.0.0.1:9002"]
"#;
        assert!(GatewayConfig::from_yaml_str(exact_and_prefix).is_ok());

        let template_and_exact_dup = r#"
version: 1
endpoints:
  - path: "/api"
    path_type: "template"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
  - path: "/api"
    path_type: "exact"
    backends:
      - hosts: ["http://127.0.0.1:9002"]
"#;
        let err = GatewayConfig::from_yaml_str(template_and_exact_dup)
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate route"), "got: {err}");

        // 6. Per-endpoint redirect validation
        let redir_with_backends = r#"
version: 1
endpoints:
  - path: "/old"
    redirect:
      status_code: 301
      path: "/new"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        assert!(GatewayConfig::from_yaml_str(redir_with_backends).is_err());

        let redir_replace_on_exact = r#"
version: 1
endpoints:
  - path: "/old"
    path_type: "exact"
    redirect:
      status_code: 302
      replace_prefix: "/new"
"#;
        let err = GatewayConfig::from_yaml_str(redir_replace_on_exact)
            .unwrap_err()
            .to_string();
        assert!(err.contains("replace_prefix"), "got: {err}");

        let redir_valid = r#"
version: 1
endpoints:
  - path: "/old"
    path_type: "prefix"
    redirect:
      status_code: 308
      scheme: "https"
      hostname: "new.example.com"
      port: 8443
      replace_prefix: "/v2"
"#;
        assert!(GatewayConfig::from_yaml_str(redir_valid).is_ok());

        // 7. default_backend alone (empty endpoints) is valid, and full backend validation runs on it
        let default_only = r#"
version: 1
default_backend:
  hosts: ["http://127.0.0.1:9001"]
"#;
        assert!(GatewayConfig::from_yaml_str(default_only).is_ok());

        let default_bad_hc = r#"
version: 1
default_backend:
  hosts: ["http://127.0.0.1:9001"]
  health_check:
    path: "/health"
    interval: "0s"
"#;
        let err = GatewayConfig::from_yaml_str(default_bad_hc)
            .unwrap_err()
            .to_string();
        assert!(err.contains("health_check.interval"), "got: {err}");

        // 8. redirect + cache_ttl must be rejected
        let redir_with_cache = r#"
version: 1
endpoints:
  - path: "/old"
    cache_ttl: "10s"
    redirect:
      status_code: 301
      path: "/new"
"#;
        assert!(GatewayConfig::from_yaml_str(redir_with_cache).is_err());

        // 9. listener mTLS required + http_listen without https_redirect must be rejected
        let mtls_http_bypass = r#"
version: 1
server:
  listen: "127.0.0.1:8443"
  http_listen: "127.0.0.1:8080"
  tls:
    cert_path: "/tmp/c.pem"
    key_path: "/tmp/k.pem"
    client_auth:
      mode: "required"
      ca_file: "/tmp/ca.pem"
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        let err = GatewayConfig::from_yaml_str(mtls_http_bypass)
            .unwrap_err()
            .to_string();
        assert!(err.contains("required"), "got: {err}");

        // 10. proxy_protocol_trusted_proxies satisfies proxy_protocol without trusted_proxies
        let pp_sep = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  proxy_protocol: true
  proxy_protocol_trusted_proxies: ["10.0.0.0/8"]
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
        assert!(GatewayConfig::from_yaml_str(pp_sep).is_ok());
    }

    #[test]
    fn health_check_headers_rejects_invalid_host_value() {
        let yaml = r#"
version: 1
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        health_check:
          path: "/health"
          headers:
            Host: "bad host/path"
"#;
        let err = GatewayConfig::from_yaml_str(yaml).unwrap_err().to_string();
        assert!(
            err.contains("is not a valid Host value"),
            "expected invalid Host error, got: {err}"
        );
    }
}
