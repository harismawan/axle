use super::{
    check_duration_bounds, is_valid_field_path, is_valid_path_prefix, validate_header_map,
    validate_header_names,
};
use crate::config::{
    normalize_route_host, AuthConfig, CircuitBreakerConfig, ClientAuthMode, ClusterConfig,
    CompressionConfig, CorsConfig, GatewayConfig, RateLimitConfig, RateLimitStrategy,
};
use http::header::{HeaderName, HeaderValue};
use http::Uri;
use ipnet::IpNet;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

const SUPPORTED_JWT_ALGS: &[&str] = &[
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384",
];

pub(super) struct ParsedListeners {
    pub parsed_listen: Result<SocketAddr, std::net::AddrParseError>,
    pub parsed_admin_listen: Option<Result<SocketAddr, std::net::AddrParseError>>,
    pub parsed_http_listen: Option<Result<SocketAddr, std::net::AddrParseError>>,
    pub listener_mtls_enabled: bool,
}

pub(super) fn validate_compression_default_encoding(
    prefix: &str,
    comp: &CompressionConfig,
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

fn socket_addrs_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    let (ai, bi) = (a.ip().to_canonical(), b.ip().to_canonical());
    if ai == bi {
        return true;
    }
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

pub(super) fn validate_server_and_global(
    cfg: &GatewayConfig,
    errors: &mut Vec<String>,
) -> ParsedListeners {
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

    check_duration_bounds("server.timeout", cfg.server.timeout, false, errors);

    if let Some(ct) = cfg.server.connect_timeout {
        check_duration_bounds("server.connect_timeout", ct, false, errors);
    }

    check_duration_bounds(
        "server.upstream_http2_keep_alive_timeout",
        cfg.server.upstream_http2_keep_alive_timeout,
        false,
        errors,
    );
    if let Some(ka) = cfg.server.upstream_http2_keep_alive_interval {
        check_duration_bounds(
            "server.upstream_http2_keep_alive_interval",
            ka,
            true,
            errors,
        );
    }

    if cfg.server.max_body_bytes == 0 {
        errors.push("server.max_body_bytes must be greater than 0".into());
    }

    check_duration_bounds(
        "server.header_read_timeout",
        cfg.server.header_read_timeout,
        false,
        errors,
    );
    check_duration_bounds(
        "server.tls_handshake_timeout",
        cfg.server.tls_handshake_timeout,
        false,
        errors,
    );
    check_duration_bounds(
        "server.http2_keep_alive_interval",
        cfg.server.http2_keep_alive_interval,
        false,
        errors,
    );
    check_duration_bounds(
        "server.http2_keep_alive_timeout",
        cfg.server.http2_keep_alive_timeout,
        false,
        errors,
    );
    check_duration_bounds(
        "server.idle_timeout",
        cfg.server.idle_timeout,
        false,
        errors,
    );
    check_duration_bounds(
        "server.write_timeout",
        cfg.server.write_timeout,
        false,
        errors,
    );
    if let Some(h3_ka) = cfg.server.http3_keep_alive_interval {
        check_duration_bounds("server.http3_keep_alive_interval", h3_ka, false, errors);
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
    if let Some(comp) = &cfg.server.compression {
        validate_compression_default_encoding("server", comp, errors);
    }

    check_duration_bounds(
        "server.shutdown_timeout",
        cfg.server.shutdown_timeout,
        false,
        errors,
    );
    check_duration_bounds(
        "server.pool_idle_timeout",
        cfg.server.pool_idle_timeout,
        false,
        errors,
    );
    if let Some(swr) = cfg.server.cache_stale_while_revalidate {
        check_duration_bounds("server.cache_stale_while_revalidate", swr, true, errors);
    }
    if let Some(tcp_ka) = cfg.server.upstream_tcp_keepalive {
        check_duration_bounds("server.upstream_tcp_keepalive", tcp_ka, true, errors);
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
        let safe_ep = crate::config::redact_configured_url(trimmed);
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
        validate_cluster(cluster, errors);
    }

    if let Some(cors) = &cfg.cors {
        validate_cors("cors", cors, errors);
    }

    if let Some(rl) = &cfg.rate_limit {
        validate_rate_limit("rate_limit", rl, errors);
    }

    if let Some(auth) = &cfg.auth {
        validate_auth("auth", auth, listener_mtls_enabled, errors);
    }

    validate_header_names("input_headers", &cfg.input_headers, true, errors);
    validate_header_map("request_headers", &cfg.request_headers, errors);
    validate_header_names(
        "remove_request_headers",
        &cfg.remove_request_headers,
        false,
        errors,
    );
    validate_header_map("response_headers", &cfg.response_headers, errors);
    validate_header_map("set_response_headers", &cfg.set_response_headers, errors);
    validate_header_names(
        "remove_response_headers",
        &cfg.remove_response_headers,
        false,
        errors,
    );

    if cfg.endpoints.is_empty() && cfg.default_backend.is_none() && cfg.l4.is_empty() {
        errors.push("endpoints must contain at least one endpoint definition (or configure default_backend / l4)".into());
    }

    let parsed_http_listen = cfg
        .server
        .http_listen
        .as_deref()
        .map(str::parse::<SocketAddr>);

    ParsedListeners {
        parsed_listen,
        parsed_admin_listen,
        parsed_http_listen,
        listener_mtls_enabled,
    }
}

pub(super) fn validate_l4(
    cfg: &GatewayConfig,
    listeners: &ParsedListeners,
    errors: &mut Vec<String>,
) {
    let parsed_listen = &listeners.parsed_listen;
    let parsed_http_listen = &listeners.parsed_http_listen;
    let parsed_admin_listen = &listeners.parsed_admin_listen;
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

    let validate_l4_common = |kind: &str,
                              idx: usize,
                              listen: &str,
                              backends: &[String],
                              seen: &mut Vec<SocketAddr>,
                              errors: &mut Vec<String>|
     -> Option<SocketAddr> {
        let prefix = format!("l4.{kind}[{idx}]");
        let parsed_addr = match listen.parse::<SocketAddr>() {
            Ok(addr) => {
                if addr.port() == 0 {
                    errors.push(format!(
                        "{prefix}: listen address '{addr}' must specify a non-zero port"
                    ));
                    None
                } else {
                    if let Some(prev) = seen
                        .iter()
                        .copied()
                        .find(|&p| socket_addrs_overlap(p, addr))
                    {
                        errors.push(format!(
                            "{prefix}: listen address '{addr}' conflicts with previous l4.{kind} listener '{prev}'"
                        ));
                    } else {
                        seen.push(addr);
                    }
                    Some(addr)
                }
            }
            Err(_) => {
                errors.push(format!(
                    "{prefix}: listen '{listen}' is not a valid socket address (expected ip:port)"
                ));
                None
            }
        };
        if backends.is_empty() {
            errors.push(format!("{prefix}: backends must not be empty"));
        }
        for (b_idx, b) in backends.iter().enumerate() {
            if !is_valid_l4_backend(b) {
                errors.push(format!(
                    "{prefix}.backends[{b_idx}]: '{b}' must be a valid host:port address with port > 0"
                ));
            }
        }
        parsed_addr
    };

    let mut seen_l4_tcp: Vec<SocketAddr> = Vec::new();
    for (idx, tcp) in cfg.l4.tcp.iter().enumerate() {
        let prefix = format!("l4.tcp[{idx}]");
        if let Some(addr) = validate_l4_common(
            "tcp",
            idx,
            &tcp.listen,
            &tcp.backends,
            &mut seen_l4_tcp,
            errors,
        ) {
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

    let mut seen_l4_udp: Vec<SocketAddr> = Vec::new();
    for (idx, udp) in cfg.l4.udp.iter().enumerate() {
        let prefix = format!("l4.udp[{idx}]");
        if let Some(addr) = validate_l4_common(
            "udp",
            idx,
            &udp.listen,
            &udp.backends,
            &mut seen_l4_udp,
            errors,
        ) {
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
}

fn validate_cluster(cluster: &ClusterConfig, errors: &mut Vec<String>) {
    if !cluster.enabled {
        return;
    }

    let url = &cluster.redis.url;
    if url != url.trim() {
        errors.push(format!(
            "cluster.redis.url '{}' must not have leading or trailing whitespace",
            crate::config::redact_configured_url(url)
        ));
    } else if !(url.starts_with("redis://") || url.starts_with("rediss://")) {
        errors.push(format!(
            "cluster.redis.url '{}' must start with redis:// or rediss://",
            crate::config::redact_configured_url(url)
        ));
    } else if redis::IntoConnectionInfo::into_connection_info(url.as_str()).is_err() {
        errors.push(format!(
            "cluster.redis.url '{}' is not a valid Redis URI",
            crate::config::redact_configured_url(url)
        ));
    }

    if cluster.redis.ca_file.is_some()
        && (!url.starts_with("rediss://") || url.ends_with("#insecure"))
    {
        errors.push(
            "cluster.redis.ca_file needs a rediss:// URL without #insecure, as nothing would be verified with it otherwise".into(),
        );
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

pub(super) fn validate_cors(prefix: &str, cors: &CorsConfig, errors: &mut Vec<String>) {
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

pub(super) fn validate_rate_limit(prefix: &str, rl: &RateLimitConfig, errors: &mut Vec<String>) {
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

pub(super) fn validate_auth(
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
            let redacted_url = crate::config::redact_configured_url(url);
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
        let redacted_intro_url = crate::config::redact_configured_url(&intro.url);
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
            validate_circuit_breaker(
                &format!("{prefix}.introspection.circuit_breaker"),
                cb,
                errors,
            );
        }
    }
}

pub(super) fn validate_circuit_breaker(
    prefix: &str,
    cb: &CircuitBreakerConfig,
    errors: &mut Vec<String>,
) {
    if cb.max_errors == 0 {
        errors.push(format!("{prefix}.max_errors must be >= 1"));
    }
    check_duration_bounds(&format!("{prefix}.timeout"), cb.timeout, false, errors);
    if let Some(code) = cb.response_code {
        if !(200..=599).contains(&code) {
            errors.push(format!(
                "{prefix}.response_code ({code}) must be between 200 and 599"
            ));
        }
    }
}
