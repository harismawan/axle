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
        (
            "admin:secret-pw@http://host:8080/path",
            "secret-pw",
            "[REDACTED]://host:8080/path",
        ),
        (
            "admin:secret-pw@http://u:other@host",
            "secret-pw",
            "[REDACTED]://[REDACTED]@host",
        ),
        (
            "u:a://secret-pw@host/path",
            "secret-pw",
            "[REDACTED]://[REDACTED]@host/path",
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
    for valid in [
        "http://host/path?email=1",
        "unix+http://host",
        "HTTP://Host",
        "x-y.z1://host",
        "host:8080/path",
        "/login?next=https://app/",
        "${1}://www.example.com/${2}",
        "sqlmap/1.7#stable (https://sqlmap.org)",
        "+http://www.google.com/bot.html",
        "",
    ] {
        assert_eq!(crate::config::redact_url_userinfo(valid), valid);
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

#[test]
fn configured_urls_hide_credentials_query_and_fragment() {
    for (url, shown) in [
        ("ftp://10.0.0.5/a", "ftp://10.0.0.5/a"),
        ("ftp://u:SECRET@10.0.0.5/a", "ftp://[REDACTED]@10.0.0.5/a"),
        (
            "http://10.0.0.5/hook?key=SECRET",
            "http://10.0.0.5/hook?[REDACTED]",
        ),
        (
            "http://u:SECRET@10.0.0.5/a#SECRET",
            "http://[REDACTED]@10.0.0.5/a#[REDACTED]",
        ),
        (
            "http://10.0.0.5/hook?notify=ops@example.com&key=SECRET",
            "http://[REDACTED]",
        ),
        (
            "http://10.0.0.5/hook#ops@example.com&key=SECRET",
            "http://[REDACTED]",
        ),
        ("http://u:SEC?RET@10.0.0.5/a", "http://[REDACTED]"),
        (
            "http://u:SEC?RET@10.0.0.5/a?key=SECRET",
            "http://[REDACTED]",
        ),
        ("admin:SECRET@http://10.0.0.5", "[REDACTED]://10.0.0.5"),
        (
            "admin:SECRET@http://10.0.0.5?key=SECRET",
            "[REDACTED]://10.0.0.5?[REDACTED]",
        ),
        (
            "admin:SECRET@http://10.0.0.5/?x=a@b",
            "[REDACTED]://[REDACTED]",
        ),
        ("u:SECRET@host/a", "[REDACTED]@host/a"),
        ("u:SECRET@host?x=a@b", "[REDACTED]"),
        ("u:SECRET@x://host?x=a@b", "[REDACTED]://[REDACTED]"),
        (
            "rediss://redis:6379/#insecure",
            "rediss://redis:6379/#insecure",
        ),
        (
            "rediss://u:SECRET@redis:6379/?password=SECRET#insecure",
            "rediss://[REDACTED]@redis:6379/?[REDACTED]#insecure",
        ),
        (
            "rediss://redis:6379/#SECRET",
            "rediss://redis:6379/#[REDACTED]",
        ),
        ("", ""),
    ] {
        assert_eq!(crate::config::redact_configured_url(url), shown, "{url}");
    }
}

/// Everything that logs a configured URL or shows it in `Debug` output or an error.
#[test]
fn configured_urls_do_not_leak_where_they_are_shown() {
    const URL: &str = "http://u:SECRET@visible-host/p?token=SECRET#SECRET";
    let yaml = |url: &str| {
        format!(
            r#"
version: 1
server: {{listen: "127.0.0.1:8080"}}
tracing: {{enabled: true, otlp_endpoint: "{url}"}}
cluster: {{enabled: true, redis: {{url: "{url}"}}}}
endpoints:
  - path: "/a"
    backends: [{{hosts: ["{url}", {{url: "{url}", weight: 2}}], url_pattern: "/a"}}]
    auth:
      jwt: {{algorithm: RS256, jwks_url: "{url}"}}
      introspection: {{url: "{url}", client_id: c, client_secret: s}}
"#
        )
    };
    let config: GatewayConfig = serde_saphyr::from_str(&yaml(URL)).unwrap();
    let auth = config.endpoints[0].auth.as_ref().unwrap();
    let mut shown = vec![
        format!("{:?}", config.tracing),
        format!("{:?}", config.cluster),
        format!("{:?}", config.endpoints[0].backends[0]),
        format!("{:?}", auth.jwt),
        format!("{:?}", auth.introspection),
    ];
    // Each of these is rejected, with the URL in the message.
    let everywhere = [
        "redis.url",
        "host '",
        "jwks_url",
        "introspection.url",
        "otlp_endpoint",
    ];
    for (url, rejected) in [
        (
            "ftp://u:SECRET@visible-host/p?token=SECRET",
            &everywhere[..],
        ),
        (URL, &everywhere[..2]),
    ] {
        let error = GatewayConfig::from_yaml_str(&yaml(url)).unwrap_err();
        let error = error.to_string();
        assert!(!error.contains("SECRET"), "{error}");
        for name in rejected {
            assert!(error.contains(name), "{name}: {error}");
        }
        shown.push(error);
    }

    let hidden_paths = yaml("http://visible-host").replace(
        "\"/a\"}]",
        "\"/{visible-host}?token=SECRET#\", health_check: {path: \"visible-host?token=SECRET\"}}]",
    );
    let error = GatewayConfig::from_yaml_str(&hidden_paths).unwrap_err();
    let error = error.to_string();
    for name in ["must not contain '#'", "undeclared", "health_check.path"] {
        assert!(error.contains(name), "{name}: {error}");
    }
    shown.push(error);

    let ejection = crate::config::OutlierDetectionConfig {
        consecutive_failures: 1,
        base_ejection_time: std::time::Duration::from_secs(5),
        max_ejection_time: std::time::Duration::from_secs(5),
        ejection_decay: None,
    };
    shown.push(crate::core::util::captured_logs(|| {
        crate::middleware::health::HostSlot::new(URL.into(), None)
            .record_passive_failure(1, &ejection)
            .unwrap();
    }));

    #[cfg(feature = "k8s")]
    {
        use crate::k8s::client::{KubeClient, KubeClientConfig};
        let client = |base_url: &str| {
            KubeClient::from_config(KubeClientConfig {
                base_url: base_url.into(),
                ca_pem: None,
                client_cert_pem: None,
                client_key_pem: None,
                insecure_skip_tls_verify: false,
                bearer_token: Some("SECRET".into()),
                bearer_token_file: None,
            })
        };
        for (url, reason) in [
            ("http://u:SECRET@visible-host /", "invalid API server URL"),
            ("ftp://u:SECRET@visible-host/", "must use http"),
            ("SECRET@visible-host", "must use http"),
            ("http://u:SECRET@visible-host/?token=x", "query string"),
        ] {
            let error = client(url).err().unwrap().to_string();
            assert!(error.contains(reason), "{error}");
            shown.push(error);
        }
        shown.push(crate::core::util::captured_logs(|| {
            client("http://u:SECRET@visible-host/").unwrap();
        }));
    }

    #[cfg(feature = "pangolin")]
    shown.extend({
        use crate::acme::dns::Dns01Provider;
        use crate::middleware::badger::{BadgerConfig, CompiledBadger};
        use crate::middleware::crowdsec::{CompiledCrowdSec, CrowdSecConfig};
        use crate::pangolin::metrics_export::*;
        use crate::pangolin::traefik_types::*;
        let badger = BadgerConfig {
            api_base_url: URL.into(),
            ..Default::default()
        };
        let crowdsec = |url: &str| CrowdSecConfig {
            enabled: true,
            crowdsec_lapi_key: "k".into(),
            crowdsec_lapi_host: url.into(),
            crowdsec_appsec_host: url.into(),
            ..Default::default()
        };
        let captcha = CrowdSecConfig {
            captcha_provider: "turnstile".into(),
            captcha_site_key: "k".into(),
            captcha_secret_key: "k".into(),
            captcha_verify_url: "ftp://u:SECRET@visible-host/?token=SECRET".into(),
            ..crowdsec("lapi:8080")
        };
        let forward = |address: &str| TraefikForwardAuth {
            address: address.into(),
            ..Default::default()
        };
        let compile_forward = |address: &str| {
            crate::middleware::traefik_http::forward_auth::CompiledForwardAuth::compile(
                &forward(address),
                &crate::config::ServerConfig::default(),
            )
        };
        let metrics = |url: &str| MetricsExportConfig {
            influxdb2: Some(InfluxDb2Target {
                address: url.into(),
                token: "t".into(),
                org: "o".into(),
                bucket: "b".into(),
            }),
            otlp: Some(OtlpTarget {
                endpoint: url.into(),
                headers: vec![],
            }),
            ..Default::default()
        };
        let ftp = "ftp://u:SECRET@visible-host/?token=SECRET";
        vec![
            format!(
                "{:?}",
                TraefikHttpServer {
                    url: URL.into(),
                    ..Default::default()
                }
            ),
            format!(
                "{:?}",
                TraefikRateLimitRedis {
                    endpoints: vec![URL.into()],
                    ..Default::default()
                }
            ),
            format!("{badger:?}"),
            format!("{:?}", CompiledBadger::compile(&badger, None)),
            format!("{:?}", crowdsec(URL)),
            CompiledCrowdSec::compile_with_server_cfg(
                &captcha,
                &crate::config::ServerConfig::default(),
            )
            .err()
            .unwrap(),
            format!("{:?}", forward(URL)),
            format!("{:?}", compile_forward(URL).unwrap()),
            compile_forward(ftp).unwrap_err(),
            format!("{:?}", metrics(URL)),
            metrics(ftp).validate().unwrap_err(),
            format!(
                "{:?}",
                Dns01Provider::Webhook {
                    url: URL.into(),
                    token: None
                }
            ),
            format!(
                "{:?}",
                Dns01Provider::Cloudflare {
                    api_token: "t".into(),
                    api_base: Some(URL.into())
                }
            ),
            format!(
                "{:?}",
                crate::acme::manager::AcmeManagerConfig {
                    directory_url: URL.into(),
                    ..Default::default()
                }
            ),
        ]
    });
    for text in shown {
        assert!(!text.contains("SECRET"), "{text}");
        assert!(text.contains("visible-host"), "{text}");
    }
}
