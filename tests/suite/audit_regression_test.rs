use crate::common::{spawn_mock_server, start_gateway};
use arc_swap::ArcSwap;
use axle::config::{
    AuthorizationConfig, CompressionConfig, CorsConfig, GatewayConfig, RateLimitConfig,
    RateLimitStrategy,
};
use axle::metrics::Metrics;
use axle::middleware::auth::CompiledAuthorization;
use axle::middleware::cache::{GlobalCacheBudget, ResponseCache};
use axle::middleware::compression::{CompiledCompression, Encoding};
use axle::middleware::cors::CompiledCors;
use axle::middleware::health::WeightedSchedule;
use axle::middleware::rate_limit::RateLimiter;
use axle::middleware::trusted_proxy::TrustedProxies;
use axle::proxy::l7::GatewayState;
use axle::server::reload_state_from_config_with_tls;
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT_ENCODING, ACCESS_CONTROL_ALLOW_CREDENTIALS,
    ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_RANGE, CONTENT_TYPE,
    ETAG, ORIGIN, VARY,
};
use http::{Response, StatusCode};
use http_body_util::Full;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn trusted_proxy_handles_multi_xff_headers_and_fails_closed_on_malformed_or_non_utf8() {
    let proxies = TrustedProxies::compile(&["10.0.0.0/8".into(), "::ffff:10.0.0.0/104".into()])
        .expect("compile trusted proxies");
    let peer: IpAddr = "10.0.0.1".parse().unwrap();

    // 1. Multiple X-Forwarded-For headers (RFC 9110 §5.3): client spoofs first header,
    // trusted proxy appends second header with real IP.
    let mut hdrs = HeaderMap::new();
    hdrs.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
    hdrs.append("x-forwarded-for", HeaderValue::from_static("198.51.100.77"));
    assert_eq!(
        proxies.resolve_client_ip(peer, &hdrs),
        "198.51.100.77".parse::<IpAddr>().unwrap()
    );

    // 2. Non-UTF-8 X-Forwarded-For must NOT fall back to spoofed X-Real-IP.
    let mut non_utf8 = HeaderMap::new();
    non_utf8.insert(
        "x-forwarded-for",
        HeaderValue::from_bytes(b"\xff, 10.0.0.2").unwrap(),
    );
    non_utf8.insert("x-real-ip", HeaderValue::from_static("1.2.3.4"));
    assert_eq!(proxies.resolve_client_ip(peer, &non_utf8), peer);

    // 3. Malformed token stops right-to-left traversal instead of trusting leftward spoofed IP.
    let mut bad_hop = HeaderMap::new();
    bad_hop.insert(
        "x-forwarded-for",
        HeaderValue::from_static("1.2.3.4, unknown, 10.0.0.2"),
    );
    assert_eq!(
        proxies.resolve_client_ip(peer, &bad_hop),
        "10.0.0.2".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn authorization_does_not_split_role_array_elements_on_whitespace() {
    let policy = CompiledAuthorization::compile(&AuthorizationConfig {
        scopes_all: vec![],
        scopes_any: vec![],
        roles_all: vec![],
        roles_any: vec!["admin".to_string()],
        roles_claim: "roles".to_string(),
        scope_claim: "scope".to_string(),
    });

    // `"not admin"` inside a JSON array must NOT match `"admin"`!
    let claims: serde_json::Map<String, serde_json::Value> =
        serde_json::from_value(serde_json::json!({ "roles": ["not admin", "billing admin"] }))
            .unwrap();
    assert!(policy.evaluate(&claims).is_err());

    // Multi-word configured role must match exact array element.
    let multi_policy = CompiledAuthorization::compile(&AuthorizationConfig {
        scopes_all: vec![],
        scopes_any: vec![],
        roles_all: vec!["billing admin".to_string()],
        roles_any: vec![],
        roles_claim: "roles".to_string(),
        scope_claim: "scope".to_string(),
    });
    assert!(multi_policy.evaluate(&claims).is_ok());
}

#[test]
fn weighted_schedule_cumulative_never_starves_canary_when_total_divisible_by_five() {
    // Classic 99.99% / 0.01% canary split: sum = 10_000 (exceeds 4096 SWRR cap and divisible by 5).
    let sched = WeightedSchedule::from_weights(&[9999, 1]);
    let mut counts = [0usize; 2];
    for cursor in 0..10_000 {
        counts[sched.pick(cursor, 2)] += 1;
    }
    assert_eq!(counts[0], 9999);
    assert_eq!(counts[1], 1);
}

#[test]
fn rate_limiter_does_not_fail_open_when_burst_window_saturates_u64() {
    let rl = RateLimiter::from_config(&RateLimitConfig {
        disabled: false,
        per_second: 1e-10,
        burst: Some(1),
        strategy: RateLimitStrategy::Global,
        header: None,
        claim: None,
        overflow_multiplier: 10,
        cluster_mode: None,
    });
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(rl.check_detailed(ip).allowed);
    assert!(
        !rl.check_detailed(ip).allowed,
        "2nd request must be throttled even when burst*interval saturates u64::MAX"
    );
}

#[test]
fn response_cache_drop_and_lazy_variant_memoization_never_leak_global_budget() {
    let global = GlobalCacheBudget::new(1024 * 1024);
    let comp = CompiledCompression {
        enabled: true,
        min_bytes: 16,
        gzip: true,
        brotli: true,
        excluded_content_types: Vec::new(),
        included_content_types: Vec::new(),
        default_encoding: None,
    };
    let cache = ResponseCache::new_shared(Duration::from_secs(60), 512 * 1024, Arc::clone(&global));
    let body = Bytes::from("hello world repeating payload ".repeat(100));
    let entry = cache
        .insert(
            "GET:/test".to_string(),
            StatusCode::OK,
            HeaderMap::new(),
            body,
        )
        .expect("insert cached response");
    assert!(global.current_bytes() > 0);

    // Drop the cache while an in-flight handler still holds `Arc<CachedResponse>`.
    drop(cache);
    assert_eq!(global.current_bytes(), 0);

    // Subsequent lazy compression on the detached entry must still succeed for the caller
    // without reserving/leaking bytes in the GlobalCacheBudget.
    let compressed = entry.get_or_compress(&comp, Encoding::Gzip);
    assert!(compressed.is_some());
    assert_eq!(global.current_bytes(), 0);
}

#[test]
fn cors_strips_upstream_headers_and_rejects_wildcard_with_credentials() {
    let bad = CompiledCors::compile(&CorsConfig {
        disabled: false,
        allow_origins: vec![" * ".into()],
        allow_methods: vec!["GET".into()],
        allow_headers: vec!["Content-Type".into()],
        expose_headers: vec![],
        allow_credentials: true,
        max_age: Duration::from_secs(60),
        ..Default::default()
    });
    assert!(bad.is_err());

    let strict = CompiledCors::compile(&CorsConfig {
        disabled: false,
        allow_origins: vec!["https://good.example.com".into()],
        allow_methods: vec!["GET".into()],
        allow_headers: vec!["Content-Type".into()],
        expose_headers: vec![],
        allow_credentials: false,
        max_age: Duration::from_secs(60),
        ..Default::default()
    })
    .unwrap();

    let mut req = HeaderMap::new();
    req.insert(ORIGIN, HeaderValue::from_static("https://evil.example.com"));
    let mut resp = HeaderMap::new();
    resp.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    resp.insert(
        ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );

    strict.apply_headers(&req, &mut resp, false);
    assert!(resp.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    assert!(resp.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).is_none());
}

#[test]
fn compression_honors_q_values_weakens_etag_and_skips_no_transform_and_partial_content() {
    let comp = CompiledCompression::compile(&CompressionConfig {
        enabled: true,
        min_bytes: 32,
        gzip: true,
        brotli: true,
        ..Default::default()
    });

    // Higher q-value for gzip must beat lower q-value for br.
    let mut req = HeaderMap::new();
    req.insert(
        ACCEPT_ENCODING,
        HeaderValue::from_static("br;q=0.2, gzip;q=1.0"),
    );
    assert_eq!(comp.negotiate(&req), Some(Encoding::Gzip));

    // Compression weakens strong ETag and drops stale Content-Length.
    let mut resp = HeaderMap::new();
    resp.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.insert(ETAG, HeaderValue::from_static("\"abc123\""));
    let body = Bytes::from("{\"msg\":\"compressible payload\"}".repeat(20));
    let out = comp.compress_body(&req, &mut resp, body.clone());
    assert!(out.len() < body.len());
    assert_eq!(resp.get(CONTENT_ENCODING).unwrap(), "gzip");
    assert_eq!(resp.get(ETAG).unwrap(), "W/\"abc123\"");

    // `Cache-Control: no-transform` and `Content-Range` (206) must not be compressed.
    let mut no_tr = HeaderMap::new();
    no_tr.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, no-transform"),
    );
    assert!(!comp.should_compress(body.len(), &no_tr));

    let mut partial = HeaderMap::new();
    partial.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 0-99/200"));
    assert!(!comp.should_compress(body.len(), &partial));
}

#[test]
fn metrics_counts_1xx_separately_from_5xx_and_escapes_newlines() {
    let m = Metrics::new();
    let ep = m.register_endpoint_key("GET /ws\nline");
    m.record_response(101, 500, Some(&ep));

    let prom = m.render_prometheus();
    assert!(prom.contains("axle_http_responses_total{class=\"1xx\"} 1"));
    assert!(prom.contains("axle_http_responses_total{class=\"5xx\"} 0"));
    assert!(prom.contains("endpoint=\"GET /ws\\nline\",class=\"1xx\"} 1"));
    assert!(!prom.contains("GET /ws\nline"));
}

#[test]
fn config_denies_unknown_fields_validates_template_paths_and_supports_dollar_escape() {
    // Unknown field typo must fail parsing.
    let yaml_typo = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
rate_limits:
  per_second: 10
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/ok"
"#;
    assert!(GatewayConfig::from_yaml_str(yaml_typo).is_err());

    // JWKS + default HS256 must fail validation.
    let yaml_jwks_hs = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/jwks"
    auth:
      jwt:
        jwks_url: "https://auth.example.com/.well-known/jwks.json"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/jwks"
"#;
    assert!(GatewayConfig::from_yaml_str(yaml_jwks_hs).is_err());

    // Template path with `?` or `\n` must fail validation.
    let yaml_bad_path = "version: 1\nserver:\n  listen: \"127.0.0.1:8080\"\nendpoints:\n  - path: \"/ok?bad=1\"\n    backends:\n      - hosts: [\"http://127.0.0.1:9001\"]\n        url_pattern: \"/ok\"\n";
    assert!(GatewayConfig::from_yaml_str(yaml_bad_path).is_err());

    // `$$` escaping preserves literal `${...}`.
    assert_eq!(
        axle::config::interpolate_env("literal=$${NOT_A_VAR}"),
        "literal=${NOT_A_VAR}"
    );
}

#[test]
fn sighup_two_step_reload_preserves_proxy_protocol_guard_and_tracing_state() {
    let yaml1 = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  proxy_protocol: true
  trusted_proxies: ["10.0.0.0/8"]
tracing:
  enabled: false
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
    let cfg1 = GatewayConfig::from_yaml_str(yaml1).unwrap();
    let state1 = GatewayState::from_config(&cfg1).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state1));

    // Reload 1 attempts to disable proxy_protocol and enable tracing (both restart-only).
    let yaml2 = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  proxy_protocol: false
  trusted_proxies: ["10.0.0.0/8"]
tracing:
  enabled: true
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
    let cfg2 = GatewayConfig::from_yaml_str(yaml2).unwrap();
    let restart_only = reload_state_from_config_with_tls(&holder, None, &cfg2).unwrap();
    assert!(restart_only.contains(&"server.proxy_protocol"));
    assert!(restart_only.contains(&"tracing"));
    // Startup-immutable runtime flags must NOT drift.
    assert!(holder.load().config.server.proxy_protocol);
    assert!(!holder.load().config.tracing_enabled);

    // Reload 2 attempts to clear trusted_proxies; must still be rejected by fail-closed guard!
    let yaml3 = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
  proxy_protocol: false
  trusted_proxies: []
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#;
    let cfg3 = GatewayConfig::from_yaml_str(yaml3).unwrap();
    assert!(reload_state_from_config_with_tls(&holder, None, &cfg3).is_err());
}

#[tokio::test]
async fn cached_head_to_get_followed_by_compressed_get_preserves_valid_framing() {
    let payload = "{\"data\":\"repeating-json-content-for-compression\"}".repeat(40);
    let payload_clone = payload.clone();
    let upstream = spawn_mock_server(move |_req| {
        let body = payload_clone.clone();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .header(ETAG, "\"strong-tag\"")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  compression:
    enabled: true
    min_bytes: 64
    gzip: true
    brotli: true
endpoints:
  - path: "/items"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
        url_pattern: "/items"
"#
    );
    let (base, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::builder().gzip(true).build().unwrap();

    // 1. Prime the cache via HEAD -> GET fallback.
    let head_resp = client.head(format!("{base}/items")).send().await.unwrap();
    assert_eq!(head_resp.status(), 200);

    // 2. Subsequent compressed GET hits cache and must return valid framing & decompressed body.
    let get_resp = client
        .get(format!("{base}/items"))
        .header(ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), 200);
    assert_eq!(
        get_resp
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(
        get_resp.headers().get(ETAG).and_then(|v| v.to_str().ok()),
        Some("W/\"strong-tag\"")
    );
    let text = get_resp.text().await.unwrap();
    assert_eq!(text, payload);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn cache_rejects_vary_star_unkeyed_vary_no_cache_and_max_age_zero() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let upstream = spawn_mock_server(move |req| {
        let n = calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let path = req.uri().path().to_string();
        async move {
            let mut b = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json");
            match path.as_str() {
                "/vary-star" => b = b.header(VARY, "*"),
                "/vary-lang" => b = b.header(VARY, "Accept-Language"),
                "/no-cache" => b = b.header(CACHE_CONTROL, "no-cache"),
                "/max-age-0" => b = b.header(CACHE_CONTROL, "public, max-age=0"),
                _ => {}
            }
            b.body(Full::new(Bytes::from(format!("{{\"n\":{n}}}"))))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/{{id}}"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
        url_pattern: "/{{id}}"
"#
    );
    let (base, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    for p in ["/vary-star", "/vary-lang", "/no-cache", "/max-age-0"] {
        let r1 = client.get(format!("{base}{p}")).send().await.unwrap();
        let r2 = client.get(format!("{base}{p}")).send().await.unwrap();
        assert_eq!(r1.headers().get("x-axle-cache").unwrap(), "MISS");
        assert_eq!(
            r2.headers().get("x-axle-cache").unwrap(),
            "MISS",
            "path {p} must not be cached"
        );
    }

    let _ = shutdown.send(());
}

#[tokio::test]
async fn predicated_static_template_falls_back_to_param_template_and_add_request_headers_appends() {
    let upstream = spawn_mock_server(move |req| {
        let path = req.uri().path().to_string();
        let vals: Vec<String> = req
            .headers()
            .get_all(HeaderName::from_static("x-tag"))
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        async move {
            let body = serde_json::json!({ "path": path, "x_tag": vals }).to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/items/special"
    method: "GET"
    output_encoding: "no-op"
    match_headers:
      - name: "X-Special"
        value: "yes"
    backends:
      - hosts: ["{upstream}"]
        url_pattern: "/special-backend"
  - path: "/items/{{id}}"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["X-Tag"]
    add_request_headers:
      X-Tag: "gw-added"
    backends:
      - hosts: ["{upstream}"]
        url_pattern: "/generic/{{id}}"
"#
    );
    let (base, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Without X-Special: yes, `/items/special` must fall back to `/items/{id}` instead of 404.
    let resp: serde_json::Value = client
        .get(format!("{base}/items/special"))
        .header("X-Tag", "client-val")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["path"], "/generic/special");
    assert_eq!(resp["x_tag"], serde_json::json!(["client-val", "gw-added"]));

    // With X-Special: yes, `/items/special` matches the predicated static template.
    let resp_special: serde_json::Value = client
        .get(format!("{base}/items/special"))
        .header("X-Special", "yes")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp_special["path"], "/special-backend");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn template_router_preserves_static_prefix_over_param_and_validates_unmatched_brace() {
    let upstream = spawn_mock_server(|req| {
        let path = req.uri().path().to_string();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::json!({ "path": path }).to_string(),
                )))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/admin/{{*rest}}"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream}"]
        url_pattern: "/admin-backend/{{rest}}"
  - path: "/{{tenant}}/{{resource}}"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream}"]
        url_pattern: "/tenant-backend/{{tenant}}/{{resource}}"
"#
    );
    let (base, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Static prefix `/admin/{*rest}` must take precedence over `/{tenant}/{resource}` for `/admin/users`.
    let admin_resp: serde_json::Value = client
        .get(format!("{base}/admin/users"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_resp["path"], "/admin-backend/users");

    let tenant_resp: serde_json::Value = client
        .get(format!("{base}/acme/users"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tenant_resp["path"], "/tenant-backend/acme/users");

    let _ = shutdown.send(());

    // Unmatched `}` in template path must fail router compilation instead of bypassing matchit.
    let bad_yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/foo}}bar"
    method: "GET"
    backends:
      - hosts: ["{upstream}"]
"#
    );
    let cfg = GatewayConfig::from_yaml_str(&bad_yaml).unwrap();
    assert!(
        GatewayState::from_config(&cfg).is_err(),
        "unmatched closing brace in template path must be rejected by matchit"
    );
}

#[tokio::test]
async fn duplicate_auth_headers_are_rejected() {
    let upstream = spawn_mock_server(|_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
            .unwrap()
    })
    .await;

    let secret = "super-secret-jwt-key-for-duplicate-header-test";
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/api-key"
    method: "GET"
    output_encoding: "no-op"
    auth:
      api_key:
        header: "X-API-Key"
        keys: ["good-key"]
    backends:
      - hosts: ["{upstream}"]
  - path: "/jwt"
    method: "GET"
    output_encoding: "no-op"
    auth:
      jwt:
        secret: "{secret}"
        algorithm: "HS256"
    backends:
      - hosts: ["{upstream}"]
"#
    );
    let (base, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Valid single API key succeeds
    let ok = client
        .get(format!("{base}/api-key"))
        .header("X-API-Key", "good-key")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Duplicate X-API-Key headers must be rejected with 401
    let mut dup_ak = reqwest::header::HeaderMap::new();
    dup_ak.append("X-API-Key", "good-key".parse().unwrap());
    dup_ak.append("X-API-Key", "smuggled-key".parse().unwrap());
    let rej_ak = client
        .get(format!("{base}/api-key"))
        .headers(dup_ak)
        .send()
        .await
        .unwrap();
    assert_eq!(rej_ak.status(), StatusCode::UNAUTHORIZED);

    // Build a valid HS256 JWT
    let claims = serde_json::json!({ "sub": "alice", "exp": 4102444800u64 });
    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()).unwrap(),
    )
    .unwrap();

    let ok_jwt = client
        .get(format!("{base}/jwt"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_jwt.status(), StatusCode::OK);

    // Duplicate Authorization headers must be rejected with 401
    let mut dup_jwt = reqwest::header::HeaderMap::new();
    dup_jwt.append("Authorization", format!("Bearer {token}").parse().unwrap());
    dup_jwt.append("Authorization", "Bearer smuggled".parse().unwrap());
    let rej_jwt = client
        .get(format!("{base}/jwt"))
        .headers(dup_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(rej_jwt.status(), StatusCode::UNAUTHORIZED);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn aggregate_endpoint_respects_vary_header_for_caching() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let upstream = spawn_mock_server(move |req| {
        let n = calls_c.fetch_add(1, Ordering::Relaxed) + 1;
        let path = req.uri().path().to_string();
        async move {
            let mut rb = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json");
            if path == "/vary-unlisted" {
                rb = rb.header("Vary", "X-Other");
            } else {
                rb = rb.header("Vary", "X-Tenant");
            }
            rb.body(Full::new(Bytes::from(
                serde_json::json!({ "call": n }).to_string(),
            )))
            .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/agg-unlisted"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    input_headers: ["X-Tenant"]
    backends:
      - hosts: ["{upstream}"]
        url_pattern: "/vary-unlisted"
  - path: "/agg-listed"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    input_headers: ["X-Tenant"]
    backends:
      - hosts: ["{upstream}"]
        url_pattern: "/vary-listed"
"#
    );
    let (base, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Unlisted Vary header on JSON aggregate endpoint must NOT be cached.
    let r1 = client
        .get(format!("{base}/agg-unlisted"))
        .header("X-Tenant", "t1")
        .send()
        .await
        .unwrap();
    let r2 = client
        .get(format!("{base}/agg-unlisted"))
        .header("X-Tenant", "t1")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(r2.headers().get("x-axle-cache").unwrap(), "MISS");

    // Allowlisted Vary header on JSON aggregate endpoint IS cached.
    let l1 = client
        .get(format!("{base}/agg-listed"))
        .header("X-Tenant", "t1")
        .send()
        .await
        .unwrap();
    let l2 = client
        .get(format!("{base}/agg-listed"))
        .header("X-Tenant", "t1")
        .send()
        .await
        .unwrap();
    assert_eq!(l1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(l2.headers().get("x-axle-cache").unwrap(), "HIT");

    let _ = shutdown.send(());
}

#[cfg(feature = "k8s")]
#[tokio::test]
async fn kube_client_body_read_enforces_request_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            // Send 200 OK headers with Content-Length: 100, then stall indefinitely without body.
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let client = axle::k8s::client::KubeClient::from_config(axle::k8s::client::KubeClientConfig {
        base_url: format!("http://{addr}"),
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        insecure_skip_tls_verify: false,
        bearer_token: None,
        bearer_token_file: None,
    })
    .unwrap();
    let start = std::time::Instant::now();
    let res = client
        .get_json_with_timeout::<serde_json::Value>("/api/v1/services", Duration::from_millis(150))
        .await;
    let elapsed = start.elapsed();
    assert!(res.is_err(), "stalled response body must time out");
    assert!(
        elapsed < Duration::from_secs(2),
        "body read timeout took too long: {elapsed:?}"
    );
    server.abort();
}

#[test]
fn compression_rfc9110_qvalue_obs_text_etag_and_weighted_host_deny_unknown_fields() {
    use axle::middleware::compression::{weaken_strong_etag, CompiledCompression, Encoding};
    use http::header::{HeaderMap, HeaderValue, ACCEPT_ENCODING, ETAG};

    let comp = CompiledCompression {
        enabled: true,
        min_bytes: 16,
        gzip: true,
        brotli: true,
        excluded_content_types: Vec::new(),
        included_content_types: Vec::new(),
        default_encoding: None,
    };

    // Malformed q-values (`+0.5`, `1e-2`, `0.0004`) must be ignored (not parsed as 0 or accepted).
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        ACCEPT_ENCODING,
        HeaderValue::from_static("br;q=+0.9, gzip;q=1e-1"),
    );
    assert_eq!(comp.negotiate(&hdrs), None);

    // `q=0.0004` has >3 fractional digits (invalid RFC 9110 qvalue), not rounded to 0.
    let mut hdrs2 = HeaderMap::new();
    hdrs2.insert(
        ACCEPT_ENCODING,
        HeaderValue::from_static("gzip;q=0.0004, br;q=0.5"),
    );
    assert_eq!(comp.negotiate(&hdrs2), Some(Encoding::Brotli));

    // Strong ETag with obs-text byte (0x80) must still be weakened cleanly.
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(ETAG, HeaderValue::from_bytes(b"\"abc\x80def\"").unwrap());
    weaken_strong_etag(&mut resp_hdrs);
    assert_eq!(resp_hdrs.get(ETAG).unwrap().as_bytes(), b"W/\"abc\x80def\"");

    // Weighted host entry with typo'd field must be rejected by deny_unknown_fields.
    let bad_host_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/x"
    method: "GET"
    backends:
      - hosts:
          - url: "http://127.0.0.1:9000"
            wieght: 10
"#;
    assert!(
        GatewayConfig::from_yaml_str(bad_host_yaml).is_err(),
        "unknown field in weighted host entry must fail deserialization"
    );
}

#[test]
fn sighup_adding_tls_on_plain_http_never_blackholes_and_two_step_tls_reload_has_no_false_warning() {
    use arc_swap::ArcSwap;
    use axle::server::reload_state_from_config_with_tls;

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // Generate temporary self-signed cert/key + CA for TLS reload testing.
    let cert_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "axle-sighup-tls-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir_all(&dir.0).unwrap();
    let cert_path = dir.0.join("cert.pem");
    let key_path = dir.0.join("key.pem");
    std::fs::write(&cert_path, cert_key.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_key.signing_key.serialize_pem()).unwrap();

    let plain_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9000"]
"#;
    let tls_mtls_yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  http_listen: "127.0.0.1:0"
  https_redirect:
    enabled: true
  tls:
    cert_path: "{}"
    key_path: "{}"
    client_auth:
      mode: "required"
      ca_file: "{}"
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9000"]
"#,
        cert_path.display(),
        key_path.display(),
        cert_path.display(),
    );

    // 1. Plain-HTTP startup + SIGHUP adding TLS/mTLS/https_redirect must NOT activate mTLS or redirect.
    let plain_cfg = GatewayConfig::from_yaml_str(plain_yaml).unwrap();
    let tls_cfg = GatewayConfig::from_yaml_str(&tls_mtls_yaml).unwrap();
    let plain_holder =
        ArcSwap::from_pointee(GatewayState::from_config_for_check(&plain_cfg).unwrap());
    let restart_fields = reload_state_from_config_with_tls(&plain_holder, None, &tls_cfg).unwrap();
    assert!(restart_fields.contains(&"server.tls (enabled/disabled)"));
    let reloaded_plain = plain_holder.load();
    assert!(
        !reloaded_plain.config.active_mtls_required,
        "plain-HTTP listener must never flip active_mtls_required=true on SIGHUP"
    );
    assert!(
        reloaded_plain.config.https_redirect.is_none(),
        "plain-HTTP listener must never enable https_redirect on SIGHUP"
    );

    // 2. TLS startup -> Step 1 omit server.tls -> Step 2 restore server.tls:
    //    Step 1 preserves active_mtls_required=true; Step 2 rotates certs without false warning.
    let tls_holder = ArcSwap::from_pointee(None);
    let state_holder =
        ArcSwap::from_pointee(GatewayState::from_config_for_check(&tls_cfg).unwrap());
    let step1_fields =
        reload_state_from_config_with_tls(&state_holder, Some(&tls_holder), &plain_cfg).unwrap();
    assert!(step1_fields.contains(&"server.tls (enabled/disabled)"));
    assert!(
        state_holder.load().config.active_mtls_required,
        "omitting server.tls on TLS listener must preserve active_mtls_required"
    );

    let step2_fields =
        reload_state_from_config_with_tls(&state_holder, Some(&tls_holder), &tls_cfg).unwrap();
    assert!(
        !step2_fields.contains(&"server.tls (enabled/disabled)"),
        "restoring server.tls on a TLS-started listener must not falsely warn restart-required: {step2_fields:?}"
    );
    assert!(tls_holder.load().is_some());
}

#[cfg(feature = "k8s")]
#[tokio::test]
async fn kube_reconciler_preserves_https_redirect_after_reconcile() {
    let mock_api = spawn_mock_server(|req| {
        let query = req.uri().query().unwrap_or("").to_string();
        async move {
            if query.contains("watch=true") {
                // Keep watch quiet briefly then return empty 200 stream
                tokio::time::sleep(Duration::from_millis(50)).await;
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            let list_json = r#"{"metadata":{"resourceVersion":"1"},"items":[]}"#;
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(list_json.as_bytes())))
                .unwrap()
        }
    })
    .await;

    let client = axle::k8s::client::KubeClient::from_config(axle::k8s::client::KubeClientConfig {
        base_url: mock_api,
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        insecure_skip_tls_verify: false,
        bearer_token: None,
        bearer_token_file: None,
    })
    .unwrap();

    let mut cfg = axle::k8s::KubeControllerConfig::default();
    cfg.server.http_listen = Some("127.0.0.1:0".to_string());
    cfg.enable_https_redirect(None);
    cfg.leader_election = false;
    cfg.reconcile_debounce = Duration::from_millis(10);

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handles = axle::k8s::controller::spawn_kube_reconciler(client, cfg, shutdown_rx).unwrap();

    // Wait for initial reconcile to run `GatewayState::from_config_reloading`
    tokio::time::timeout(Duration::from_secs(3), handles.reconciled.notified())
        .await
        .expect("reconciler must complete initial reconcile");

    let live = handles.state_holder.load();
    assert!(
        live.config.startup_tls_enabled,
        "kube controller with http_listen must keep startup_tls_enabled=true"
    );
    assert!(
        live.config.https_redirect.is_some(),
        "kube controller --https-redirect must survive reconciliation"
    );

    let _ = shutdown_tx.send(true);
}

#[test]
fn rate_limiter_clear_unreported_if_any_drains_once_and_does_not_fire_when_idle() {
    use std::net::Ipv4Addr;

    let rl = RateLimiter::from_config(&RateLimitConfig {
        disabled: false,
        per_second: 10.0,
        burst: Some(10),
        strategy: RateLimitStrategy::Ip,
        header: None,
        claim: None,
        overflow_multiplier: 10,
        cluster_mode: None,
    });
    rl.set_batched_active(true);

    // Idle limiter must report false (no spurious fallback increments).
    assert!(!rl.clear_unreported_if_any());

    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let (allowed, _) = rl.check_and_count(ip, 1);
    assert!(allowed);

    // First clear returns true and drops dirty/unreported state; second returns false.
    assert!(rl.clear_unreported_if_any());
    assert!(!rl.clear_unreported_if_any());
}

#[tokio::test]
async fn jwt_rejects_tokens_omitting_required_issuer_or_audience() {
    use axle::config::{AuthConfig, JwtAuthConfig, ServerConfig};
    use axle::middleware::auth::CompiledAuth;
    use axle::proxy::l7::client::build_upstream_client;
    use http::{HeaderMap, HeaderValue};
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let secret = "super-secret-hs256-key-at-least-32-bytes-long!";
    let auth = CompiledAuth::compile(&AuthConfig {
        disabled: false,
        api_key: None,
        jwt: Some(JwtAuthConfig {
            secret: Some(secret.to_string()),
            jwks_url: None,
            jwks_refresh_interval: Duration::from_secs(300),
            algorithm: "HS256".to_string(),
            issuer: Some("https://issuer.example".to_string()),
            audience: Some(vec!["api.example".to_string()]),
            header: "Authorization".to_string(),
            propagate_claims: Default::default(),
        }),
        introspection: None,
        mtls: None,
    })
    .unwrap();

    let client = build_upstream_client(&ServerConfig::default());
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let enc_key = EncodingKey::from_secret(secret.as_bytes()).unwrap();

    // Missing `iss` must be rejected
    let tok_no_iss = encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({ "sub": "u1", "aud": "api.example", "exp": exp }),
        &enc_key,
    )
    .unwrap();
    let mut h1 = HeaderMap::new();
    h1.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {tok_no_iss}")).unwrap(),
    );
    assert!(
        auth.authenticate(&h1, &client).await.is_err(),
        "JWT missing required issuer claim must be rejected"
    );

    // Missing `aud` must be rejected
    let tok_no_aud = encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({ "sub": "u1", "iss": "https://issuer.example", "exp": exp }),
        &enc_key,
    )
    .unwrap();
    let mut h2 = HeaderMap::new();
    h2.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {tok_no_aud}")).unwrap(),
    );
    assert!(
        auth.authenticate(&h2, &client).await.is_err(),
        "JWT missing required audience claim must be rejected"
    );

    // Both `iss` and `aud` present and matching must succeed
    let tok_ok = encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({ "sub": "u1", "iss": "https://issuer.example", "aud": "api.example", "exp": exp }),
        &enc_key,
    )
    .unwrap();
    let mut h3 = HeaderMap::new();
    h3.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {tok_ok}")).unwrap(),
    );
    assert!(auth.authenticate(&h3, &client).await.is_ok());
}

#[test]
fn template_route_param_rejects_repeated_slashes_and_double_encoding() {
    use axle::config::compiled::validate_route_param;

    assert!(validate_route_param("users/42", true).is_ok());
    assert!(
        validate_route_param("/admin", true).is_err(),
        "leading slash in catch-all param must be rejected"
    );
    assert!(
        validate_route_param("api//admin", true).is_err(),
        "repeated slashes in catch-all param must be rejected"
    );
    assert!(
        validate_route_param("%252e%252e", false).is_err(),
        "double-encoded dot traversal in single-segment param must be rejected"
    );
    assert!(
        validate_route_param("a/%252f/b", true).is_err(),
        "double-encoded slash in catch-all param must be rejected"
    );
}

#[test]
fn l2_cache_decoder_rejects_oversized_header_count_without_panicking() {
    use bytes::BufMut as _;

    // Craft a payload declaring 32_769 minimal 9-byte headers (~295 KiB) that previously panicked
    // inside `http::HeaderMap::append` (`MaxSizeReached`).
    let count: u32 = 32_769;
    let mut buf = bytes::BytesMut::with_capacity(1 + 2 + 8 + 4 + (count as usize) * 9 + 4);
    buf.put_u8(1); // ENTRY_VERSION
    buf.put_u16(200);
    buf.put_u64(0);
    buf.put_u32(count);
    for _ in 0..count {
        buf.put_u32(1);
        buf.put_slice(b"a");
        buf.put_u32(0);
    }
    buf.put_u32(0);

    let decoded = axle::cluster::cache::decode_entry(&buf, Duration::from_secs(60));
    assert!(
        decoded.is_none(),
        "oversized L2 cache header_count must return None instead of panicking"
    );
}

#[test]
fn yaml_env_interpolation_skips_comments_and_escapes_special_secret_chars() {
    let key = "AXLE_AUDIT_TEST_SECRET_ESCAPING";
    let secret_val = "s3cr3t\"with\\slash\nand_line_two_over_32_bytes!";

    let yaml = format!(
        r#"
version: 1
# commented placeholder should NEVER be expanded: "${{{key}}}"
auth:
  jwt:
    algorithm: HS256
    secret: "${{{key}}}"
endpoints:
  - path: /v1/secure
    method: GET
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#
    );
    let cfg = GatewayConfig::from_yaml_str_with_env(&yaml, |name| {
        (name == key).then(|| secret_val.to_string())
    })
    .expect("escaped secret in YAML must parse");

    assert_eq!(
        cfg.auth
            .as_ref()
            .unwrap()
            .jwt
            .as_ref()
            .unwrap()
            .secret
            .as_deref(),
        Some(secret_val),
        "secret containing quotes, backslashes, and newlines must survive YAML parsing intact"
    );
}

#[test]
fn config_validation_rejects_oversized_durations_and_empty_mtls_block() {
    let yaml_huge_dur = r#"
version: 1
server:
  idle_timeout: 500000000000y
endpoints:
  - path: /v1/test
    method: GET
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
    assert!(
        GatewayConfig::from_yaml_str(yaml_huge_dur).is_err(),
        "durations exceeding MAX_SAFE_DURATION (365d) must fail validation"
    );

    let yaml_empty_mtls = r#"
version: 1
endpoints:
  - path: /v1/test
    method: GET
    auth:
      mtls: {}
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#;
    assert!(
        GatewayConfig::from_yaml_str(yaml_empty_mtls).is_err(),
        "empty fail-open auth.mtls block must fail validation"
    );
}

#[cfg(feature = "pangolin")]
#[test]
fn pangolin_regex_pikevm_bounds_depth_memory_and_replacement_output() {
    use axle::pangolin::regex::SimpleRegex;

    // Deeply nested parens must error cleanly instead of stack-overflowing.
    let deep = format!("{}a{}", "(".repeat(128), ")".repeat(128));
    assert!(SimpleRegex::new(&deep).is_err());

    // Long haystack on unanchored pattern must still match accurately (no MAX_STEPS false negative).
    let re = SimpleRegex::new(r"needle$").unwrap();
    let long = format!("{}needle", "x".repeat(50_000));
    assert!(re.is_match(&long));

    // Massive replacement amplification must fail closed with None instead of OOMing.
    let amp = SimpleRegex::new(r"^(.*)$").unwrap();
    let big_src = "a".repeat(20_000);
    let huge_repl = "$1".repeat(20);
    assert!(amp.replace_all(&big_src, &huge_repl).is_none());
}

#[cfg(feature = "k8s")]
#[test]
fn k8s_translator_blocks_imds_and_loopback_ssrf_by_default() {
    use axle::k8s::translator::{translate_snapshot, KubeSnapshot};
    use axle::k8s::types::{EndpointSlice, Ingress, ResourceKey, Service};
    use axle::k8s::{KubeControllerConfig, KubeMode};

    let mut snap = KubeSnapshot::default();
    let svc: Service = serde_json::from_value(serde_json::json!({
        "metadata": { "name": "imds-svc", "namespace": "tenant" },
        "spec": {
            "clusterIP": "169.254.169.254",
            "ports": [{ "name": "http", "port": 80, "protocol": "TCP" }]
        }
    }))
    .unwrap();
    snap.services
        .insert(ResourceKey::new("tenant", "imds-svc"), svc);

    let es: EndpointSlice = serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": "imds-es",
            "namespace": "tenant",
            "labels": { "kubernetes.io/service-name": "imds-svc" }
        },
        "addressType": "IPv4",
        "endpoints": [{
            "addresses": ["169.254.169.254", "127.0.0.1"],
            "conditions": { "ready": true }
        }],
        "ports": [{ "name": "http", "port": 80, "protocol": "TCP" }]
    }))
    .unwrap();
    snap.endpoint_slices
        .insert(ResourceKey::new("tenant", "imds-es"), es);

    let ing: Ingress = serde_json::from_value(serde_json::json!({
        "metadata": { "name": "imds-ing", "namespace": "tenant" },
        "spec": {
            "ingressClassName": "axle",
            "rules": [{
                "host": "evil.example.com",
                "http": {
                    "paths": [{
                        "path": "/",
                        "pathType": "Prefix",
                        "backend": { "service": { "name": "imds-svc", "port": { "number": 80 } } }
                    }]
                }
            }]
        }
    }))
    .unwrap();
    snap.ingresses
        .insert(ResourceKey::new("tenant", "imds-ing"), ing);

    let ctrl = KubeControllerConfig {
        mode: KubeMode::Ingress,
        ..Default::default()
    };
    let out = translate_snapshot(&snap, &ctrl);
    assert_eq!(out.config.endpoints.len(), 1);
    assert!(
        out.config.endpoints[0].backends.is_empty(),
        "IMDS and loopback EndpointSlice IPs must be rejected by default"
    );
    assert_eq!(out.config.endpoints[0].static_status, Some(503));
}

#[test]
fn yaml_env_interpolation_apostrophe_flow_injection_and_defaults() {
    let secret_var = "AXLE_TEST_REREIVEW_SECRET";
    let flow_var = "AXLE_TEST_REREVIEW_FLOW";
    let lookup = |name: &str| match name {
        n if n == secret_var => Some(r#"pa'ss"word\1"#.to_string()),
        n if n == flow_var => Some("legit-key, attacker-key".to_string()),
        _ => None,
    };

    // 1. Apostrophe in plain scalar must NOT desync state into SingleQuote for later secrets,
    //    `:-` defaults containing `:?` / nested `{id}` / escaped quotes must not corrupt or double-escape,
    //    and unclosed `${foo` must not swallow subsequent lines.
    let yaml = format!(
        r#"
server:
  listen: 127.0.0.1:8080
endpoints:
  - path: "${{AXLE_UNSET_PATH:-/v1/{{tenant}}/users/{{id}}}}"
    method: GET
    auth:
      api_key:
        keys:
          - "${{{secret_var}}}"
          - "${{AXLE_UNSET_D:-a\"b}}"
    backends:
      - hosts: ["${{AXLE_UNSET_URL:-http://127.0.0.1:9001}}"]
        extra_headers:
          X-Banner: Alice's Gateway
          X-Note: "${{AXLE_UNSET_Q:-https://example.com/:?x}}"
          X-Unclosed: "${{not_closed"
"#
    );
    let cfg = axle::config::GatewayConfig::from_yaml_str_with_env(&yaml, lookup)
        .expect("apostrophe, nested brace defaults, and unclosed ${{ should parse cleanly");
    assert_eq!(cfg.endpoints[0].path, "/v1/{tenant}/users/{id}");
    let keys = &cfg.endpoints[0]
        .auth
        .as_ref()
        .unwrap()
        .api_key
        .as_ref()
        .unwrap()
        .keys;
    assert_eq!(keys[0], r#"pa'ss"word\1"#);
    assert_eq!(keys[1], r#"a"b"#);
    assert_eq!(
        cfg.endpoints[0].backends[0]
            .extra_headers
            .get("X-Note")
            .map(String::as_str),
        Some("https://example.com/:?x")
    );
    assert_eq!(
        cfg.endpoints[0].backends[0]
            .extra_headers
            .get("X-Unclosed")
            .map(String::as_str),
        Some("${not_closed")
    );

    // 2. Unquoted flow-collection injection via `,` in env var must be rejected.
    let flow_yaml = format!(
        r#"
server:
  listen: 127.0.0.1:8080
endpoints:
  - path: /api
    method: GET
    auth:
      api_key:
        keys: [${{{flow_var}}}]
    backends:
      - hosts: ["http://127.0.0.1:9001"]
"#
    );
    assert!(
        axle::config::GatewayConfig::from_yaml_str_with_env(&flow_yaml, lookup).is_err(),
        "unquoted env var containing ',' in flow collection must be rejected"
    );
}

#[cfg(feature = "k8s")]
#[test]
fn k8s_translator_blocks_aws_ipv6_imds_alibaba_nat64_and_zero_net() {
    use axle::k8s::translator::{translate_snapshot, KubeSnapshot};
    use axle::k8s::types::{EndpointSlice, Ingress, ResourceKey, Service};
    use axle::k8s::{KubeControllerConfig, KubeMode};

    let mut snap = KubeSnapshot::default();
    let svc: Service = serde_json::from_value(serde_json::json!({
        "metadata": { "name": "imds-v6", "namespace": "tenant" },
        "spec": {
            "clusterIP": "None",
            "ports": [{ "name": "http", "port": 80, "protocol": "TCP" }]
        }
    }))
    .unwrap();
    snap.services
        .insert(ResourceKey::new("tenant", "imds-v6"), svc);

    let es: EndpointSlice = serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": "imds-v6-es",
            "namespace": "tenant",
            "labels": { "kubernetes.io/service-name": "imds-v6" }
        },
        "addressType": "IPv6",
        "endpoints": [{
            "addresses": [
                "fd00:ec2::254",
                "100.100.100.200",
                "0.0.0.1",
                "64:ff9b::169.254.169.254",
                "::ffff:0:169.254.169.254",
                "::169.254.169.254"
            ],
            "conditions": { "ready": true }
        }],
        "ports": [{ "name": "http", "port": 80, "protocol": "TCP" }]
    }))
    .unwrap();
    snap.endpoint_slices
        .insert(ResourceKey::new("tenant", "imds-v6-es"), es);

    let ing: Ingress = serde_json::from_value(serde_json::json!({
        "metadata": { "name": "imds-v6-ing", "namespace": "tenant" },
        "spec": {
            "ingressClassName": "axle",
            "rules": [{
                "host": "evil6.example.com",
                "http": {
                    "paths": [{
                        "path": "/",
                        "pathType": "Prefix",
                        "backend": { "service": { "name": "imds-v6", "port": { "number": 80 } } }
                    }]
                }
            }]
        }
    }))
    .unwrap();
    snap.ingresses
        .insert(ResourceKey::new("tenant", "imds-v6-ing"), ing);

    let ctrl = KubeControllerConfig {
        mode: KubeMode::Ingress,
        ..Default::default()
    };
    let out = translate_snapshot(&snap, &ctrl);
    assert_eq!(out.config.endpoints.len(), 1);
    assert!(
        out.config.endpoints[0].backends.is_empty(),
        "AWS IPv6 IMDS, Alibaba IMDS, 0.0.0.0/8, and IPv6-embedded IMDS IPs must all be blocked"
    );
    assert_eq!(out.config.endpoints[0].static_status, Some(503));
}

#[cfg(feature = "pangolin")]
#[test]
fn pangolin_rule_flat_chain_caps_nodes_and_regex_rejects_invalid_braces() {
    use axle::pangolin::regex::SimpleRegex;
    use axle::pangolin::rule::TraefikRule;

    // 2,000 flat `||` clauses must fail cleanly on MAX_RULE_NODES without stack overflow.
    let huge_or = (0..2000)
        .map(|i| format!("Host(`h{i}.example.com`)"))
        .collect::<Vec<_>>()
        .join(" || ");
    assert!(
        TraefikRule::parse(&huge_or).is_err(),
        "excessive flat || chain must be rejected by node cap"
    );

    // Reasonable flat chain still works.
    let ok_or = (0..50)
        .map(|i| format!("Host(`h{i}.example.com`)"))
        .collect::<Vec<_>>()
        .join(" || ");
    let parsed = TraefikRule::parse(&ok_or).expect("50-clause OR rule should parse");
    assert!(parsed.matches_host_only("h49.example.com"));

    // Invalid braced quantifiers must fail compilation rather than matching literally.
    assert!(SimpleRegex::new("a{1001}").is_err());
    assert!(SimpleRegex::new("a{5,2}").is_err());
}

#[cfg(feature = "pangolin")]
#[test]
fn pangolin_remote_cafiles_and_unknown_mw_fail_closed_without_poison_pill() {
    use axle::pangolin::traefik_types::TraefikDynamicConfig;
    use axle::pangolin::translator::{translate_pangolin_configs, TranslatorOptions};

    let remote_json = serde_json::json!({
        "http": {
            "middlewares": {
                "cs-with-unknown": {
                    "plugin": {
                        "crowdsec": { "enabled": false },
                        "customAuth": { "secret": "x" }
                    }
                },
                "bad-rl": {
                    "rateLimit": { "average": 10.0, "burst": 0 }
                },
                "bad-host": {
                    "headers": { "customRequestHeaders": { "Host": "bad host/path" } }
                }
            },
            "services": {
                "svc1": {
                    "loadBalancer": {
                        "servers": [
                            { "url": "HTTP://127.0.0.1:9001" },
                            { "url": "http://127.0.0.1:9002?bad=query" }
                        ]
                    }
                }
            },
            "routers": {
                "r-missing-mw": {
                    "rule": "Host(`missing.example.com`)",
                    "service": "svc1",
                    "middlewares": ["does-not-exist"]
                },
                "r-colocated-unknown": {
                    "rule": "Host(`colocated.example.com`)",
                    "service": "svc1",
                    "middlewares": ["cs-with-unknown"]
                },
                "r-bad?name#{1}": {
                    "rule": "Host(`poison.example.com`)",
                    "service": "svc1",
                    "middlewares": ["bad-rl", "bad-host"],
                    "tls": { "options": "remote-devzero" }
                }
            }
        },
        "tls": {
            "options": {
                "remote-devzero": {
                    "clientAuth": {
                        "clientAuthType": "RequireAndVerifyClientCert",
                        "caFiles": ["/dev/zero"]
                    }
                }
            }
        }
    });

    let http_cfg: TraefikDynamicConfig = serde_json::from_value(remote_json).unwrap();
    let opts = TranslatorOptions {
        server: axle::config::ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001".into(),
        insecure_skip_verify: false,
        trust_ips: Vec::new(),
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
    };
    let translated = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);

    // 1. Remote `@http` `/dev/zero` caFiles must be rejected (empty CA list, require=true -> RejectAll).
    let devzero_entry = translated
        .mtls_hosts
        .iter()
        .find(|(h, _, _)| h == "poison.example.com")
        .expect("poison.example.com should have fail-closed mTLS entry");
    assert!(
        devzero_entry.1.is_empty(),
        "local path from @http must not be forwarded"
    );
    assert!(
        devzero_entry.2,
        "invalid remote mTLS must fail closed (require=true)"
    );

    // 2. Unresolved router middleware and co-located unknown plugin must fail closed with 500.
    let ep_missing = translated
        .gateway_config
        .endpoints
        .iter()
        .find(|e| e.path.contains("r-missing-mw"))
        .unwrap();
    assert_eq!(ep_missing.static_status, Some(500));

    let ep_coloc = translated
        .gateway_config
        .endpoints
        .iter()
        .find(|e| e.path.contains("r-colocated-unknown"))
        .unwrap();
    assert_eq!(ep_coloc.static_status, Some(500));

    // 3. Translated GatewayConfig must pass full validation (no poison pill from burst: 0,
    //    bad Host override, uppercase HTTP:// scheme, query URL, or special chars in router name).
    axle::config::validate::validate_config(&translated.gateway_config)
        .expect("sanitized Pangolin config must not poison-pill validate_config()");
}

#[test]
fn validate_rejects_oversized_swr_keepalive_backoff_and_cors_max_age() {
    for yaml in [
        r#"
server:
  listen: 127.0.0.1:8080
  cache_stale_while_revalidate: 500000000000y
endpoints:
  - path: /a
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:9001"] }]
"#,
        r#"
server:
  listen: 127.0.0.1:8080
  upstream_tcp_keepalive: 500000000000y
endpoints:
  - path: /a
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:9001"] }]
"#,
        r#"
server:
  listen: 127.0.0.1:8080
endpoints:
  - path: /a
    method: GET
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        retry_backoff: 500000000000y
"#,
        r#"
server:
  listen: 127.0.0.1:8080
endpoints:
  - path: /a
    method: GET
    cors:
      allow_origins: ["https://example.com"]
      max_age: 500000000000y
    backends: [{ hosts: ["http://127.0.0.1:9001"] }]
"#,
    ] {
        assert!(
            axle::config::GatewayConfig::from_yaml_str(yaml).is_err(),
            "oversized duration must be rejected by from_yaml_str() / validate_config()"
        );
    }
}

#[test]
fn route_param_rejects_double_encoded_nul_and_crlf() {
    assert!(axle::config::compiled::validate_route_param("abc%2500def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%250d%250adef", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%257fdef", false).is_err());
    // Percent-encoded hex digits after %25 (%25%32%65 -> %2e -> '.') and triple-/multi-encoding
    // (%25252e, %25%32%35%32%65) must also be caught.
    assert!(axle::config::compiled::validate_route_param("abc%25%32%65def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%252%65def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%25%35%63def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%25%30%30def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%25252edef", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%25252fdef", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%252500def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%25%32%35%32%65def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%2525%2532%2565def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%25252%2565def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%2525%2532%2566def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%2525%2530%2530def", false).is_err());
    assert!(axle::config::compiled::validate_route_param("abc%2520def", false).is_ok());
    assert!(axle::config::compiled::validate_route_param("abc%252520def", false).is_ok());
}

#[test]
fn yaml_env_interpolation_mid_scalar_quote_and_sequence_block_scalar() {
    let var_name = "AXLE_TEST_BLOCK_AND_MIDQUOTE_SECRET";
    let lookup = |name: &str| (name == var_name).then(|| r#"val"with\quote'and_more"#.to_string());

    let yaml = format!(
        r#"
server:
  listen: 127.0.0.1:8080
endpoints:
  - path: |-
      /api
    # comment after sequence-item block scalar must NOT expand: ${{AXLE_UNSET_BOOM:?must_not_trigger}}
    method: GET
    auth:
      api_key:
        keys:
          - "${{{var_name}}}"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        extra_headers:
          X-MidQuote: rock 'n roll
          X-MidCommaQuote: Hello, 'world
          X-MidBracketQuote: foo['bar
          X-MidDouble: say "hi
          X-AfterQuotes: "${{{var_name}}}"
"#
    );
    let cfg = axle::config::GatewayConfig::from_yaml_str_with_env(&yaml, lookup)
        .expect("mid-scalar quotes and sequence-item block scalars must not desync lexer");
    assert_eq!(cfg.endpoints[0].path, "/api");
    let keys = &cfg.endpoints[0]
        .auth
        .as_ref()
        .unwrap()
        .api_key
        .as_ref()
        .unwrap()
        .keys;
    assert_eq!(keys[0], r#"val"with\quote'and_more"#);
    assert_eq!(
        cfg.endpoints[0].backends[0]
            .extra_headers
            .get("X-AfterQuotes")
            .map(String::as_str),
        Some(r#"val"with\quote'and_more"#)
    );

    // Explicit flow mapping key `{? "a}b": "${VAR}"}` must keep quoted key in DoubleQuote so
    // `}` inside the key does not decrement flow_depth and `"` inside VAR is properly escaped.
    let flow_explicit_yaml = format!(
        r#"
server:
  listen: 127.0.0.1:8080
endpoints:
  - path: /api
    method: GET
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        extra_headers: {{? "X-Flow-Key": "${{{var_name}}}"}}
"#
    );
    let flow_cfg = axle::config::GatewayConfig::from_yaml_str_with_env(&flow_explicit_yaml, lookup)
        .expect("explicit flow mapping key with quoted env value must parse cleanly");
    assert_eq!(
        flow_cfg.endpoints[0].backends[0]
            .extra_headers
            .get("X-Flow-Key")
            .map(String::as_str),
        Some(r#"val"with\quote'and_more"#)
    );
}

#[cfg(feature = "k8s")]
#[test]
fn k8s_translator_allows_ipv6_loopback_when_allow_loopback_enabled() {
    use axle::k8s::translator::{translate_snapshot, KubeSnapshot};
    use axle::k8s::types::{EndpointSlice, Ingress, ResourceKey, Service};
    use axle::k8s::{KubeControllerConfig, KubeMode};

    let mut snap = KubeSnapshot::default();
    let svc: Service = serde_json::from_value(serde_json::json!({
        "metadata": { "name": "v6-lo", "namespace": "tenant" },
        "spec": {
            "clusterIP": "None",
            "ports": [{ "name": "http", "port": 8080, "protocol": "TCP" }]
        }
    }))
    .unwrap();
    snap.services
        .insert(ResourceKey::new("tenant", "v6-lo"), svc);

    let es: EndpointSlice = serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": "v6-lo-es",
            "namespace": "tenant",
            "labels": { "kubernetes.io/service-name": "v6-lo" }
        },
        "addressType": "IPv6",
        "endpoints": [{
            "addresses": ["::1"],
            "conditions": { "ready": true }
        }],
        "ports": [{ "name": "http", "port": 8080, "protocol": "TCP" }]
    }))
    .unwrap();
    snap.endpoint_slices
        .insert(ResourceKey::new("tenant", "v6-lo-es"), es);

    let ing: Ingress = serde_json::from_value(serde_json::json!({
        "metadata": { "name": "v6-lo-ing", "namespace": "tenant" },
        "spec": {
            "ingressClassName": "axle",
            "rules": [{
                "host": "lo6.example.com",
                "http": {
                    "paths": [{
                        "path": "/",
                        "pathType": "Prefix",
                        "backend": { "service": { "name": "v6-lo", "port": { "number": 8080 } } }
                    }]
                }
            }]
        }
    }))
    .unwrap();
    snap.ingresses
        .insert(ResourceKey::new("tenant", "v6-lo-ing"), ing);

    let blocked = translate_snapshot(
        &snap,
        &KubeControllerConfig {
            mode: KubeMode::Ingress,
            allow_loopback_endpoints: false,
            ..Default::default()
        },
    );
    assert!(blocked.config.endpoints[0].backends.is_empty());

    let allowed = translate_snapshot(
        &snap,
        &KubeControllerConfig {
            mode: KubeMode::Ingress,
            allow_loopback_endpoints: true,
            ..Default::default()
        },
    );
    assert_eq!(allowed.config.endpoints[0].backends.len(), 1);
}

#[cfg(feature = "pangolin")]
#[test]
fn pangolin_default_tls_options_precedence_hash_and_router_path_collision() {
    use axle::pangolin::traefik_types::TraefikDynamicConfig;
    use axle::pangolin::translator::{translate_pangolin_configs, TranslatorOptions};
    use axle::tls::{
        build_tls_acceptor_with_resolver_and_options, default_mtls_policy_hash_for_config,
        listener_mtls_policy_hash_for_config, PerHostTlsConfig, SniCertResolver, TlsServerOptions,
    };
    use std::sync::Arc;

    // 1. Default clientAuth on TlsServerOptions must NOT set standalone listener_mtls_policy_hash != 0,
    //    and for valid CA bundles `default_mtls_policy_hash_for_config` must match `PerHostTlsConfig::default_policy_hash()`
    //    so HTTP/3 connections succeed and still enforce 421 on live CA rotations.
    let opts = TlsServerOptions {
        min_tls13: true,
        curve_preferences: Vec::new(),
        default_client_auth: Some((vec!["not-a-valid-pem".into()], false)),
        ..Default::default()
    };
    let acceptor = build_tls_acceptor_with_resolver_and_options(
        Arc::new(SniCertResolver::empty()),
        None,
        &opts,
    )
    .expect("optional default_client_auth with invalid CA must not fail acceptor build");
    assert_eq!(
        listener_mtls_policy_hash_for_config(acceptor.config()),
        0,
        "Pangolin default_client_auth must leave standalone listener_mtls_policy_hash at 0"
    );
    assert_eq!(default_mtls_policy_hash_for_config(acceptor.config()), 0);

    let ca = rcgen::generate_simple_self_signed(vec!["ca.local".into()]).unwrap();
    let valid_opts = TlsServerOptions {
        min_tls13: true,
        curve_preferences: Vec::new(),
        default_client_auth: Some((vec![ca.cert.pem()], true)),
        ..Default::default()
    };
    let valid_acceptor = build_tls_acceptor_with_resolver_and_options(
        Arc::new(SniCertResolver::empty()),
        None,
        &valid_opts,
    )
    .unwrap();
    let per_host = PerHostTlsConfig::build_fail_closed_with_options(
        Arc::new(SniCertResolver::empty()),
        &[],
        &valid_opts,
    );
    assert_eq!(
        listener_mtls_policy_hash_for_config(valid_acceptor.config()),
        0
    );
    assert_ne!(per_host.default_policy_hash(), 0);
    assert_eq!(
        default_mtls_policy_hash_for_config(valid_acceptor.config()),
        per_host.default_policy_hash(),
        "HTTP/3 default_mtls_policy_hash must match PerHostTlsConfig::default_policy_hash()"
    );

    // 2. `@http` VersionTLS12 must NOT downgrade `@file` VersionTLS13, and colliding router names
    //    must produce unique synthetic paths.
    let file_cfg: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "tls": {
            "options": {
                "default": { "minVersion": "VersionTLS13" }
            }
        }
    }))
    .unwrap();
    let http_cfg: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "tls": {
            "options": {
                "default": { "minVersion": "VersionTLS12" }
            }
        },
        "http": {
            "services": {
                "s1": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:9001" }] } }
            },
            "routers": {
                "": { "rule": "Host(`a.example.com`)", "service": "s1" },
                "_e3b0c44298fc": { "rule": "Host(`b.example.com`)", "service": "s1" }
            }
        }
    }))
    .unwrap();
    let tr_opts = TranslatorOptions {
        server: axle::config::ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001".into(),
        insecure_skip_verify: false,
        trust_ips: Vec::new(),
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
    };
    let tr = translate_pangolin_configs(&file_cfg, &http_cfg, &tr_opts);
    assert!(
        tr.default_tls_options.min_tls13,
        "@http minVersion=VersionTLS12 must not downgrade @file minVersion=VersionTLS13"
    );
    assert_eq!(tr.gateway_config.endpoints.len(), 2);
    assert_ne!(
        tr.gateway_config.endpoints[0].path,
        tr.gateway_config.endpoints[1].path
    );
    axle::config::validate::validate_config(&tr.gateway_config)
        .expect("unique indexed synthetic_paths must pass validation");
}

#[test]
fn http3_field_section_size_limit_rejects_above_192kib() {
    let parse_cfg = |size: usize| {
        let yaml = format!(
            r#"
version: 1
server:
  listen: "127.0.0.1:0"
  http3_max_field_section_size: {size}
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9000"]
"#
        );
        GatewayConfig::from_yaml_str(&yaml)
    };

    assert!(
        parse_cfg(196_608).is_ok(),
        "192 KiB (196_608) must be accepted"
    );
    assert!(
        parse_cfg(196_609).is_err(),
        "values above 192 KiB must be rejected to prevent HeaderMap Danger::Yellow growth panic"
    );
    assert!(parse_cfg(524_288).is_err(), "512 KiB must be rejected");
}

#[tokio::test]
async fn fast_http1_recovers_when_multiple_hot_pooled_sockets_die() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let close_first_two = Arc::new(Notify::new());
    let both_served = Arc::new(tokio::sync::Barrier::new(3));
    let conn_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let close_notify = Arc::clone(&close_first_two);
    let barrier = Arc::clone(&both_served);
    let counter = Arc::clone(&conn_counter);
    let upstream_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let idx = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let close_n = Arc::clone(&close_notify);
            let bar = Arc::clone(&barrier);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nc={idx:02}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                if idx < 2 {
                    // Wait until both concurrent requests finish so both hot sockets enter the pool,
                    // then wait for signal to close them simultaneously.
                    bar.wait().await;
                    close_n.notified().await;
                    drop(sock);
                } else {
                    // Third connection stays alive briefly for clean completion.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
        }
    });

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/hot-pool"
    method: "GET"
    backends:
      - hosts: ["http://{up_addr}"]
"#
    );
    let (base, shutdown) = start_gateway(&yaml).await;
    let addr = base.trim_start_matches("http://").to_string();

    // Issue 2 concurrent requests so 2 distinct upstream sockets are created and returned to the pool.
    let addr1 = addr.clone();
    let c1 = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(&addr1).await.unwrap();
        s.write_all(b"GET /hot-pool HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    });
    let addr2 = addr.clone();
    let c2 = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(&addr2).await.unwrap();
        s.write_all(b"GET /hot-pool HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    });

    both_served.wait().await;
    let r1 = c1.await.unwrap();
    let r2 = c2.await.unwrap();
    assert!(r1.starts_with("HTTP/1.1 200"), "req1 failed: {r1}");
    assert!(r2.starts_with("HTTP/1.1 200"), "req2 failed: {r2}");

    // Kill BOTH hot pooled sockets immediately (< 20ms idle!).
    close_first_two.notify_waiters();
    tokio::time::sleep(Duration::from_millis(5)).await;

    // 3rd request must transparently bypass dead pool sockets on retry and return 200 OK (not 502).
    let mut s3 = tokio::net::TcpStream::connect(&addr).await.unwrap();
    s3.write_all(b"GET /hot-pool HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out3 = Vec::new();
    s3.read_to_end(&mut out3).await.unwrap();
    let r3 = String::from_utf8_lossy(&out3);
    assert!(
        r3.starts_with("HTTP/1.1 200"),
        "expected transparent retry to fresh upstream socket when 2 hot pooled sockets died, got: {r3}"
    );
    let _ = shutdown.send(());
    let _ = upstream_task.await;
}

#[test]
fn compression_falls_back_uncompressed_when_headermap_full() {
    let comp = CompiledCompression::compile(&CompressionConfig {
        enabled: true,
        min_bytes: 16,
        gzip: true,
        brotli: false,
        ..Default::default()
    });

    let mut req_headers = HeaderMap::new();
    req_headers.insert(http::header::ACCEPT_ENCODING, "gzip".parse().unwrap());

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CONTENT_TYPE, "text/plain".parse().unwrap());
    // Fill resp_headers until `try_insert` reports `MaxSizeReached` (no Content-Length to remove).
    let mut idx = 0usize;
    loop {
        let name =
            http::header::HeaderName::from_bytes(format!("x-fill-{idx}").as_bytes()).unwrap();
        if resp_headers
            .try_insert(name, http::HeaderValue::from_static("1"))
            .is_err()
        {
            break;
        }
        idx += 1;
    }

    let original = Bytes::from("compressible plain text payload ".repeat(32));
    let out = comp.compress_body(&req_headers, &mut resp_headers, original.clone());
    assert_eq!(
        out, original,
        "when HeaderMap is full and Content-Encoding cannot be inserted, body must stay uncompressed"
    );
    assert!(
        !resp_headers.contains_key(http::header::CONTENT_ENCODING),
        "Content-Encoding must not be set on fallback"
    );
}
