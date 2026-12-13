mod common;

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
use common::{spawn_mock_server, start_gateway};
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
    let handles = axle::k8s::controller::spawn_kube_reconciler(client, cfg, shutdown_rx);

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
