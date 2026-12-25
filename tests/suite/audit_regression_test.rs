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
        excluded_content_types: Default::default(),
        included_content_types: Default::default(),
        default_encoding: None,
        prefer_gzip: false,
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
    let ep = m.register_endpoint_key(&"GET /ws\nline".into());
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
        excluded_content_types: Default::default(),
        included_content_types: Default::default(),
        default_encoding: None,
        prefer_gzip: false,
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
    assert!(re.is_match_within(&long, &axle::regex_engine::RegexBudget::default()));

    // Massive replacement amplification must fail closed with an error instead of OOMing.
    let amp = axle::pangolin::regex::RegexReplacer::new(r"^(.*)$", &"$1".repeat(20)).unwrap();
    assert!(amp
        .replace_all(
            &"a".repeat(20_000),
            &axle::regex_engine::RegexBudget::default()
        )
        .is_err());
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
        .insert(ResourceKey::new("tenant", "imds-svc"), svc.into());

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
        .insert(ResourceKey::new("tenant", "imds-es"), es.into());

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
        .insert(ResourceKey::new("tenant", "imds-ing"), ing.into());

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
        .insert(ResourceKey::new("tenant", "imds-v6"), svc.into());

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
        .insert(ResourceKey::new("tenant", "imds-v6-es"), es.into());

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
        .insert(ResourceKey::new("tenant", "imds-v6-ing"), ing.into());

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
    let budget = axle::regex_engine::RegexBudget::default();
    assert_eq!(
        parsed.matches_host_only("h49.example.com", &budget),
        Ok(true)
    );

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
        default_rule_syntax: Default::default(),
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
        .insert(ResourceKey::new("tenant", "v6-lo"), svc.into());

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
        .insert(ResourceKey::new("tenant", "v6-lo-es"), es.into());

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
        .insert(ResourceKey::new("tenant", "v6-lo-ing"), ing.into());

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
    assert_eq!(
        default_mtls_policy_hash_for_config(acceptor.config()),
        1,
        "explicitly configured corrupt optional mTLS CA must fail closed (REJECT_ALL_MTLS_POLICY_HASH = 1)"
    );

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
        default_rule_syntax: Default::default(),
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

#[test]
fn trusted_proxy_resolve_client_ip_canonicalizes_ipv4_mapped_v6() {
    let proxies = TrustedProxies::compile(&["10.0.0.0/8".into()]).unwrap();
    let v6_mapped_peer: IpAddr = "::ffff:10.0.0.5".parse().unwrap();

    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        "x-forwarded-for",
        HeaderValue::from_static("::ffff:203.0.113.42"),
    );
    assert_eq!(
        proxies.resolve_client_ip(v6_mapped_peer, &hdrs),
        "203.0.113.42".parse::<IpAddr>().unwrap()
    );

    let mut real_ip_hdrs = HeaderMap::new();
    real_ip_hdrs.insert("x-real-ip", HeaderValue::from_static("::ffff:198.51.100.9"));
    assert_eq!(
        proxies.resolve_client_ip(v6_mapped_peer, &real_ip_hdrs),
        "198.51.100.9".parse::<IpAddr>().unwrap()
    );

    // Untrusted IPv4-mapped peer also returns canonical IPv4.
    let untrusted: IpAddr = "::ffff:203.0.113.99".parse().unwrap();
    assert_eq!(
        proxies.resolve_client_ip(untrusted, &HeaderMap::new()),
        "203.0.113.99".parse::<IpAddr>().unwrap()
    );
}

#[tokio::test]
async fn extra_mirrors_prometheus_labels_match_between_latency_and_operational_metrics() {
    use axle::config::{BackendConfig, EndpointConfig, HostEntry, MirrorConfig, OutputEncoding};

    let mut cfg: GatewayConfig = serde_saphyr::from_str(
        r#"
version: 1
server:
  metrics_enabled: true
endpoints: []
"#,
    )
    .unwrap();
    cfg.endpoints.push(EndpointConfig {
        path: "/mirrored".into(),
        method: "GET".into(),
        output_encoding: OutputEncoding::NoOp,
        backends: vec![BackendConfig {
            hosts: vec![HostEntry::Url("http://127.0.0.1:18080".into())].into(),
            ..Default::default()
        }],
        mirror: Some(MirrorConfig {
            percentage: 100.0,
            max_body_size: Some(1024),
            backend: BackendConfig {
                hosts: vec![HostEntry::Url("http://127.0.0.1:18081".into())].into(),
                circuit_breaker: Some(axle::config::CircuitBreakerConfig {
                    max_errors: 3,
                    timeout: Duration::from_secs(10),
                    response_code: None,
                }),
                ..Default::default()
            },
        }),
        extra_mirrors: vec![MirrorConfig {
            percentage: 100.0,
            max_body_size: Some(1024),
            backend: BackendConfig {
                hosts: vec![HostEntry::Url("http://127.0.0.1:18082".into())].into(),
                circuit_breaker: Some(axle::config::CircuitBreakerConfig {
                    max_errors: 3,
                    timeout: Duration::from_secs(10),
                    response_code: None,
                }),
                ..Default::default()
            },
        }],
        ..Default::default()
    });
    let state = GatewayState::from_config(&cfg).unwrap();
    // Record 1 latency sample on primary mirror and extra_mirrors[0]
    state.config.endpoints[0]
        .mirror
        .as_ref()
        .unwrap()
        .backend
        .metrics
        .record(100);
    state.config.endpoints[0].extra_mirrors[0]
        .backend
        .metrics
        .record(200);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let srv_task = tokio::spawn(async move {
        let _ = axle::server::serve_with_listener(listener, holder, None, async move {
            let _ = rx.await;
        })
        .await;
    });

    let prom = reqwest::Client::new()
        .get(format!("http://{addr}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let _ = tx.send(());
    let _ = srv_task.await;

    assert!(
        prom.contains("axle_backend_request_duration_seconds_count{endpoint=\"GET /mirrored\",backend=\"mirror-1\"} 1"),
        "latency histogram must label extra_mirrors[0] as mirror-1:\n{prom}"
    );
    assert!(
        prom.contains(
            "axle_circuit_breaker_state{endpoint=\"GET /mirrored\",backend=\"mirror-1\"} 0"
        ),
        "operational metrics must label extra_mirrors[0] as mirror-1:\n{prom}"
    );
    assert!(
        !prom.contains("backend=\"mirror-0\""),
        "must not emit mismatched mirror-0 label:\n{prom}"
    );
}

#[tokio::test]
async fn write_timeout_fires_promptly_after_keepalive_connection_was_idle() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Upstream: `/ping` returns fast 200; `/big` streams 32 MiB to saturate TCP send buffers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        let chunk = vec![b'X'; 64 * 1024];
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let chunk = chunk.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                    if req.starts_with("GET /ping ") {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                            )
                            .await;
                    } else {
                        let total = chunk.len() * 512; // 32 MiB
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                        );
                        if s.write_all(hdr.as_bytes()).await.is_err() {
                            break;
                        }
                        for _ in 0..512 {
                            if s.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        break;
                    }
                }
            });
        }
    });

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "10s"
  idle_timeout: "15s"
  write_timeout: "250ms"
endpoints:
  - path: "/ping"
    method: GET
    output_encoding: no-op
    backends:
      - hosts: ["http://{up_addr}"]
  - path: "/big"
    method: GET
    output_encoding: no-op
    backends:
      - hosts: ["http://{up_addr}"]
"#
    );
    let (addr, shutdown) = start_gateway(&yaml).await;
    let tcp_addr = addr.strip_prefix("http://").unwrap_or(&addr);

    let mut client = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
    // 1. First request finishes quickly so the connection transitions into Phase 2 idle sleep (15s).
    client
        .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut rbuf = vec![0u8; 1024];
    let n = client.read(&mut rbuf).await.unwrap();
    assert!(
        String::from_utf8_lossy(&rbuf[..n]).starts_with("HTTP/1.1 200"),
        "expected 200 on first keep-alive request"
    );

    // Wait briefly so Phase 2 arms the long `idle_timeout` sleep.
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 2. Second request streams 32 MiB while the client refuses to read (slow reader).
    //    `begin_request` must wake Phase 2 immediately so `write_timeout` (250ms) closes the
    //    stalled connection well before `idle_timeout` (15s).
    let start = std::time::Instant::now();
    client
        .write_all(b"GET /big HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();

    // Poll with SO_RCVBUF/peek wait: once server hard-closes, wait until peer write closes or
    // drains quickly without pulling the full 32 MiB. Wait 1.2s, then verify EOF arrives far
    // before the 15s idle_timeout (and total received bytes << 32 MiB).
    tokio::time::sleep(Duration::from_millis(900)).await;
    let mut total_read = 0usize;
    let mut drain = vec![0u8; 64 * 1024];
    let closed_in_time = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match client.read(&mut drain).await {
                Ok(0) | Err(_) => break,
                Ok(k) => total_read += k,
            }
        }
    })
    .await
    .is_ok();
    let elapsed = start.elapsed();

    assert!(
        closed_in_time,
        "server did not close slow-reader connection after idle within write_timeout (elapsed={elapsed:?}, read={total_read})"
    );
    assert!(
        total_read < 32 * 1024 * 1024,
        "server should have aborted stream due to write_timeout instead of streaming full 32 MiB (read={total_read})"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "write_timeout was delayed by idle_timeout (elapsed={elapsed:?})"
    );

    let _ = shutdown.send(());
    up_task.abort();
}

#[tokio::test]
async fn sighup_mtls_required_upgrade_disables_plain_http_operational_endpoints() {
    let dir = std::env::temp_dir().join(format!("axle_mtls_ops_upgrade_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let server_ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let ca_ck = rcgen::generate_simple_self_signed(vec!["ca.local".into()]).unwrap();
    let cert_path = dir.join("srv.crt");
    let key_path = dir.join("srv.key");
    let ca_path = dir.join("ca.crt");
    std::fs::write(&cert_path, server_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, server_ck.signing_key.serialize_pem()).unwrap();
    std::fs::write(&ca_path, ca_ck.cert.pem()).unwrap();

    // Start with TLS (no required mTLS) + plain `http_listen` (with https_redirect) and no `admin_listen`.
    let initial_yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  http_listen: "127.0.0.1:0"
  health_enabled: true
  metrics_enabled: true
  https_redirect:
    enabled: true
  tls:
    cert_path: "{}"
    key_path: "{}"
endpoints:
  - path: "/ok"
    method: GET
    static_status: 418
"#,
        cert_path.display(),
        key_path.display()
    );
    let cfg = GatewayConfig::from_yaml_str(&initial_yaml).unwrap();
    let tls_acc = axle::server::build_tls_acceptor(cfg.server.tls.as_ref().unwrap()).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let tls_holder = Arc::new(ArcSwap::from_pointee(Some(tls_acc)));

    // Bind dedicated plain-HTTP listener simulating `http_listen` with `serve_ops = true`
    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let holder_srv = Arc::clone(&holder);
    let no_tls = Arc::new(ArcSwap::from_pointee(None));
    let srv_task = tokio::spawn(async move {
        let _ = axle::server::serve_with_listener_and_tls_holder(
            http_listener,
            holder_srv,
            no_tls,
            async move {
                let _ = rx.await;
            },
        )
        .await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    // Before SIGHUP mTLS upgrade: plain HTTP reaches /__health (200)
    let r1 = client
        .get(format!("http://{http_addr}/__health"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // Hot-reload upgrading to `client_auth.mode: required`
    let upgraded_yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  http_listen: "127.0.0.1:0"
  health_enabled: true
  metrics_enabled: true
  https_redirect:
    enabled: true
  tls:
    cert_path: "{}"
    key_path: "{}"
    client_auth:
      mode: required
      ca_file: "{}"
endpoints:
  - path: "/ok"
    method: GET
    static_status: 418
"#,
        cert_path.display(),
        key_path.display(),
        ca_path.display()
    );
    let upgraded_cfg = GatewayConfig::from_yaml_str(&upgraded_yaml).unwrap();
    reload_state_from_config_with_tls(&holder, Some(&tls_holder), &upgraded_cfg).unwrap();

    // After SIGHUP mTLS upgrade: plain HTTP must NOT serve /__health or /__metrics (redirects to HTTPS mTLS)
    let r2 = client
        .get(format!("http://{http_addr}/__health"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r2.status(),
        StatusCode::PERMANENT_REDIRECT,
        "plain HTTP /__health must redirect to HTTPS mTLS after SIGHUP enables required mTLS"
    );
    let r3 = client
        .get(format!("http://{http_addr}/__metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r3.status(),
        StatusCode::PERMANENT_REDIRECT,
        "plain HTTP /__metrics must redirect to HTTPS mTLS after SIGHUP enables required mTLS"
    );

    let _ = tx.send(());
    let _ = srv_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "pangolin")]
#[tokio::test]
async fn forward_auth_trust_forward_header_gates_on_trusted_proxies_and_fails_closed_on_unknown_tls(
) {
    use axle::config::ServerConfig;
    use axle::middleware::traefik_http::forward_auth::{
        CompiledForwardAuth, ForwardAuthOutcome, ForwardAuthRequest,
    };
    use axle::pangolin::traefik_types::TraefikForwardAuth;

    // 1. Unknown forwardAuth.tls field (e.g. `ca` pinning) must fail closed during compile
    let bad_fa: TraefikForwardAuth = serde_json::from_value(serde_json::json!({
        "address": "https://auth.internal/verify",
        "tls": { "ca": "/etc/ssl/custom-ca.pem" }
    }))
    .unwrap();
    let err = CompiledForwardAuth::compile(&bad_fa, &ServerConfig::default())
        .expect_err("unsupported forwardAuth.tls.ca must fail closed");
    assert!(err.contains("unsupported forwardAuth.tls"));

    // 2. Mock forwardAuth server echoing received X-Forwarded-*, X-Real-IP, Forwarded, and
    //    custom/hop-by-hop headers.
    let fa_addr = spawn_mock_server(|req| async move {
        let h = req.headers();
        let get = |k: &str| {
            h.get(k)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let summary = format!(
            "m={}|p={}|h={}|u={}|f={}|r={}|pt={}|px={}|fw={}|hop={}|ok={}",
            get("x-forwarded-method"),
            get("x-forwarded-proto"),
            get("x-forwarded-host"),
            get("x-forwarded-uri"),
            get("x-forwarded-for"),
            get("x-real-ip"),
            get("x-forwarded-port"),
            get("x-forwarded-prefix"),
            get("forwarded"),
            get("x-conn-hop"),
            get("x-allowed")
        );
        Response::builder()
            .status(StatusCode::OK)
            .header("X-Echo-Auth", summary)
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;

    let fa_cfg: TraefikForwardAuth = serde_json::from_value(serde_json::json!({
        "address": format!("{fa_addr}/check"),
        "trustForwardHeader": true,
        "authResponseHeaders": ["X-Echo-Auth"]
    }))
    .unwrap();
    let compiled = CompiledForwardAuth::compile(&fa_cfg, &ServerConfig::default()).unwrap();
    let client = axle::proxy::l7::client::build_upstream_client(&ServerConfig::default());

    let req = http::Request::builder()
        .method("DELETE")
        .uri("/admin/users?all=1")
        .header("x-forwarded-method", "GET")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "public.example.com")
        .header("x-forwarded-uri", "/public/health")
        .header("x-forwarded-for", "1.1.1.1")
        .header("x-real-ip", "1.1.1.1")
        .header("x-forwarded-port", "443")
        .header("x-forwarded-prefix", "/public")
        .header("forwarded", "for=1.1.1.1;proto=https")
        .header("connection", "x-conn-hop")
        .header("x-conn-hop", "smuggled")
        .header("x-allowed", "yes")
        .body(())
        .unwrap();
    let (parts, ()) = req.into_parts();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    // 2a. Direct UNTRUSTED peer (`is_l7_trusted = false`): ALL spoofed forwarding headers
    //     (including X-Forwarded-Port, X-Forwarded-Prefix, Forwarded, X-Real-IP) and hop-by-hop
    //     nominated headers MUST be overwritten/stripped.
    let out_untrusted = compiled
        .execute(
            ForwardAuthRequest {
                parts: &parts,
                effective_headers: &parts.headers,
                forwarded_body: None,
                client_ip: "198.51.100.7".parse().unwrap(),
                is_l7_trusted: false,
                host_str: "admin.example.com",
                effective_scheme: "http",
            },
            &client,
            deadline,
        )
        .await;
    let ForwardAuthOutcome::Allow(m_untrusted) = out_untrusted else {
        panic!("expected Allow");
    };
    let seen_untrusted = m_untrusted
        .set_request_headers
        .iter()
        .find(|(k, _)| k.as_str() == "x-echo-auth")
        .unwrap()
        .1
        .to_str()
        .unwrap();
    assert_eq!(
        seen_untrusted,
        "m=DELETE|p=http|h=admin.example.com|u=/admin/users?all=1|f=198.51.100.7|r=|pt=|px=|fw=|hop=|ok=yes"
    );

    // 2b. TRUSTED proxy peer (`is_l7_trusted = true`): preserves X-Forwarded-Proto/Host/For/Real-IP/
    //     Port/Prefix/Forwarded, still derives X-Forwarded-Method & X-Forwarded-Uri from actual request.
    let out_trusted = compiled
        .execute(
            ForwardAuthRequest {
                parts: &parts,
                effective_headers: &parts.headers,
                forwarded_body: None,
                client_ip: "1.1.1.1".parse().unwrap(),
                is_l7_trusted: true,
                host_str: "admin.example.com",
                effective_scheme: "http",
            },
            &client,
            deadline,
        )
        .await;
    let ForwardAuthOutcome::Allow(m_trusted) = out_trusted else {
        panic!("expected Allow");
    };
    let seen_trusted = m_trusted
        .set_request_headers
        .iter()
        .find(|(k, _)| k.as_str() == "x-echo-auth")
        .unwrap()
        .1
        .to_str()
        .unwrap();
    assert_eq!(
        seen_trusted,
        "m=DELETE|p=https|h=public.example.com|u=/admin/users?all=1|f=1.1.1.1|r=1.1.1.1|pt=443|px=/public|fw=for=1.1.1.1;proto=https|hop=|ok=yes"
    );

    // 2c. Explicit `authRequestHeaders` allowlist MUST NOT bypass untrusted forwarding-header or
    //     Connection-nominated hop-by-hop filtering.
    let fa_allowlist_cfg: TraefikForwardAuth = serde_json::from_value(serde_json::json!({
        "address": format!("{fa_addr}/check"),
        "trustForwardHeader": true,
        "authRequestHeaders": [
            "X-Real-IP",
            "Forwarded",
            "X-Forwarded-Port",
            "X-Forwarded-Prefix",
            "Connection",
            "X-Conn-Hop",
            "X-Allowed"
        ],
        "authResponseHeaders": ["X-Echo-Auth"]
    }))
    .unwrap();
    let compiled_allowlist =
        CompiledForwardAuth::compile(&fa_allowlist_cfg, &ServerConfig::default()).unwrap();
    let out_allowlist_untrusted = compiled_allowlist
        .execute(
            ForwardAuthRequest {
                parts: &parts,
                effective_headers: &parts.headers,
                forwarded_body: None,
                client_ip: "198.51.100.7".parse().unwrap(),
                is_l7_trusted: false,
                host_str: "admin.example.com",
                effective_scheme: "http",
            },
            &client,
            deadline,
        )
        .await;
    let ForwardAuthOutcome::Allow(m_allow) = out_allowlist_untrusted else {
        panic!("expected Allow");
    };
    let seen_allow = m_allow
        .set_request_headers
        .iter()
        .find(|(k, _)| k.as_str() == "x-echo-auth")
        .unwrap()
        .1
        .to_str()
        .unwrap();
    assert_eq!(
        seen_allow,
        "m=DELETE|p=http|h=admin.example.com|u=/admin/users?all=1|f=198.51.100.7|r=|pt=|px=|fw=|hop=|ok=yes"
    );
}

#[tokio::test]
async fn stale_keepalive_tls_session_gets_421_on_operational_endpoints_after_mtls_upgrade() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let dir = std::env::temp_dir().join(format!("axle_tls_keepalive_ops_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let server_ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let ca_ck = rcgen::generate_simple_self_signed(vec!["ca.local".into()]).unwrap();
    let cert_path = dir.join("srv.crt");
    let key_path = dir.join("srv.key");
    let ca_path = dir.join("ca.crt");
    std::fs::write(&cert_path, server_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, server_ck.signing_key.serialize_pem()).unwrap();
    std::fs::write(&ca_path, ca_ck.cert.pem()).unwrap();

    let initial_yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  health_enabled: true
  metrics_enabled: true
  tls:
    cert_path: "{}"
    key_path: "{}"
endpoints:
  - path: "/ok"
    method: GET
    static_status: 418
"#,
        cert_path.display(),
        key_path.display()
    );
    let cfg = GatewayConfig::from_yaml_str(&initial_yaml).unwrap();
    let tls_acc = axle::server::build_tls_acceptor(cfg.server.tls.as_ref().unwrap()).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let tls_holder = Arc::new(ArcSwap::from_pointee(Some(tls_acc)));

    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let holder_srv = Arc::clone(&holder);
    let tls_srv = Arc::clone(&tls_holder);
    let srv_task = tokio::spawn(async move {
        let _ = axle::server::serve_with_listener_and_tls_holder(
            tls_listener,
            holder_srv,
            tls_srv,
            async move {
                let _ = rx.await;
            },
        )
        .await;
    });

    // Establish a single raw HTTP/1.1 keep-alive TLS connection before SIGHUP enables mTLS.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_ck.cert.der().clone()).unwrap();
    let mut client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls_stream = connector.connect(server_name, tcp).await.unwrap();

    async fn send_h1_get(
        stream: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        path: &str,
    ) -> String {
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut expected_total: Option<usize> = None;
        loop {
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
                .await
                .expect("timed out reading HTTP/1.1 response")
                .unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if expected_total.is_none() {
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = String::from_utf8_lossy(&buf[..hdr_end]);
                    let cl = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(hdr_end + 4 + cl);
                }
            }
            if let Some(total) = expected_total {
                if buf.len() >= total {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    // 1. Before SIGHUP mTLS upgrade: /__health returns 200 OK over the keep-alive TLS connection.
    let resp_before = send_h1_get(&mut tls_stream, "/__health").await;
    assert!(
        resp_before.starts_with("HTTP/1.1 200 "),
        "expected 200 OK before mTLS upgrade, got: {resp_before:?}"
    );

    // 2. SIGHUP reloads TLS config to enable `client_auth.mode: required`.
    let upgraded_yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  health_enabled: true
  metrics_enabled: true
  tls:
    cert_path: "{}"
    key_path: "{}"
    client_auth:
      mode: required
      ca_file: "{}"
endpoints:
  - path: "/ok"
    method: GET
    static_status: 418
"#,
        cert_path.display(),
        key_path.display(),
        ca_path.display()
    );
    let upgraded_cfg = GatewayConfig::from_yaml_str(&upgraded_yaml).unwrap();
    reload_state_from_config_with_tls(&holder, Some(&tls_holder), &upgraded_cfg).unwrap();

    // 3. Reusing the SAME stale pre-SIGHUP TLS connection for /__metrics MUST return 421
    //    Misdirected Request (not 200 OK), forcing the client to reconnect & present a client cert.
    let resp_metrics = send_h1_get(&mut tls_stream, "/__metrics").await;
    assert!(
        resp_metrics.starts_with("HTTP/1.1 421 "),
        "stale pre-SIGHUP TLS keep-alive /__metrics must return 421 Misdirected Request, got: {resp_metrics:?}"
    );

    let _ = tx.send(());
    let _ = srv_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "pangolin")]
#[tokio::test]
async fn pangolin_per_host_tls_policy_and_sni_mismatch_return_421_on_operational_endpoints() {
    use axle::tls::{
        build_tls_acceptor_with_resolver_and_options, PemCertEntry, PerHostTlsConfig,
        PerHostTlsEntry, SniCertResolver, TlsServerOptions,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let server_ck = rcgen::generate_simple_self_signed(vec![
        "public.example.com".into(),
        "mtls.example.com".into(),
    ])
    .unwrap();
    let ca_ck = rcgen::generate_simple_self_signed(vec!["ca.example.com".into()]).unwrap();
    let resolver = Arc::new(
        SniCertResolver::from_pem_entries(&[PemCertEntry {
            hosts: vec![],
            default: true,
            cert_pem: server_ck.cert.pem().into_bytes(),
            key_pem: server_ck.signing_key.serialize_pem().into_bytes(),
        }])
        .unwrap(),
    );

    let initial_acc = build_tls_acceptor_with_resolver_and_options(
        Arc::clone(&resolver),
        None,
        &TlsServerOptions::default(),
    )
    .unwrap();

    let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:0"
  health_enabled: true
  metrics_enabled: true
endpoints:
  - path: "/ok"
    method: GET
    static_status: 418
"#;
    let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
    let per_host_holder = Arc::new(ArcSwap::from_pointee(None::<Arc<PerHostTlsConfig>>));
    let mut state = GatewayState::from_config(&cfg).unwrap();
    state.per_host_tls = Some(axle::proxy::l7::HostTlsTable::Shared(Arc::clone(
        &per_host_holder,
    )));

    let holder = Arc::new(ArcSwap::from_pointee(state));
    let tls_holder = Arc::new(ArcSwap::from_pointee(Some(initial_acc)));

    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let holder_srv = Arc::clone(&holder);
    let tls_srv = Arc::clone(&tls_holder);
    let srv_task = tokio::spawn(async move {
        let _ = axle::server::serve_with_listener_and_tls_holder(
            tls_listener,
            holder_srv,
            tls_srv,
            async move {
                let _ = rx.await;
            },
        )
        .await;
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_ck.cert.der().clone()).unwrap();
    let mut client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

    async fn send_h1_get_host(
        stream: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        host: &str,
        path: &str,
    ) -> String {
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut expected_total: Option<usize> = None;
        loop {
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
                .await
                .expect("timed out reading HTTP/1.1 response")
                .unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if expected_total.is_none() {
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = String::from_utf8_lossy(&buf[..hdr_end]);
                    let cl = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(hdr_end + 4 + cl);
                }
            }
            if let Some(total) = expected_total {
                if buf.len() >= total {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    // 1. Domain-fronting test: install a per-host mTLS policy for `mtls.example.com` while
    //    keeping default options permissive (`default_policy_hash == 0`).
    let ph_mtls = Arc::new(PerHostTlsConfig::build_with_per_host_options(
        Arc::clone(&resolver),
        &[PerHostTlsEntry {
            host: "mtls.example.com".into(),
            options: Arc::new(TlsServerOptions {
                default_client_auth: Some((vec![ca_ck.cert.pem()], true)),
                ..Default::default()
            }),
        }],
        &TlsServerOptions::default(),
    ));
    per_host_holder.store(Arc::new(Some(ph_mtls)));

    let tcp1 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    let sni_pub = rustls::pki_types::ServerName::try_from("public.example.com").unwrap();
    let mut s1 = connector.connect(sni_pub.clone(), tcp1).await.unwrap();
    let r_ok = send_h1_get_host(&mut s1, "public.example.com", "/__health").await;
    assert!(
        r_ok.starts_with("HTTP/1.1 200 "),
        "matching public SNI/Host /__health should return 200, got: {r_ok:?}"
    );
    // Domain-fronting `Host: mtls.example.com` on a non-mTLS SNI connection must return 421.
    let r_front = send_h1_get_host(&mut s1, "mtls.example.com", "/__metrics").await;
    assert!(
        r_front.starts_with("HTTP/1.1 421 "),
        "SNI/Host domain-fronting /__metrics must return 421, got: {r_front:?}"
    );

    // 2. Stale keep-alive test + accept-window policy-hash consistency test:
    //    Reset per_host_tls to None, open a stale pre-upgrade connection, then upgrade `tls_holder`
    //    FIRST (simulating AcmeManager::rebuild_tls_acceptor before on_tls_updated), open a fresh
    //    compliant connection during the window, and finally publish `per_host_tls` with min_tls13.
    per_host_holder.store(Arc::new(None));
    let tcp_stale = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    let mut s_stale = connector.connect(sni_pub.clone(), tcp_stale).await.unwrap();
    let r_stale_before = send_h1_get_host(&mut s_stale, "public.example.com", "/__health").await;
    assert!(r_stale_before.starts_with("HTTP/1.1 200 "));

    let v13_opts = TlsServerOptions {
        min_tls13: true,
        ..Default::default()
    };
    let upgraded_acc =
        build_tls_acceptor_with_resolver_and_options(Arc::clone(&resolver), None, &v13_opts)
            .unwrap();
    tls_holder.store(Arc::new(Some(upgraded_acc)));

    // Fresh TLS 1.3 connection accepted BEFORE `per_host_tls` is updated must stamp the new
    // `default_mtls_policy_hash_for_config(tls.config())`, NOT hardcoded 0.
    let tcp_fresh = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    let mut s_fresh = connector.connect(sni_pub, tcp_fresh).await.unwrap();
    let r_fresh_before = send_h1_get_host(&mut s_fresh, "public.example.com", "/__health").await;
    assert!(r_fresh_before.starts_with("HTTP/1.1 200 "));

    let ph_v13 = Arc::new(PerHostTlsConfig::build_with_per_host_options(
        resolver,
        &[],
        &v13_opts,
    ));
    per_host_holder.store(Arc::new(Some(ph_v13)));

    // Stale pre-upgrade connection must now receive 421 on /__metrics!
    let r_stale_after = send_h1_get_host(&mut s_stale, "public.example.com", "/__metrics").await;
    assert!(
        r_stale_after.starts_with("HTTP/1.1 421 "),
        "stale pre-upgrade TLS keep-alive /__metrics must return 421 after per_host_tls rotates, got: {r_stale_after:?}"
    );
    // Fresh compliant TLS 1.3 connection accepted during the reload window must still get 200!
    let r_fresh_after = send_h1_get_host(&mut s_fresh, "public.example.com", "/__health").await;
    assert!(
        r_fresh_after.starts_with("HTTP/1.1 200 "),
        "fresh compliant TLS 1.3 connection accepted during reload window must NOT get false 421, got: {r_fresh_after:?}"
    );

    let _ = tx.send(());
    let _ = srv_task.await;
}

#[tokio::test]
async fn static_files_http_byte_range_buffered_precompressed_and_streamed_end_to_end() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write as _;

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "axle-range-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir_all(&dir.0).unwrap();

    // 1. Small buffered file (26 bytes) + precompressed .gz sidecar
    let alphabet = b"abcdefghijklmnopqrstuvwxyz";
    std::fs::write(dir.0.join("alpha.txt"), alphabet).unwrap();
    let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
    gz_enc.write_all(alphabet).unwrap();
    let gz_bytes = gz_enc.finish().unwrap();
    std::fs::write(dir.0.join("alpha.txt.gz"), &gz_bytes).unwrap();

    // 2. Empty file (0 bytes)
    std::fs::write(dir.0.join("empty.txt"), b"").unwrap();

    // 3. Large streamed file (> 4 MiB = 4,194,304 bytes -> 4,200,000 bytes)
    let large_len = 4 * 1024 * 1024 + 5696;
    let mut large_buf = vec![b'A'; large_len];
    let marker_offset = 4 * 1024 * 1024;
    large_buf[marker_offset..marker_offset + 16].copy_from_slice(b"STREAM_RANGE_OK!");
    std::fs::write(dir.0.join("large.bin"), &large_buf).unwrap();

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  compression:
    enabled: true
    min_bytes: 1
    gzip: true
endpoints:
  - path: "/files"
    path_type: "prefix"
    method: "ANY"
    static_files:
      root: "{}"
      precompressed: true
      max_memory_cache_bytes: 1048576
"#,
        dir.0.display()
    );
    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::builder().no_gzip().build().unwrap();

    // Full GET returns 200 + Accept-Ranges: bytes + strong ETag + Last-Modified
    let full = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(full.status(), 200);
    assert_eq!(full.headers().get("accept-ranges").unwrap(), "bytes");
    let strong_etag = full
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(strong_etag.starts_with('"'));
    let last_mod = full
        .headers()
        .get("last-modified")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(full.bytes().await.unwrap().as_ref(), alphabet);

    // Warm sync hot-hit partial ranges (closed, open-ended, suffix, clamped end)
    let r_closed = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=0-4")
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_closed.status(), 206);
    assert_eq!(r_closed.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(
        r_closed.headers().get("content-range").unwrap(),
        "bytes 0-4/26"
    );
    assert_eq!(r_closed.headers().get("content-length").unwrap(), "5");
    assert!(
        r_closed.headers().get("content-encoding").is_none(),
        "206 Partial Content must bypass precompressed sidecar and compression"
    );
    assert_eq!(
        r_closed.headers().get("etag").unwrap(),
        strong_etag.as_str()
    );
    assert_eq!(r_closed.bytes().await.unwrap().as_ref(), b"abcde");

    let r_open = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=20-")
        .send()
        .await
        .unwrap();
    assert_eq!(r_open.status(), 206);
    assert_eq!(
        r_open.headers().get("content-range").unwrap(),
        "bytes 20-25/26"
    );
    assert_eq!(r_open.bytes().await.unwrap().as_ref(), b"uvwxyz");

    let r_suffix = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=-5")
        .send()
        .await
        .unwrap();
    assert_eq!(r_suffix.status(), 206);
    assert_eq!(
        r_suffix.headers().get("content-range").unwrap(),
        "bytes 21-25/26"
    );
    assert_eq!(r_suffix.bytes().await.unwrap().as_ref(), b"vwxyz");

    let r_clamp = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=22-999")
        .send()
        .await
        .unwrap();
    assert_eq!(r_clamp.status(), 206);
    assert_eq!(
        r_clamp.headers().get("content-range").unwrap(),
        "bytes 22-25/26"
    );
    assert_eq!(r_clamp.bytes().await.unwrap().as_ref(), b"wxyz");

    // Out-of-bounds & empty file -> 416 Range Not Satisfiable with Content-Range: bytes */total,
    // Cache-Control: no-store, and NO file ETag (preventing CDN cache poisoning).
    let r_oob = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=100-200")
        .send()
        .await
        .unwrap();
    assert_eq!(r_oob.status(), 416);
    assert_eq!(r_oob.headers().get("content-range").unwrap(), "bytes */26");
    assert_eq!(r_oob.headers().get("accept-ranges").unwrap(), "bytes");
    assert_eq!(r_oob.headers().get("cache-control").unwrap(), "no-store");
    assert!(
        r_oob.headers().get("etag").is_none(),
        "416 error response must not attach the target file's ETag"
    );

    // Compressed 200 OK response omits Accept-Ranges so clients never range-slice compressed lengths
    let r_gz = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_gz.status(), 200);
    assert_eq!(r_gz.headers().get("content-encoding").unwrap(), "gzip");
    assert!(
        r_gz.headers().get("accept-ranges").is_none(),
        "compressed 200 response must not advertise Accept-Ranges: bytes"
    );

    // RFC 9110 §13.2.2 precedence: If-None-Match (304) takes precedence over Range (206 & 416)
    let r_304_over_206 = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("if-none-match", &strong_etag)
        .header("range", "bytes=0-4")
        .send()
        .await
        .unwrap();
    assert_eq!(r_304_over_206.status(), 304);

    let r_304_over_416 = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("if-none-match", &strong_etag)
        .header("range", "bytes=999-1000")
        .send()
        .await
        .unwrap();
    assert_eq!(r_304_over_416.status(), 304);

    let r_empty = client
        .get(format!("{gw_url}/files/empty.txt"))
        .header("range", "bytes=0-0")
        .send()
        .await
        .unwrap();
    assert_eq!(r_empty.status(), 416);
    assert_eq!(r_empty.headers().get("content-range").unwrap(), "bytes */0");

    // Multi-range -> ignored, returns full 200 OK
    let r_multi = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=0-4, 10-14")
        .send()
        .await
        .unwrap();
    assert_eq!(r_multi.status(), 200);
    assert_eq!(r_multi.bytes().await.unwrap().as_ref(), alphabet);

    // HEAD with Range -> RFC 9110 §14.2 ignores Range on HEAD -> 200 with full Content-Length
    let r_head = client
        .head(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=0-4")
        .send()
        .await
        .unwrap();
    assert_eq!(r_head.status(), 200);
    assert_eq!(r_head.headers().get("content-length").unwrap(), "26");
    assert_eq!(r_head.headers().get("accept-ranges").unwrap(), "bytes");

    // If-Range: strong ETag matches (206), weak ETag fails (200), exact Last-Modified matches (206), stale date fails (200)
    let r_ir_strong = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=0-3")
        .header("if-range", &strong_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ir_strong.status(), 206);
    assert_eq!(r_ir_strong.bytes().await.unwrap().as_ref(), b"abcd");

    let r_ir_weak = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=0-3")
        .header("if-range", format!("W/{strong_etag}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ir_weak.status(), 200);
    assert_eq!(r_ir_weak.bytes().await.unwrap().as_ref(), alphabet);

    let r_ir_date = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=0-3")
        .header("if-range", &last_mod)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ir_date.status(), 206);
    assert_eq!(r_ir_date.bytes().await.unwrap().as_ref(), b"abcd");

    let r_ir_stale = client
        .get(format!("{gw_url}/files/alpha.txt"))
        .header("range", "bytes=0-3")
        .header("if-range", "Sun, 06 Nov 1994 08:49:37 GMT")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ir_stale.status(), 200);
    assert_eq!(r_ir_stale.bytes().await.unwrap().as_ref(), alphabet);

    // Large streamed (> 4 MiB) file seek & 206 + 416
    let r_stream = client
        .get(format!("{gw_url}/files/large.bin"))
        .header(
            "range",
            format!("bytes={}-{}", marker_offset, marker_offset + 15),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r_stream.status(), 206);
    assert_eq!(
        r_stream.headers().get("content-range").unwrap(),
        format!(
            "bytes {}-{}/{}",
            marker_offset,
            marker_offset + 15,
            large_len
        )
        .as_str()
    );
    assert_eq!(r_stream.headers().get("content-length").unwrap(), "16");
    assert_eq!(
        r_stream.bytes().await.unwrap().as_ref(),
        b"STREAM_RANGE_OK!"
    );

    let r_stream_oob = client
        .get(format!("{gw_url}/files/large.bin"))
        .header("range", format!("bytes={large_len}-"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_stream_oob.status(), 416);
    assert_eq!(
        r_stream_oob.headers().get("content-range").unwrap(),
        format!("bytes */{large_len}").as_str()
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn rfc9111_response_cache_max_age_clamping_age_header_and_authorization_isolation() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_up = Arc::clone(&hits);

    let upstream_url = spawn_mock_server(move |req| {
        let hits = Arc::clone(&hits_up);
        let path = req.uri().path().to_string();
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            let body = serde_json::json!({ "hit": n, "path": path }).to_string();
            let mut b = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json");
            match path.as_str() {
                "/short-max-age" => {
                    b = b.header("Cache-Control", "max-age=1");
                }
                "/s-maxage-wins" => {
                    b = b.header("Cache-Control", "max-age=60, s-maxage=1");
                }
                "/with-age" => {
                    b = b.header("Cache-Control", "max-age=30").header("Age", "5");
                }
                "/plain-auth" => {
                    // No `public` / `s-maxage` / `must-revalidate`: must NOT be cached for Authorization requests
                    b = b.header("Cache-Control", "max-age=30");
                }
                "/public-auth" => {
                    b = b.header("Cache-Control", "public, max-age=30");
                }
                "/must-reval" => {
                    b = b.header("Cache-Control", "max-age=1, must-revalidate");
                }
                _ => {}
            }
            b.body(Full::new(Bytes::from(body))).unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/short-max-age"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream_url}"]
  - path: "/s-maxage-wins"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream_url}"]
  - path: "/with-age"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream_url}"]
  - path: "/plain-auth"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    set_response_headers:
      Cache-Control: "public, max-age=30"
    backends:
      - hosts: ["{upstream_url}"]
  - path: "/public-auth"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream_url}"]
  - path: "/must-reval"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    cache_stale_while_revalidate: "30s"
    backends:
      - hosts: ["{upstream_url}"]
"#
    );
    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. max-age=1 clamps 30s endpoint cache_ttl to 1s and emits Age on HIT
    let r1 = client
        .get(format!("{gw_url}/short-max-age"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.headers().get("x-axle-cache").unwrap(), "MISS");
    let r2 = client
        .get(format!("{gw_url}/short-max-age"))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.headers().get("x-axle-cache").unwrap(), "HIT");
    assert!(
        r2.headers().get("age").is_some(),
        "cached HIT must emit RFC 9111 Age header"
    );

    // 2. s-maxage=1 overrides max-age=60 for shared cache
    let s1 = client
        .get(format!("{gw_url}/s-maxage-wins"))
        .send()
        .await
        .unwrap();
    assert_eq!(s1.headers().get("x-axle-cache").unwrap(), "MISS");
    let s2 = client
        .get(format!("{gw_url}/s-maxage-wins"))
        .send()
        .await
        .unwrap();
    assert_eq!(s2.headers().get("x-axle-cache").unwrap(), "HIT");

    // 3. Upstream Age: 5 is preserved and incremented on HIT; must-revalidate disables SWR
    let a1 = client
        .get(format!("{gw_url}/with-age"))
        .send()
        .await
        .unwrap();
    assert_eq!(a1.headers().get("x-axle-cache").unwrap(), "MISS");
    let mr1 = client
        .get(format!("{gw_url}/must-reval"))
        .send()
        .await
        .unwrap();
    assert_eq!(mr1.headers().get("x-axle-cache").unwrap(), "MISS");

    tokio::time::sleep(Duration::from_millis(1150)).await;

    // After 1.15s `must-revalidate` must NOT serve STALE even with 30s SWR configured -> MISS!
    let mr2 = client
        .get(format!("{gw_url}/must-reval"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        mr2.headers().get("x-axle-cache").unwrap(),
        "MISS",
        "Cache-Control: must-revalidate must disable stale-while-revalidate"
    );

    let a2 = client
        .get(format!("{gw_url}/with-age"))
        .send()
        .await
        .unwrap();
    assert_eq!(a2.headers().get("x-axle-cache").unwrap(), "HIT");
    let age_val: u64 = a2
        .headers()
        .get("age")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        age_val >= 6,
        "Age header must preserve upstream Age (5) + resident time (>=1s), got {age_val}"
    );

    // After 1.15s both max-age=1 and s-maxage=1 entries must have expired -> MISS
    let r3 = client
        .get(format!("{gw_url}/short-max-age"))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.headers().get("x-axle-cache").unwrap(), "MISS");
    let s3 = client
        .get(format!("{gw_url}/s-maxage-wins"))
        .send()
        .await
        .unwrap();
    assert_eq!(s3.headers().get("x-axle-cache").unwrap(), "MISS");

    // 4. RFC 9111 §3.5 Authorization isolation:
    //    Populate unauthenticated cache first, then request with Authorization -> must BYPASS
    let p_unauth = client
        .get(format!("{gw_url}/plain-auth"))
        .send()
        .await
        .unwrap();
    assert_eq!(p_unauth.headers().get("x-axle-cache").unwrap(), "MISS");
    let p_auth1 = client
        .get(format!("{gw_url}/plain-auth"))
        .header("Authorization", "Bearer user-alice")
        .send()
        .await
        .unwrap();
    assert_eq!(
        p_auth1.headers().get("x-axle-cache").unwrap(),
        "BYPASS",
        "Authorization request must bypass non-public shared cache entry"
    );
    let p_auth2 = client
        .get(format!("{gw_url}/plain-auth"))
        .header("Authorization", "Bearer user-bob")
        .send()
        .await
        .unwrap();
    assert_eq!(p_auth2.headers().get("x-axle-cache").unwrap(), "BYPASS");

    // 5. Response with `Cache-Control: public` explicitly authorizes shared caching with Authorization
    let pub1 = client
        .get(format!("{gw_url}/public-auth"))
        .header("Authorization", "Bearer user-alice")
        .send()
        .await
        .unwrap();
    assert_eq!(pub1.headers().get("x-axle-cache").unwrap(), "MISS");
    let pub2 = client
        .get(format!("{gw_url}/public-auth"))
        .header("Authorization", "Bearer user-bob")
        .send()
        .await
        .unwrap();
    assert_eq!(pub2.headers().get("x-axle-cache").unwrap(), "HIT");
    assert!(pub2.headers().get("age").is_some());

    let _ = shutdown.send(());
}

#[tokio::test]
async fn noop_small_body_retry_and_open_circuit_breaker_immediate_failover() {
    use http_body_util::BodyExt as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Flaky PUT upstream: fails attempt #1 with 503, echoes body on attempt #2
    let put_attempts = Arc::new(AtomicUsize::new(0));
    let put_attempts_up = Arc::clone(&put_attempts);
    let retry_up = spawn_mock_server(move |req| {
        let attempts = Arc::clone(&put_attempts_up);
        async move {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                return Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(Full::new(Bytes::from_static(b"temporary failure")))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(body))
                .unwrap()
        }
    })
    .await;

    // 2. Failover primary (controllable health) + fallback upstream
    let primary_fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let primary_hits = Arc::new(AtomicUsize::new(0));
    let p_fail_up = Arc::clone(&primary_fail);
    let p_hits_up = Arc::clone(&primary_hits);
    let primary_up = spawn_mock_server(move |_req| {
        let fail = Arc::clone(&p_fail_up);
        let hits = Arc::clone(&p_hits_up);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            if fail.load(Ordering::SeqCst) {
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(Full::new(Bytes::from_static(b"primary-down")))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"primary-recovered")))
                    .unwrap()
            }
        }
    })
    .await;

    let fallback_up = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"fallback-ok")))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - path: "/put-retry"
    method: "PUT"
    output_encoding: "no-op"
    backends:
      - hosts: ["{retry_up}"]
        retries: 2
        retry_backoff: "10ms"
  - path: "/cb-failover"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{primary_up}"]
        circuit_breaker:
          max_errors: 1
          timeout: "400ms"
"#
    );
    let mut cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    cfg.endpoints[1]
        .fallback_backends
        .push(axle::config::BackendConfig {
            hosts: vec![axle::config::HostEntry::Url(fallback_up)].into(),
            ..Default::default()
        });
    let (gw_url, _holder, shutdown) = crate::common::start_gateway_from_config(&cfg).await;
    let client = reqwest::Client::new();

    // Part A: small no-op PUT body (<= 64 KiB) is pre-buffered and retried cleanly
    let payload = r#"{"key":"small-body-retry","seq":42}"#;
    let r_put = client
        .put(format!("{gw_url}/put-retry"))
        .header("content-type", "application/json")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r_put.status(), 200);
    assert_eq!(r_put.text().await.unwrap(), payload);
    assert_eq!(put_attempts.load(Ordering::SeqCst), 2);

    // Part B1: 1st request hits primary -> 503 trips CB -> fails over to fallback
    let f1 = client
        .get(format!("{gw_url}/cb-failover"))
        .send()
        .await
        .unwrap();
    assert_eq!(f1.status(), 200);
    assert_eq!(f1.text().await.unwrap(), "fallback-ok");
    assert_eq!(primary_hits.load(Ordering::SeqCst), 1);

    // Part B2: 2nd request while primary CB is open skips primary immediately -> fallback!
    let f2 = client
        .get(format!("{gw_url}/cb-failover"))
        .send()
        .await
        .unwrap();
    assert_eq!(f2.status(), 200);
    assert_eq!(f2.text().await.unwrap(), "fallback-ok");
    assert_eq!(
        primary_hits.load(Ordering::SeqCst),
        1,
        "open-CB pre-check must skip primary immediately without hitting it again"
    );

    // Metrics must reflect the circuit_open_rejections increment from pre-check skip
    let metrics_txt = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_txt.contains("axle_circuit_open_total 1"),
        "expected axle_circuit_open_total 1 in metrics, got:\n{metrics_txt}"
    );

    // Part B3: Wait past CB timeout (400ms) and recover primary -> half-open probe succeeds!
    primary_fail.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(480)).await;
    let f3 = client
        .get(format!("{gw_url}/cb-failover"))
        .send()
        .await
        .unwrap();
    assert_eq!(f3.status(), 200);
    assert_eq!(f3.text().await.unwrap(), "primary-recovered");
    assert_eq!(primary_hits.load(Ordering::SeqCst), 2);

    let _ = shutdown.send(());
}

#[test]
fn l4_limits_config_validation() {
    let valid = r#"
version: 1
server:
  listen: "127.0.0.1:0"
l4:
  max_tcp_connections: 2048
  max_udp_sessions: 512
  max_udp_sessions_per_port: 256
  tcp_drain_timeout: "10s"
  tcp:
    - listen: "127.0.0.1:15432"
      backends: ["127.0.0.1:5432"]
"#;
    assert!(GatewayConfig::from_yaml_str(valid).is_ok());

    for (field, val) in [
        ("max_tcp_connections", "0"),
        ("max_udp_sessions", "0"),
        ("max_udp_sessions_per_port", "0"),
        ("tcp_drain_timeout", "\"301s\""),
    ] {
        let bad = format!(
            "version: 1\nserver:\n  listen: \"127.0.0.1:0\"\nl4:\n  {field}: {val}\nendpoints: []\n"
        );
        assert!(
            GatewayConfig::from_yaml_str(&bad).is_err(),
            "l4.{field} = {val} must be rejected by config validation"
        );
    }
}

#[test]
fn checked_in_axle_yaml_and_k8s_configmap_are_valid() {
    use std::path::Path;

    let env_fn = |k: &str| match k {
        "JWT_SECRET" => Some("0123456789abcdef0123456789abcdef".to_string()),
        "INTERNAL_API_KEY" => Some("test-internal-api-key".to_string()),
        _ => None,
    };

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. Validate checked-in root `axle.yaml`
    let root_yaml =
        std::fs::read_to_string(manifest_dir.join("axle.yaml")).expect("read checked-in axle.yaml");
    let root_cfg = GatewayConfig::from_yaml_str_with_env(&root_yaml, &env_fn)
        .expect("checked-in axle.yaml must parse and validate");
    GatewayState::from_config_for_check(&root_cfg)
        .expect("checked-in axle.yaml must compile cleanly");

    // 2. Validate embedded `axle.yaml` inside `deploy/k8s/configmap.yaml`
    let cm_raw = std::fs::read_to_string(manifest_dir.join("deploy/k8s/configmap.yaml"))
        .expect("read deploy/k8s/configmap.yaml");
    let mut lines = cm_raw.lines();
    let found_key = lines.any(|l| l.trim() == "axle.yaml: |");
    assert!(found_key, "configmap.yaml must contain `axle.yaml: |`");
    let embedded: String = lines
        .map(|l| l.strip_prefix("    ").unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let cm_cfg = GatewayConfig::from_yaml_str_with_env(&embedded, &env_fn)
        .expect("embedded deploy/k8s/configmap.yaml axle.yaml must parse and validate");
    GatewayState::from_config_for_check(&cm_cfg)
        .expect("embedded deploy/k8s/configmap.yaml axle.yaml must compile cleanly");
}

#[tokio::test]
async fn response_cache_byte_ranges_and_compression_accept_ranges_hardening() {
    use http::header::{
        ACCEPT_ENCODING, ACCEPT_RANGES, AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING,
        CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, DATE, ETAG, IF_RANGE, LAST_MODIFIED, RANGE,
        VARY,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let payload = Bytes::from("0123456789".repeat(10)); // 100 compressible bytes
    let lm_date = "Wed, 21 Oct 2015 07:28:00 GMT";
    let strong_resp_date = "Wed, 21 Oct 2015 07:28:01 GMT";
    let stale_date = "Wed, 21 Oct 2015 07:27:59 GMT";

    let blob_hits = Arc::new(AtomicUsize::new(0));
    let no_range_hits = Arc::new(AtomicUsize::new(0));
    let fwd_range_hits = Arc::new(AtomicUsize::new(0));
    let raw_206_hits = Arc::new(AtomicUsize::new(0));
    let coalesce_hits = Arc::new(AtomicUsize::new(0));
    let agg_206_hits = Arc::new(AtomicUsize::new(0));

    let blob_hits_up = Arc::clone(&blob_hits);
    let no_range_hits_up = Arc::clone(&no_range_hits);
    let fwd_range_hits_up = Arc::clone(&fwd_range_hits);
    let raw_206_hits_up = Arc::clone(&raw_206_hits);
    let coalesce_hits_up = Arc::clone(&coalesce_hits);
    let agg_206_hits_up = Arc::clone(&agg_206_hits);
    let payload_up = payload.clone();

    let upstream = spawn_mock_server(move |req| {
        let blob_hits = Arc::clone(&blob_hits_up);
        let no_range_hits = Arc::clone(&no_range_hits_up);
        let fwd_range_hits = Arc::clone(&fwd_range_hits_up);
        let raw_206_hits = Arc::clone(&raw_206_hits_up);
        let coalesce_hits = Arc::clone(&coalesce_hits_up);
        let agg_206_hits = Arc::clone(&agg_206_hits_up);
        let payload = payload_up.clone();
        async move {
            match req.uri().path() {
                "/blob" => {
                    blob_hits.fetch_add(1, Ordering::SeqCst);
                    assert!(
                        !req.headers().contains_key(RANGE),
                        "/blob must not forward Range when input_headers does not allow Range"
                    );
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/plain")
                        .header(ETAG, "\"blob-v1\"")
                        .header(LAST_MODIFIED, lm_date)
                        .header(DATE, strong_resp_date)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .body(Full::new(payload))
                        .unwrap()
                }
                "/weak-lm" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .header(LAST_MODIFIED, lm_date)
                    .header(DATE, lm_date) // Same second as Last-Modified -> weak validator
                    .header(CACHE_CONTROL, "public, max-age=60")
                    .body(Full::new(payload))
                    .unwrap(),
                "/no-ranges" => {
                    no_range_hits.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/plain")
                        .header(ACCEPT_RANGES, "none")
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .body(Full::new(payload))
                        .unwrap()
                }
                "/no-store-bytes" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .header(ACCEPT_RANGES, "bytes")
                    .header(ETAG, "\"ns-v1\"")
                    .header(CACHE_CONTROL, "no-store")
                    .body(Full::new(payload))
                    .unwrap(),
                "/no-store-plain" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .header(CACHE_CONTROL, "no-store")
                    .body(Full::new(payload))
                    .unwrap(),
                "/auth-bypass" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .body(Full::new(payload))
                    .unwrap(),
                "/rm-accept-ranges" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .header(ACCEPT_RANGES, "none")
                    .header(CACHE_CONTROL, "public, max-age=60")
                    .body(Full::new(payload))
                    .unwrap(),
                "/empty" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .header(CACHE_CONTROL, "public, max-age=60")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
                "/fwd-range" => {
                    fwd_range_hits.fetch_add(1, Ordering::SeqCst);
                    if req.headers().get(RANGE).and_then(|v| v.to_str().ok()) == Some("bytes=0-4") {
                        Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(CONTENT_TYPE, "text/plain")
                            .header(CONTENT_RANGE, "bytes 0-4/100")
                            .header(ACCEPT_RANGES, "bytes")
                            .body(Full::new(payload.slice(0..5)))
                            .unwrap()
                    } else {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "text/plain")
                            .header(CACHE_CONTROL, "public, max-age=60")
                            .body(Full::new(payload))
                            .unwrap()
                    }
                }
                "/rm-req-range" => {
                    assert!(
                        !req.headers().contains_key(RANGE),
                        "remove_request_headers: [Range] must strip Range before upstream"
                    );
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/plain")
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .body(Full::new(payload))
                        .unwrap()
                }
                "/slow-coalesce" => {
                    coalesce_hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/plain")
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .body(Full::new(payload))
                        .unwrap()
                }
                "/swr-blob" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .body(Full::new(payload))
                    .unwrap(),
                "/raw-206" => {
                    raw_206_hits.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(CONTENT_TYPE, "text/plain")
                        .header(CONTENT_RANGE, "bytes 0-9/100")
                        .body(Full::new(payload.slice(0..10)))
                        .unwrap()
                }
                "/agg-ok" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(b"{\"a\":1}")))
                    .unwrap(),
                "/agg-bare-206" => {
                    agg_206_hits.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from_static(b"{\"b\":2}")))
                        .unwrap()
                }
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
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
    min_bytes: 16
    gzip: true
    brotli: false
endpoints:
  - path: "/blob"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    set_response_headers:
      X-Frame-Options: "DENY"
      ETag: "\"blob-v1\""
    backends:
      - hosts: ["{upstream}"]
  - path: "/weak-lm"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
  - path: "/no-ranges"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
  - path: "/no-store-bytes"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
  - path: "/no-store-plain"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
  - path: "/auth-bypass"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
  - path: "/rm-accept-ranges"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    remove_response_headers: ["Accept-Ranges"]
    backends:
      - hosts: ["{upstream}"]
  - path: "/empty"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
  - path: "/fwd-range"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    input_headers: ["Range"]
    backends:
      - hosts: ["{upstream}"]
  - path: "/rm-req-range"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    input_headers: ["Range"]
    remove_request_headers: ["Range"]
    backends:
      - hosts: ["{upstream}"]
  - path: "/slow-coalesce"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
  - path: "/swr-blob"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "100ms"
    cache_stale_while_revalidate: "5s"
    backends:
      - hosts: ["{upstream}"]
  - path: "/raw-206"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
  - path: "/agg-206"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream}"]
        url_pattern: "/agg-ok"
      - hosts: ["{upstream}"]
        url_pattern: "/agg-bare-206"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::builder().no_gzip().build().unwrap();

    // 1. Cold MISS with Range + Accept-Encoding: gzip serves uncompressed 206 immediately and
    //    caches the full 200 representation in RAM.
    let r1 = client
        .get(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=0-9")
        .header(ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(r1.headers().get(CONTENT_RANGE).unwrap(), "bytes 0-9/100");
    assert_eq!(r1.headers().get(CONTENT_LENGTH).unwrap(), "10");
    assert_eq!(r1.headers().get(ACCEPT_RANGES).unwrap(), "bytes");
    assert_eq!(r1.headers().get(ETAG).unwrap(), "\"blob-v1\"");
    assert!(r1.headers().get(CONTENT_ENCODING).is_none());
    assert!(r1
        .headers()
        .get(VARY)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));
    assert_eq!(&r1.bytes().await.unwrap()[..], b"0123456789");
    assert_eq!(blob_hits.load(Ordering::SeqCst), 1);

    // 2. Subsequent HITs: open-ended and suffix byte ranges served straight from cache (zero upstream hit)
    let r2 = client
        .get(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=95-")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r2.headers().get("x-axle-cache").unwrap(), "HIT");
    assert!(r2.headers().contains_key(AGE));
    assert_eq!(r2.headers().get(CONTENT_RANGE).unwrap(), "bytes 95-99/100");
    assert_eq!(r2.headers().get(CONTENT_LENGTH).unwrap(), "5");
    assert_eq!(&r2.bytes().await.unwrap()[..], b"56789");

    let r3 = client
        .get(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=-4")
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r3.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(r3.headers().get(CONTENT_RANGE).unwrap(), "bytes 96-99/100");
    assert_eq!(&r3.bytes().await.unwrap()[..], b"6789");

    // 3. If-Range: strong ETag matches (206), weak ETag fails (200), exact Last-Modified matches (206),
    //    stale Last-Modified + out-of-bounds range returns full 200 (NOT 416)
    let r_if_ok = client
        .get(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=2-5")
        .header(IF_RANGE, "\"blob-v1\"")
        .send()
        .await
        .unwrap();
    assert_eq!(r_if_ok.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(&r_if_ok.bytes().await.unwrap()[..], b"2345");

    let r_if_weak = client
        .get(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=2-5")
        .header(IF_RANGE, "W/\"blob-v1\"")
        .send()
        .await
        .unwrap();
    assert_eq!(r_if_weak.status(), StatusCode::OK);
    assert_eq!(r_if_weak.headers().get(ACCEPT_RANGES).unwrap(), "bytes");
    assert_eq!(r_if_weak.bytes().await.unwrap(), payload);

    let r_if_date = client
        .get(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=2-5")
        .header(IF_RANGE, lm_date)
        .send()
        .await
        .unwrap();
    assert_eq!(r_if_date.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(&r_if_date.bytes().await.unwrap()[..], b"2345");

    let r_if_stale = client
        .get(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=500-600")
        .header(IF_RANGE, stale_date)
        .send()
        .await
        .unwrap();
    assert_eq!(r_if_stale.status(), StatusCode::OK);
    assert_eq!(r_if_stale.bytes().await.unwrap(), payload);

    // 4. Unsatisfiable range -> 416 with Content-Range: bytes */100, Cache-Control: no-store,
    //    preserves configured security headers (`X-Frame-Options`), and strips representation ETag
    let r_416 = client
        .get(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=100-110")
        .send()
        .await
        .unwrap();
    assert_eq!(r_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(r_416.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(r_416.headers().get(CONTENT_RANGE).unwrap(), "bytes */100");
    assert_eq!(r_416.headers().get(ACCEPT_RANGES).unwrap(), "bytes");
    assert_eq!(r_416.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(r_416.headers().get("x-frame-options").unwrap(), "DENY");
    assert!(
        r_416.headers().get(ETAG).is_none(),
        "416 must strip ETag even when set_response_headers configures ETag"
    );

    // 5. Multi-range falls back safely to full 200 OK
    let r_multi = client
        .get(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=0-2, 5-7")
        .send()
        .await
        .unwrap();
    assert_eq!(r_multi.status(), StatusCode::OK);
    assert_eq!(r_multi.bytes().await.unwrap(), payload);

    // 6. Full uncompressed HIT advertises Accept-Ranges: bytes; compressed HIT strips Accept-Ranges
    //    and weakens strong ETag.
    let r_full = client.get(format!("{gw_url}/blob")).send().await.unwrap();
    assert_eq!(r_full.status(), StatusCode::OK);
    assert_eq!(r_full.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(r_full.headers().get(ACCEPT_RANGES).unwrap(), "bytes");
    assert_eq!(r_full.headers().get(ETAG).unwrap(), "\"blob-v1\"");
    assert_eq!(r_full.bytes().await.unwrap(), payload);

    let r_gz = client
        .get(format!("{gw_url}/blob"))
        .header(ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_gz.status(), StatusCode::OK);
    assert_eq!(r_gz.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(r_gz.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    assert!(
        r_gz.headers().get(ACCEPT_RANGES).is_none(),
        "compressed cached 200 response must strip Accept-Ranges"
    );
    assert_eq!(r_gz.headers().get(ETAG).unwrap(), "W/\"blob-v1\"");
    assert!(r_gz.bytes().await.unwrap().len() < payload.len());

    // 7. HEAD with Range ignores Range and returns 200 with full Content-Length and empty body
    let r_head = client
        .head(format!("{gw_url}/blob"))
        .header(RANGE, "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(r_head.status(), StatusCode::OK);
    assert_eq!(r_head.headers().get(ACCEPT_RANGES).unwrap(), "bytes");
    assert_eq!(r_head.headers().get(CONTENT_LENGTH).unwrap(), "100");
    assert!(r_head.bytes().await.unwrap().is_empty());
    assert_eq!(
        blob_hits.load(Ordering::SeqCst),
        1,
        "all cached GET/HEAD/Range variants must share the single upstream fetch"
    );

    // 8. Origin `Accept-Ranges: none` disables cache byte-range slicing and survives gzip compression
    let r_nr1 = client
        .get(format!("{gw_url}/no-ranges"))
        .header(RANGE, "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nr1.status(), StatusCode::OK);
    assert_eq!(r_nr1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(r_nr1.headers().get(ACCEPT_RANGES).unwrap(), "none");
    assert_eq!(r_nr1.bytes().await.unwrap(), payload);

    let r_nr2 = client
        .get(format!("{gw_url}/no-ranges"))
        .header(ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nr2.status(), StatusCode::OK);
    assert_eq!(r_nr2.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(r_nr2.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    assert_eq!(r_nr2.headers().get(ACCEPT_RANGES).unwrap(), "none");
    assert!(r_nr2.bytes().await.unwrap().len() < payload.len());
    assert_eq!(no_range_hits.load(Ordering::SeqCst), 1);

    // 9. On-the-fly compression on uncached `no-store` buffered upstream response strips Accept-Ranges: bytes
    let r_ns = client
        .get(format!("{gw_url}/no-store-bytes"))
        .header(ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ns.status(), StatusCode::OK);
    assert_eq!(r_ns.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    assert!(r_ns.headers().get(ACCEPT_RANGES).is_none());
    assert_eq!(r_ns.headers().get(ETAG).unwrap(), "W/\"ns-v1\"");
    assert!(r_ns.bytes().await.unwrap().len() < payload.len());

    // 10. Cached endpoint with `input_headers: ["Range"]` bypasses cache on Range requests (never
    //     caches upstream 206) and does not synthesize Accept-Ranges on non-Range 200 responses.
    let r_fwd1 = client
        .get(format!("{gw_url}/fwd-range"))
        .header(RANGE, "bytes=0-4")
        .header(ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_fwd1.status(), StatusCode::PARTIAL_CONTENT);
    assert!(r_fwd1.headers().get("x-axle-cache").is_none());
    assert!(r_fwd1.headers().get(CONTENT_ENCODING).is_none());
    assert_eq!(
        r_fwd1.headers().get(CONTENT_RANGE).unwrap(),
        "bytes 0-4/100"
    );
    assert_eq!(&r_fwd1.bytes().await.unwrap()[..], b"01234");
    assert_eq!(fwd_range_hits.load(Ordering::SeqCst), 1);

    let r_fwd2 = client
        .get(format!("{gw_url}/fwd-range"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fwd2.status(), StatusCode::OK);
    assert_eq!(r_fwd2.headers().get("x-axle-cache").unwrap(), "MISS");
    assert!(
        r_fwd2.headers().get(ACCEPT_RANGES).is_none(),
        "endpoint forwarding Range upstream must not synthesize Accept-Ranges"
    );
    assert_eq!(r_fwd2.bytes().await.unwrap(), payload);
    assert_eq!(fwd_range_hits.load(Ordering::SeqCst), 2);

    let r_fwd3 = client
        .get(format!("{gw_url}/fwd-range"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fwd3.status(), StatusCode::OK);
    assert_eq!(r_fwd3.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(r_fwd3.bytes().await.unwrap(), payload);
    assert_eq!(fwd_range_hits.load(Ordering::SeqCst), 2);

    // 10b. HEAD fallback to GET on `input_headers: ["Range"]` strips Range/If-Range per RFC 9110 §14.2,
    //      shares the GET cache entry, and returns 200 OK (never 206 Partial Content).
    let r_fwd_head = client
        .head(format!("{gw_url}/fwd-range"))
        .header(RANGE, "bytes=0-4")
        .send()
        .await
        .unwrap();
    assert_eq!(r_fwd_head.status(), StatusCode::OK);
    assert_eq!(r_fwd_head.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(r_fwd_head.headers().get(CONTENT_LENGTH).unwrap(), "100");
    assert!(r_fwd_head.bytes().await.unwrap().is_empty());
    assert_eq!(fwd_range_hits.load(Ordering::SeqCst), 2);

    // 11. Upstream 206 Partial Content is never stored in ResponseCache (RFC 9111 §3.3)
    let r_206_a = client
        .get(format!("{gw_url}/raw-206"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_206_a.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r_206_a.headers().get("x-axle-cache").unwrap(), "MISS");

    let r_206_b = client
        .get(format!("{gw_url}/raw-206"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_206_b.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r_206_b.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(
        raw_206_hits.load(Ordering::SeqCst),
        2,
        "206 Partial Content responses must never be stored in ResponseCache"
    );

    // 12. RFC 9110 §8.8.2.2: Last-Modified == Date is a weak validator -> If-Range fails to 200 OK
    let r_wlm = client
        .get(format!("{gw_url}/weak-lm"))
        .header(RANGE, "bytes=0-4")
        .header(IF_RANGE, lm_date)
        .send()
        .await
        .unwrap();
    assert_eq!(r_wlm.status(), StatusCode::OK);
    assert_eq!(r_wlm.bytes().await.unwrap(), payload);

    // 13. Uncacheable `no-store` and `Authorization` BYPASS responses are NOT sliced and do NOT
    //     synthesize `Accept-Ranges: bytes`.
    let r_nsp1 = client
        .get(format!("{gw_url}/no-store-plain"))
        .header(RANGE, "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nsp1.status(), StatusCode::OK);
    assert!(r_nsp1.headers().get(ACCEPT_RANGES).is_none());
    assert_eq!(r_nsp1.bytes().await.unwrap(), payload);

    let r_nsp2 = client
        .get(format!("{gw_url}/no-store-plain"))
        .header(RANGE, "bytes=999-1000")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nsp2.status(), StatusCode::OK);
    assert!(r_nsp2.headers().get(ACCEPT_RANGES).is_none());
    assert_eq!(r_nsp2.bytes().await.unwrap(), payload);

    let r_ab = client
        .get(format!("{gw_url}/auth-bypass"))
        .header(AUTHORIZATION, "Bearer secret")
        .header(RANGE, "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ab.status(), StatusCode::OK);
    assert_eq!(r_ab.headers().get("x-axle-cache").unwrap(), "BYPASS");
    assert!(r_ab.headers().get(ACCEPT_RANGES).is_none());
    assert_eq!(r_ab.bytes().await.unwrap(), payload);

    // 14. `remove_response_headers: ["Accept-Ranges"]` disables synthetic range slicing and
    //     never re-injects `Accept-Ranges: bytes` over an origin `Accept-Ranges: none`.
    let r_rm = client
        .get(format!("{gw_url}/rm-accept-ranges"))
        .header(RANGE, "bytes=0-9")
        .send()
        .await
        .unwrap();
    assert_eq!(r_rm.status(), StatusCode::OK);
    assert!(r_rm.headers().get(ACCEPT_RANGES).is_none());
    assert_eq!(r_rm.bytes().await.unwrap(), payload);

    // 15. Zero-byte cached 200 OK + `Range: bytes=0-0` -> 416 `bytes */0` (on both MISS and HIT)
    let r_e1 = client
        .get(format!("{gw_url}/empty"))
        .header(RANGE, "bytes=0-0")
        .send()
        .await
        .unwrap();
    assert_eq!(r_e1.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(r_e1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(r_e1.headers().get(CONTENT_RANGE).unwrap(), "bytes */0");

    let r_e2 = client
        .get(format!("{gw_url}/empty"))
        .header(RANGE, "bytes=0-0")
        .send()
        .await
        .unwrap();
    assert_eq!(r_e2.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(r_e2.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(r_e2.headers().get(CONTENT_RANGE).unwrap(), "bytes */0");

    // 16. `input_headers: ["Range"]` + `remove_request_headers: ["Range"]` keeps cache range serving active
    let r_rm_req = client
        .get(format!("{gw_url}/rm-req-range"))
        .header(RANGE, "bytes=0-4")
        .send()
        .await
        .unwrap();
    assert_eq!(r_rm_req.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r_rm_req.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(&r_rm_req.bytes().await.unwrap()[..], b"01234");

    // 17. Concurrent singleflight coalescing serves distinct byte ranges from a single upstream fetch
    let f_a = client
        .get(format!("{gw_url}/slow-coalesce"))
        .header(RANGE, "bytes=0-4")
        .send();
    let f_b = client
        .get(format!("{gw_url}/slow-coalesce"))
        .header(RANGE, "bytes=5-9")
        .send();
    let (res_a, res_b) = tokio::join!(f_a, f_b);
    let res_a = res_a.unwrap();
    let res_b = res_b.unwrap();
    assert_eq!(res_a.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(res_b.status(), StatusCode::PARTIAL_CONTENT);
    let mut statuses = vec![
        res_a
            .headers()
            .get("x-axle-cache")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string(),
        res_b
            .headers()
            .get("x-axle-cache")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string(),
    ];
    statuses.sort();
    assert_eq!(statuses, vec!["COALESCED", "MISS"]);
    assert_eq!(&res_a.bytes().await.unwrap()[..], b"01234");
    assert_eq!(&res_b.bytes().await.unwrap()[..], b"56789");
    assert_eq!(coalesce_hits.load(Ordering::SeqCst), 1);

    // 18. SWR `STALE` entry serves byte range immediately with `x-axle-cache: STALE`
    let r_swr0 = client
        .get(format!("{gw_url}/swr-blob"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_swr0.status(), StatusCode::OK);
    assert_eq!(r_swr0.headers().get("x-axle-cache").unwrap(), "MISS");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let r_swr1 = client
        .get(format!("{gw_url}/swr-blob"))
        .header(RANGE, "bytes=0-3")
        .send()
        .await
        .unwrap();
    assert_eq!(r_swr1.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r_swr1.headers().get("x-axle-cache").unwrap(), "STALE");
    assert_eq!(&r_swr1.bytes().await.unwrap()[..], b"0123");

    // 19. Multi-backend JSON aggregation refuses to cache when a backend returns bare 206
    let r_agg1 = client
        .get(format!("{gw_url}/agg-206"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_agg1.status(), StatusCode::OK);
    assert_eq!(r_agg1.headers().get("x-axle-cache").unwrap(), "MISS");
    let r_agg2 = client
        .get(format!("{gw_url}/agg-206"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_agg2.status(), StatusCode::OK);
    assert_eq!(r_agg2.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(agg_206_hits.load(Ordering::SeqCst), 2);

    let _ = shutdown.send(());
}

#[test]
fn arguments_that_are_not_understood_do_not_show_url_credentials() {
    let commands = [
        "run",
        "check",
        "run --",
        #[cfg(feature = "k8s")]
        "kube",
        #[cfg(feature = "pangolin")]
        "pangolin",
    ];
    for command in commands {
        for argument in [
            "http://u:SECRET@visible-host/p?token=SECRET",
            "--endpont=http://u:SECRET@visible-host/p?token=SECRET",
        ] {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_axle"))
                .args(command.split(' '))
                .arg(argument)
                .output()
                .unwrap();
            let error = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(2), "{command}: {error}");
            assert!(error.starts_with("error: un"), "{command}: {error}");
            assert!(!error.contains("SECRET"), "{command}: {error}");
        }
    }
}
