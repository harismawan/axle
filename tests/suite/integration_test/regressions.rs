use super::*;

/// Regression test: client-sent claim target headers and backend extra_headers
/// must never spoof or precede gateway-injected values (even when input_headers is "*").
#[tokio::test]
async fn test_regression_claim_and_extra_header_spoofing() {
    let echo_url = spawn_mock_server(|req| async move {
        let collect_all = |name: &str| -> Vec<String> {
            req.headers()
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok().map(String::from))
                .collect()
        };
        let body = json!({
            "subject": collect_all("x-auth-subject"),
            "role": collect_all("x-auth-role"),
            "secret": collect_all("x-backend-secret"),
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    let secret = "spoof-test-jwt-secret-0123456789ab";
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/json-claims"
    method: "GET"
    output_encoding: "json"
    input_headers: ["*"]
    auth:
      jwt:
        secret: "{secret}"
        algorithm: "HS256"
        propagate_claims:
          sub: "X-Auth-Subject"
          role: "X-Auth-Role"
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"
        extra_headers:
          X-Backend-Secret: "real-secret"
  - path: "/noop-claims"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["X-Auth-Subject", "X-Auth-Role", "X-Backend-Secret"]
    auth:
      jwt:
        secret: "{secret}"
        algorithm: "HS256"
        propagate_claims:
          sub: "X-Auth-Subject"
          role: "X-Auth-Role"
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"
        extra_headers:
          X-Backend-Secret: "real-secret"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // JWT intentionally omits `role` claim to verify absent claims are still stripped
    #[derive(Serialize)]
    struct SubOnlyClaims {
        sub: String,
        exp: usize,
    }
    let token = encode(
        &Header::default(),
        &SubOnlyClaims {
            sub: "alice".into(),
            exp: 4_102_444_800,
        },
        &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
    )
    .unwrap();

    for path in ["/json-claims", "/noop-claims"] {
        let resp = client
            .get(format!("{gw_url}{path}"))
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Auth-Subject", "admin")
            .header("X-Auth-Role", "superadmin")
            .header("X-Backend-Secret", "spoofed")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["subject"], json!(["alice"]), "path={path}");
        assert_eq!(
            body["role"],
            json!([]),
            "absent claim header must be stripped on {path}"
        );
        assert_eq!(
            body["secret"],
            json!(["real-secret"]),
            "extra header must overwrite spoofed value on {path}"
        );
    }

    let _ = shutdown.send(());
}

/// Regression test: cache must bypass authenticated endpoints, never store
/// responses with Set-Cookie or Cache-Control: no-store/private, and vary by forwarded headers.
#[tokio::test]
async fn test_regression_cache_isolation_and_response_rules() {
    let auth_hits = Arc::new(AtomicUsize::new(0));
    let nocache_hits = Arc::new(AtomicUsize::new(0));
    let tenant_hits = Arc::new(AtomicUsize::new(0));

    let ah = Arc::clone(&auth_hits);
    let nh = Arc::clone(&nocache_hits);
    let th = Arc::clone(&tenant_hits);
    let upstream_url = spawn_mock_server(move |req| {
        let ah = Arc::clone(&ah);
        let nh = Arc::clone(&nh);
        let th = Arc::clone(&th);
        async move {
            match req.uri().path() {
                "/me" => {
                    ah.fetch_add(1, Ordering::Relaxed);
                    let user = req
                        .headers()
                        .get("x-user-id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(
                            serde_json::to_vec(&json!({ "user": user })).unwrap(),
                        )))
                        .unwrap()
                }
                "/set-cookie" => {
                    nh.fetch_add(1, Ordering::Relaxed);
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .header("Set-Cookie", "sid=abc; HttpOnly")
                        .body(Full::new(Bytes::from_static(b"{\"cookie\":true}")))
                        .unwrap()
                }
                "/private" => {
                    nh.fetch_add(1, Ordering::Relaxed);
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .header("Cache-Control", "private, max-age=60")
                        .body(Full::new(Bytes::from_static(b"{\"private\":true}")))
                        .unwrap()
                }
                "/no-store" => {
                    nh.fetch_add(1, Ordering::Relaxed);
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .header("Cache-Control", "no-store")
                        .body(Full::new(Bytes::from_static(b"{\"nostore\":true}")))
                        .unwrap()
                }
                _ => {
                    th.fetch_add(1, Ordering::Relaxed);
                    let tenant = req
                        .headers()
                        .get("x-tenant")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("default")
                        .to_string();
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(
                            serde_json::to_vec(&json!({ "tenant": tenant })).unwrap(),
                        )))
                        .unwrap()
                }
            }
        }
    })
    .await;

    let secret = "cache-auth-secret-0123456789abcdef";
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/auth-cached"
    method: "GET"
    cache_ttl: "30s"
    auth:
      jwt:
        secret: "{secret}"
        algorithm: "HS256"
        propagate_claims:
          sub: "X-User-Id"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/me"
  - path: "/cookie-cached"
    method: "GET"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/set-cookie"
  - path: "/private-cached"
    method: "GET"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/private"
  - path: "/nostore-cached"
    method: "GET"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/no-store"
  - path: "/tenant-cached"
    method: "GET"
    cache_ttl: "30s"
    input_headers: ["X-Tenant"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/tenant"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    #[derive(Serialize)]
    struct Claims {
        sub: String,
        exp: usize,
    }
    let make_jwt = |sub: &str| {
        encode(
            &Header::default(),
            &Claims {
                sub: sub.into(),
                exp: 4_102_444_800,
            },
            &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
        )
        .unwrap()
    };

    // (a) Auth endpoint bypasses cache: user B must never see user A's response
    let r_a = client
        .get(format!("{gw_url}/auth-cached"))
        .header("Authorization", format!("Bearer {}", make_jwt("alice")))
        .send()
        .await
        .unwrap();
    assert_eq!(r_a.status(), 200);
    assert!(r_a.headers().get("x-axle-cache").is_none());
    let body_a: Value = r_a.json().await.unwrap();
    assert_eq!(body_a["user"], "alice");

    let r_b = client
        .get(format!("{gw_url}/auth-cached"))
        .header("Authorization", format!("Bearer {}", make_jwt("bob")))
        .send()
        .await
        .unwrap();
    assert_eq!(r_b.status(), 200);
    assert!(r_b.headers().get("x-axle-cache").is_none());
    let body_b: Value = r_b.json().await.unwrap();
    assert_eq!(body_b["user"], "bob");
    assert_eq!(auth_hits.load(Ordering::Relaxed), 2);

    // (b) Set-Cookie, Cache-Control: private, and Cache-Control: no-store must not be cached
    for path in ["/cookie-cached", "/private-cached", "/nostore-cached"] {
        let before = nocache_hits.load(Ordering::Relaxed);
        let first = client.get(format!("{gw_url}{path}")).send().await.unwrap();
        assert_eq!(first.status(), 200);
        let second = client.get(format!("{gw_url}{path}")).send().await.unwrap();
        assert_eq!(second.status(), 200);
        assert_eq!(second.headers().get("x-axle-cache").unwrap(), "MISS");
        assert_eq!(
            nocache_hits.load(Ordering::Relaxed),
            before + 2,
            "{path} must not be stored in cache"
        );
    }

    // (c) Forwarded input_headers vary the cache key
    let t1 = client
        .get(format!("{gw_url}/tenant-cached"))
        .header("X-Tenant", "alpha")
        .send()
        .await
        .unwrap();
    assert_eq!(t1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(t1.json::<Value>().await.unwrap()["tenant"], "alpha");

    let t2 = client
        .get(format!("{gw_url}/tenant-cached"))
        .header("X-Tenant", "beta")
        .send()
        .await
        .unwrap();
    assert_eq!(t2.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(t2.json::<Value>().await.unwrap()["tenant"], "beta");

    let t3 = client
        .get(format!("{gw_url}/tenant-cached"))
        .header("X-Tenant", "alpha")
        .send()
        .await
        .unwrap();
    assert_eq!(t3.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(t3.json::<Value>().await.unwrap()["tenant"], "alpha");
    assert_eq!(tenant_hits.load(Ordering::Relaxed), 2);

    let _ = shutdown.send(());
}

/// Regression test: dot-segments (raw and percent-encoded) and encoded
/// slashes/backslashes in route parameters must be rejected with 400 before hitting upstream.
#[tokio::test]
async fn test_regression_path_traversal_rejected() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    let upstream_url = spawn_mock_server(move |req| {
        let h = Arc::clone(&h);
        async move {
            h.fetch_add(1, Ordering::Relaxed);
            let path = req.uri().path().to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(&json!({ "path": path })).unwrap(),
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
  - path: "/v1/users/{{id}}"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/api/public/users/{{id}}"
  - path: "/v1/proxy/{{*rest}}"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/public/{{rest}}"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    let malicious_targets = [
        "/v1/users/..",
        "/v1/users/.",
        "/v1/users/%2e%2e",
        "/v1/users/%2E%2E",
        "/v1/users/.%2e",
        "/v1/users/%2E.",
        "/v1/users/%2e",
        "/v1/users/foo%2fbar",
        "/v1/users/foo%2Fbar",
        "/v1/users/foo%5cbar",
        "/v1/users/foo%5Cbar",
        "/v1/proxy/../../admin",
        "/v1/proxy/a/%2e%2e/admin",
        "/v1/proxy/a/.%2E/admin",
        "/v1/proxy/a/./b",
        "/v1/proxy/a/%2e/b",
        "/v1/proxy/a%2f..%2fadmin",
        "/v1/proxy/a%5cadmin",
    ];

    for target in malicious_targets {
        let status = raw_http_get_status(gw_addr, target).await;
        assert_eq!(status, 400, "expected 400 for traversal target '{target}'");
    }
    assert_eq!(
        hits.load(Ordering::Relaxed),
        0,
        "upstream must not receive any traversal request"
    );

    // Legitimate catch-all path with '/' segments still succeeds
    let ok_status = raw_http_get_status(gw_addr, "/v1/proxy/docs/v1/readme.txt").await;
    assert_eq!(ok_status, 200);
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    let _ = shutdown.send(());
}

/// Regression test: params rendered into query templates must be percent-encoded
/// so injected `&`, `=`, `+`, `#`, `?`, and spaces cannot add extra query parameters.
#[tokio::test]
async fn test_regression_query_injection_encoded() {
    let upstream_url = spawn_mock_server(|req| async move {
        let raw_query = req.uri().query().unwrap_or("").to_string();
        let raw_path = req.uri().path().to_string();
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&json!({ "path": raw_path, "query": raw_query })).unwrap(),
            )))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/v1/posts/{{id}}"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/posts?userId={{id}}"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("{gw_url}/v1/posts/1&admin=true"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["query"], "userId=1%26admin%3Dtrue");

    let resp2 = client
        .get(format!("{gw_url}/v1/posts/a+b"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 200);
    let body2: Value = resp2.json().await.unwrap();
    assert_eq!(body2["query"], "userId=a%2Bb");

    // Verify path-position `?` and `#` encoding directly on CompiledUrlTemplate
    let tpl = axle::config::compiled::CompiledUrlTemplate::compile("/users/{id}?tag={tag}");
    let rendered = tpl.render(
        "http://example.com",
        &[("id", "alice?x=1#frag"), ("tag", "a&b=c+d#e?f g")],
        None,
    );
    assert_eq!(
        rendered,
        "http://example.com/users/alice%3Fx=1%23frag?tag=a%26b%3Dc%2Bd%23e%3Ff%20g"
    );

    let _ = shutdown.send(());
}

/// Regression test: client-supplied X-Forwarded-*, X-Real-IP, and Forwarded
/// headers must never pass through verbatim; gateway sets canonical values based on
/// trusted_proxies and TLS state.
#[tokio::test]
async fn test_regression_forwarding_headers_sanitized() {
    let echo_url = spawn_mock_server(|req| async move {
        let get_all = |name: &str| -> Vec<String> {
            req.headers()
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok().map(String::from))
                .collect()
        };
        let body = json!({
            "xff": get_all("x-forwarded-for"),
            "x_real_ip": get_all("x-real-ip"),
            "xf_proto": get_all("x-forwarded-proto"),
            "xf_host": get_all("x-forwarded-host"),
            "forwarded": get_all("forwarded"),
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    // (a) Untrusted peer (no trusted_proxies) over plain HTTP with input_headers: ["*"]
    let yaml_untrusted = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/echo"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"
"#
    );

    let (gw_url, shutdown_a) = start_gateway(&yaml_untrusted).await;
    let client = reqwest::Client::new();
    let resp: Value = client
        .get(format!("{gw_url}/echo"))
        .header("X-Forwarded-For", "1.2.3.4")
        .header("X-Real-IP", "1.2.3.4")
        .header("X-Forwarded-Proto", "https")
        .header("X-Forwarded-Host", "spoofed.example.com")
        .header("Forwarded", "for=1.2.3.4;proto=https")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(resp["xff"], json!(["127.0.0.1"]));
    assert_eq!(resp["x_real_ip"], json!(["127.0.0.1"]));
    assert_eq!(resp["xf_proto"], json!(["http"]));
    let expected_host = gw_url.strip_prefix("http://").unwrap();
    assert_eq!(resp["xf_host"], json!([expected_host]));
    assert_eq!(resp["forwarded"], json!([]));
    let _ = shutdown_a.send(());

    // (b) Trusted proxy peer over TLS: preserves XFF chain + appends peer, sets proto=https
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let tmp_dir = std::env::temp_dir();
    let cert_path = tmp_dir.join(format!("axle_fwd_cert_{}.pem", std::process::id()));
    let key_path = tmp_dir.join(format!("axle_fwd_key_{}.pem", std::process::id()));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let yaml_trusted = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  trusted_proxies: ["127.0.0.1/32"]
endpoints:
  - path: "/echo"
    method: "GET"
    input_headers: ["*"]
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"
"#
    );

    let cfg = GatewayConfig::from_yaml_str(&yaml_trusted).unwrap();
    let tls_acceptor = build_tls_acceptor(&TlsConfig {
        cert_path: cert_path.display().to_string(),
        key_path: key_path.display().to_string(),
        certificates: Vec::new(),
        client_auth: None,
        ..Default::default()
    })
    .unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg).unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx_b, rx_b) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = serve_with_listener(listener, holder, Some(tls_acceptor), async move {
            let _ = rx_b.await;
        })
        .await;
    });

    let https_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let resp_tls: Value = https_client
        .get(format!("https://{addr}/echo"))
        .header("X-Forwarded-For", "203.0.113.5")
        .header("X-Forwarded-Proto", "invalid-proto")
        .header("Forwarded", "for=9.9.9.9")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(resp_tls["xff"], json!(["203.0.113.5, 127.0.0.1"]));
    assert_eq!(resp_tls["x_real_ip"], json!(["203.0.113.5"]));
    assert_eq!(resp_tls["xf_proto"], json!(["https"]));
    assert_eq!(resp_tls["xf_host"], json!([addr.to_string()]));
    assert_eq!(resp_tls["forwarded"], json!([]));

    let _ = tx_b.send(());
    let _ = std::fs::remove_file(cert_path);
    let _ = std::fs::remove_file(key_path);
}

/// Regression test: hanging backend where backend.timeout == endpoint.timeout
/// must still trip the circuit breaker, and a dropped/cancelled HALF_OPEN probe must never
/// leave the circuit stuck in HALF_OPEN.
#[tokio::test]
async fn test_regression_circuit_breaker_timeout_and_half_open_drop_guard() {
    let hang_mode = Arc::new(AtomicUsize::new(1));
    let hits = Arc::new(AtomicUsize::new(0));

    let hm = Arc::clone(&hang_mode);
    let h = Arc::clone(&hits);
    let upstream_url = spawn_mock_server(move |_req| {
        let hm = Arc::clone(&hm);
        let h = Arc::clone(&h);
        async move {
            h.fetch_add(1, Ordering::Relaxed);
            if hm.load(Ordering::Relaxed) == 1 {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                .unwrap()
        }
    })
    .await;

    // Notice backend.timeout is omitted so backend.timeout == endpoint.timeout (120ms)
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/hang-noop"
    method: "GET"
    timeout: "120ms"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/slow"
        circuit_breaker:
          max_errors: 2
          timeout: "150ms"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Two timeouts must trip the breaker OPEN
    let r1 = client
        .get(format!("{gw_url}/hang-noop"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 504);
    let r2 = client
        .get(format!("{gw_url}/hang-noop"))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 504);
    assert_eq!(hits.load(Ordering::Relaxed), 2);

    // Third request must short-circuit with 503 without hitting upstream
    let r3 = client
        .get(format!("{gw_url}/hang-noop"))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 503);
    assert_eq!(hits.load(Ordering::Relaxed), 2);

    // Wait for breaker timeout -> HALF_OPEN probe hangs and times out -> re-opens (not stuck!)
    tokio::time::sleep(std::time::Duration::from_millis(180)).await;
    let r4 = client
        .get(format!("{gw_url}/hang-noop"))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 504);
    assert_eq!(hits.load(Ordering::Relaxed), 3);

    // Immediately after failed probe, breaker is OPEN (503)
    let r5 = client
        .get(format!("{gw_url}/hang-noop"))
        .send()
        .await
        .unwrap();
    assert_eq!(r5.status(), 503);

    // Upstream recovers; after timeout, HALF_OPEN probe succeeds and closes breaker
    hang_mode.store(0, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(180)).await;
    let r6 = client
        .get(format!("{gw_url}/hang-noop"))
        .send()
        .await
        .unwrap();
    assert_eq!(r6.status(), 200);

    // Direct test of CircuitBreaker RAII Drop guard and HALF_OPEN timeout safety net
    let cb = axle::middleware::circuit_breaker::CircuitBreaker::from_config(
        &axle::config::CircuitBreakerConfig {
            max_errors: 1,
            timeout: std::time::Duration::from_millis(80),
            ..Default::default()
        },
    );
    // Dropping a CLOSED permit without outcome (e.g. client disconnect) must NOT trip breaker
    {
        let _permit = cb.acquire().expect("closed allows acquire");
    }
    assert!(
        !cb.is_open(),
        "dropping CLOSED permit must not trip circuit breaker"
    );

    // Explicit failure trips breaker OPEN
    cb.acquire()
        .expect("closed allows acquire")
        .record_failure();
    assert!(cb.is_open(), "explicit failure must trip breaker open");

    // Wait for HALF_OPEN, acquire probe, then drop without outcome -> must return to OPEN
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    {
        let _probe = cb.acquire().expect("half-open probe allowed after timeout");
    }
    assert!(
        cb.is_open(),
        "dropped half-open probe must return breaker to OPEN"
    );

    // Safety net: even if a HALF_OPEN probe were leaked without Drop, timeout re-allows a probe
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let leaked_probe = cb.acquire().expect("half-open probe allowed");
    std::mem::forget(leaked_probe);
    assert!(
        cb.acquire().is_none(),
        "concurrent probe blocked while active"
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let recovery_probe = cb
        .acquire()
        .expect("safety net must re-allow probe after timeout elapses");
    recovery_probe.record_success();
    assert!(!cb.is_open());

    let _ = shutdown.send(());
}

/// Regression test: Slowloris header timeout, TLS handshake timeout,
/// request body timeout, max_connections semaphore limit, and config validation.
#[tokio::test]
async fn test_regression_slowloris_timeouts_and_max_connections() {
    // (a) Config validation rejects zero values for new server fields
    let bad_cfg = r#"
version: 1
server:
  listen: "127.0.0.1:0"
  header_read_timeout: "0s"
  tls_handshake_timeout: "0s"
  max_connections: 0
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/ok"
"#;
    let err = GatewayConfig::from_yaml_str(bad_cfg)
        .unwrap_err()
        .to_string();
    assert!(err.contains("header_read_timeout"));
    assert!(err.contains("tls_handshake_timeout"));
    assert!(err.contains("max_connections"));

    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "200ms"
  header_read_timeout: "150ms"
  tls_handshake_timeout: "150ms"
  max_connections: 2
endpoints:
  - path: "/ok"
    method: "ANY"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    // (b) Slowloris incomplete headers must be closed by header_read_timeout
    let mut slow_hdr = TcpStream::connect(gw_addr).await.unwrap();
    slow_hdr
        .write_all(b"GET /ok HTTP/1.1\r\nHost: loc")
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let hdr_res = tokio::time::timeout(
        std::time::Duration::from_millis(800),
        slow_hdr.read(&mut buf),
    )
    .await
    .expect("header_read_timeout must fire on slowloris header stall");
    // Either EOF (0 bytes) or an error/408 response from hyper
    assert!(hdr_res.is_ok());
    drop(slow_hdr);

    // (c) Slowloris stalled request body must return 408 Request Timeout under endpoint timeout
    let mut slow_body = TcpStream::connect(gw_addr).await.unwrap();
    let req_head = format!(
        "POST /ok HTTP/1.1\r\nHost: {gw_addr}\r\nContent-Length: 100\r\nConnection: close\r\n\r\npart"
    );
    slow_body.write_all(req_head.as_bytes()).await.unwrap();
    let mut resp_buf = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_millis(1000),
        slow_body.read_to_end(&mut resp_buf),
    )
    .await
    .expect("request body read must time out")
    .unwrap();
    let resp_text = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_text.starts_with("HTTP/1.1 408"),
        "expected 408 Request Timeout for stalled body, got: {resp_text}"
    );
    drop(slow_body);

    // (d) max_connections: 2 holds connection #3 until one of the 2 active connections closes
    let mut held_1 = TcpStream::connect(gw_addr).await.unwrap();
    let mut held_2 = TcpStream::connect(gw_addr).await.unwrap();
    // Keep both connections active via HTTP/1.1 keep-alive requests
    let ka_req = format!("GET /ok HTTP/1.1\r\nHost: {gw_addr}\r\n\r\n");
    held_1.write_all(ka_req.as_bytes()).await.unwrap();
    held_2.write_all(ka_req.as_bytes()).await.unwrap();
    let mut tmp = [0u8; 512];
    let _ = held_1.read(&mut tmp).await.unwrap();
    let _ = held_2.read(&mut tmp).await.unwrap();

    // 3rd request should stall while both permits are held
    let gw_addr_owned = gw_addr.to_string();
    let third_handle =
        tokio::spawn(async move { raw_http_get_status(&gw_addr_owned, "/ok").await });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert!(
        !third_handle.is_finished(),
        "3rd connection must wait while max_connections=2 slots are occupied"
    );

    // Closing one held connection frees a permit and lets the 3rd request complete
    drop(held_1);
    let third_status = tokio::time::timeout(std::time::Duration::from_secs(2), third_handle)
        .await
        .expect("3rd request must complete once a slot opens")
        .unwrap();
    assert_eq!(third_status, 200);
    drop(held_2);

    // (e) TLS handshake timeout: stalled plain TCP socket to TLS server is dropped promptly
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let tmp_dir = std::env::temp_dir();
    let cert_path = tmp_dir.join(format!("axle_slowtls_cert_{}.pem", std::process::id()));
    let key_path = tmp_dir.join(format!("axle_slowtls_key_{}.pem", std::process::id()));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let tls_cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let tls_acceptor = build_tls_acceptor(&TlsConfig {
        cert_path: cert_path.display().to_string(),
        key_path: key_path.display().to_string(),
        certificates: Vec::new(),
        client_auth: None,
        ..Default::default()
    })
    .unwrap();
    let tls_holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&tls_cfg).unwrap(),
    ));
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let (tx_tls, rx_tls) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_listener(tls_listener, tls_holder, Some(tls_acceptor), async move {
            let _ = rx_tls.await;
        })
        .await;
    });

    let mut slow_tls = TcpStream::connect(tls_addr).await.unwrap();
    let mut tls_buf = [0u8; 64];
    let n = tokio::time::timeout(
        std::time::Duration::from_millis(800),
        slow_tls.read(&mut tls_buf),
    )
    .await
    .expect("tls_handshake_timeout must close stalled TLS connection")
    .unwrap();
    assert_eq!(n, 0, "stalled TLS handshake should close with EOF");

    let _ = tx_tls.send(());
    let _ = shutdown.send(());
    let _ = std::fs::remove_file(cert_path);
    let _ = std::fs::remove_file(key_path);
}

/// Regression test: client disconnects while upstream is still processing
/// must never increment circuit breaker failures or trip the breaker OPEN.
#[tokio::test]
async fn test_regression_client_disconnect_does_not_trip_breaker() {
    let slow_mode = Arc::new(AtomicUsize::new(1));
    let sm = Arc::clone(&slow_mode);
    let upstream_url = spawn_mock_server(move |_req| {
        let sm = Arc::clone(&sm);
        async move {
            if sm.load(Ordering::Relaxed) == 1 {
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{\"healthy\":true}")))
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
  - path: "/slow-healthy"
    method: "GET"
    timeout: "3s"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/data"
        circuit_breaker:
          max_errors: 2
          timeout: "5s"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    // Send 3 requests and abruptly drop client sockets after 60ms while backend is sleeping
    for _ in 0..3 {
        let mut s = TcpStream::connect(gw_addr).await.unwrap();
        let req =
            format!("GET /slow-healthy HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        drop(s);
    }

    // Give server tasks a moment to observe client disconnects and drop service futures
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // Healthy backend must still be reachable (breaker must NOT be OPEN / 503)
    slow_mode.store(0, Ordering::Relaxed);
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{gw_url}/slow-healthy"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "client disconnects must not open the circuit breaker"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["healthy"], true);

    let _ = shutdown.send(());
}

/// Regression test: idle TCP sockets that never send a byte and idle HTTP/2
/// connections with no active streams must be closed within timeout so they cannot exhaust max_connections.
#[tokio::test]
async fn test_regression_idle_sockets_and_h2_do_not_exhaust_max_connections() {
    // Validate new server timeout fields reject 0s
    let bad_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:0"
  http2_keep_alive_interval: "0s"
  http2_keep_alive_timeout: "0s"
  idle_timeout: "0s"
endpoints:
  - path: "/ok"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/ok"
"#;
    let err = GatewayConfig::from_yaml_str(bad_yaml)
        .unwrap_err()
        .to_string();
    assert!(err.contains("http2_keep_alive_interval"));
    assert!(err.contains("http2_keep_alive_timeout"));
    assert!(err.contains("idle_timeout"));

    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
            .unwrap()
    })
    .await;

    // (a) 3 silent TCP sockets (0 bytes sent) with max_connections=3 must time out and free slots
    let yaml_idle = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  header_read_timeout: "150ms"
  http2_keep_alive_interval: "1s"
  http2_keep_alive_timeout: "1s"
  idle_timeout: "150ms"
  max_connections: 3
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );

    let (gw_url, shutdown_a) = start_gateway(&yaml_idle).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    let mut idle_sockets = Vec::new();
    for _ in 0..3 {
        idle_sockets.push(TcpStream::connect(gw_addr).await.unwrap());
    }

    // All 3 silent sockets must be closed by server after header_read_timeout (~150ms)
    for (idx, sock) in idle_sockets.iter_mut().enumerate() {
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(std::time::Duration::from_millis(800), sock.read(&mut buf))
            .await
            .unwrap_or_else(|_| {
                panic!("idle socket {idx} was not closed within header_read_timeout")
            })
            .unwrap();
        assert_eq!(n, 0, "idle socket {idx} should close with EOF");
    }

    // A new request must now succeed immediately (permits were released)
    let status = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        raw_http_get_status(gw_addr, "/ok"),
    )
    .await
    .expect("new request must not hang after idle sockets time out");
    assert_eq!(status, 200);
    drop(idle_sockets);
    let _ = shutdown_a.send(());

    // (b) Idle HTTP/2 connection with max_connections=1 must close after idle_timeout and release permit
    let yaml_h2 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  header_read_timeout: "500ms"
  http2_keep_alive_interval: "1s"
  http2_keep_alive_timeout: "1s"
  idle_timeout: "150ms"
  max_connections: 1
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );
    let (gw_h2_url, shutdown_b) = start_gateway(&yaml_h2).await;
    let gw_h2_addr = gw_h2_url.strip_prefix("http://").unwrap();

    let tcp = TcpStream::connect(gw_h2_addr).await.unwrap();
    let (mut sender, h2_conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .unwrap();
    let h2_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri("/ok")
        .header("host", gw_h2_addr)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let h2_resp = sender.send_request(req).await.unwrap();
    assert_eq!(h2_resp.status(), 200);

    // Keep `sender` alive (idle H2 connection with 0 active streams): server must close it after idle_timeout
    // so a 2nd independent connection succeeds despite max_connections=1.
    let second_status = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        raw_http_get_status(gw_h2_addr, "/ok"),
    )
    .await
    .expect("idle HTTP/2 connection must close and release max_connections slot");
    assert_eq!(second_status, 200);

    drop(sender);
    let _ = h2_task.await;
    let _ = shutdown_b.send(());
}

/// Regression test: matrix-parameter dot-segments (`..;`, `.;`, `..;x`,
/// `%2e%2e;`, `..%3b`) must be rejected with 400 and never reach upstream.
#[tokio::test]
async fn test_regression_semicolon_matrix_traversal_rejected() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    let upstream_url = spawn_mock_server(move |_req| {
        let h = Arc::clone(&h);
        async move {
            h.fetch_add(1, Ordering::Relaxed);
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{\"reached\":true}")))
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
  - path: "/v1/users/{{id}}"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/users/{{id}}"
  - path: "/v1/proxy/{{*rest}}"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/public/{{rest}}"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    let targets = [
        "/v1/proxy/..;/admin",
        "/v1/proxy/.;/admin",
        "/v1/proxy/..;x/admin",
        "/v1/proxy/..;jsessionid=abc/admin",
        "/v1/proxy/%2e%2e;/admin",
        "/v1/proxy/..%3b/admin",
        "/v1/proxy/..%3Bfoo/admin",
        "/v1/proxy/%2e%3b/admin",
        "/v1/users/..;",
        "/v1/users/.;",
        "/v1/users/..;x",
        "/v1/users/%2e%2e;",
        "/v1/users/..%3b",
    ];

    for target in targets {
        let status = raw_http_get_status(gw_addr, target).await;
        assert_eq!(status, 400, "expected 400 for matrix traversal '{target}'");
    }
    assert_eq!(hits.load(Ordering::Relaxed), 0);

    // Non-dot segment with semicolon remains allowed
    let ok = raw_http_get_status(gw_addr, "/v1/proxy/docs/file;v=1").await;
    assert_eq!(ok, 200);
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    let _ = shutdown.send(());
}

/// Regression test: cache key must exclude request_id_header so endpoints
/// forwarding X-Request-Id still get cache HITs, and input_headers "*" must bypass caching.
#[tokio::test]
async fn test_regression_cache_excludes_request_id_and_bypasses_wildcard_headers() {
    let rid_hits = Arc::new(AtomicUsize::new(0));
    let wild_hits = Arc::new(AtomicUsize::new(0));

    let rh = Arc::clone(&rid_hits);
    let wh = Arc::clone(&wild_hits);
    let upstream_url = spawn_mock_server(move |req| {
        let rh = Arc::clone(&rh);
        let wh = Arc::clone(&wh);
        async move {
            if req.uri().path() == "/rid" {
                rh.fetch_add(1, Ordering::Relaxed);
            } else {
                wh.fetch_add(1, Ordering::Relaxed);
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  request_id_header: "X-Request-Id"
endpoints:
  - path: "/cached-with-rid"
    method: "GET"
    cache_ttl: "30s"
    input_headers: ["Accept", "X-Request-Id"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/rid"
  - path: "/cached-wildcard"
    method: "GET"
    cache_ttl: "30s"
    input_headers: ["*"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/wild"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // (a) Different X-Request-Id values must still share the same cache entry
    let r1 = client
        .get(format!("{gw_url}/cached-with-rid"))
        .header("Accept", "application/json")
        .header("X-Request-Id", "req-aaa")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.headers().get("x-axle-cache").unwrap(), "MISS");

    let r2 = client
        .get(format!("{gw_url}/cached-with-rid"))
        .header("Accept", "application/json")
        .header("X-Request-Id", "req-bbb")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(
        r2.headers().get("x-axle-cache").unwrap(),
        "HIT",
        "varying X-Request-Id must not bust cache"
    );
    assert_eq!(rid_hits.load(Ordering::Relaxed), 1);

    // (b) input_headers: ["*"] must bypass caching completely
    let w1 = client
        .get(format!("{gw_url}/cached-wildcard"))
        .header("User-Agent", "agent-1")
        .send()
        .await
        .unwrap();
    assert_eq!(w1.status(), 200);
    assert!(w1.headers().get("x-axle-cache").is_none());

    let w2 = client
        .get(format!("{gw_url}/cached-wildcard"))
        .header("User-Agent", "agent-1")
        .send()
        .await
        .unwrap();
    assert_eq!(w2.status(), 200);
    assert!(w2.headers().get("x-axle-cache").is_none());
    assert_eq!(wild_hits.load(Ordering::Relaxed), 2);

    let _ = shutdown.send(());
}

/// Regression test: behind a trusted TLS-terminating LB, valid
/// X-Forwarded-Proto (http/https) and X-Forwarded-Host must be preserved; invalid proto falls back.
#[tokio::test]
async fn test_regression_trusted_proxy_preserves_xf_proto_and_host() {
    let echo_url = spawn_mock_server(|req| async move {
        let get_one = |name: &str| -> String {
            req.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let body = json!({
            "xff": get_one("x-forwarded-for"),
            "xf_proto": get_one("x-forwarded-proto"),
            "xf_host": get_one("x-forwarded-host"),
            "x_real_ip": get_one("x-real-ip"),
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    // Plain HTTP listener behind trusted proxy 127.0.0.1/32
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  trusted_proxies: ["127.0.0.1/32"]
endpoints:
  - path: "/echo"
    method: "GET"
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Valid X-Forwarded-Proto: https and X-Forwarded-Host from trusted LB are preserved
    let r1: Value = client
        .get(format!("{gw_url}/echo"))
        .header("X-Forwarded-For", "198.51.100.42")
        .header("X-Forwarded-Proto", "https")
        .header("X-Forwarded-Host", "api.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["xff"], "198.51.100.42, 127.0.0.1");
    assert_eq!(r1["x_real_ip"], "198.51.100.42");
    assert_eq!(r1["xf_proto"], "https");
    assert_eq!(r1["xf_host"], "api.example.com");

    // Invalid X-Forwarded-Proto falls back to gateway's own TLS state ("http")
    let r2: Value = client
        .get(format!("{gw_url}/echo"))
        .header("X-Forwarded-Proto", "javascript")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["xf_proto"], "http");

    let _ = shutdown.send(());
}

/// Regression test: oversized upstream responses exceeding max_body_bytes
/// must fail immediately without retrying and without tripping the circuit breaker.
#[tokio::test]
async fn test_regression_oversized_upstream_body_not_retried_or_tripping_breaker() {
    let hits = Arc::new(AtomicUsize::new(0));
    let send_large = Arc::new(AtomicUsize::new(1));

    let h = Arc::clone(&hits);
    let sl = Arc::clone(&send_large);
    let upstream_url = spawn_mock_server(move |_req| {
        let h = Arc::clone(&h);
        let sl = Arc::clone(&sl);
        async move {
            h.fetch_add(1, Ordering::Relaxed);
            let body = if sl.load(Ordering::Relaxed) == 1 {
                Bytes::from(format!(r#"{{"pad":"{}"}}"#, "x".repeat(128)))
            } else {
                Bytes::from_static(br#"{"ok":1}"#)
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(body))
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
  - path: "/bounded"
    method: "GET"
    max_body_bytes: 32
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/data"
        retries: 2
        retry_backoff: "1ms"
        circuit_breaker:
          max_errors: 1
          timeout: "5s"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Oversized body must fail once (502), NOT retry, and NOT trip circuit breaker
    let r1 = client
        .get(format!("{gw_url}/bounded"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 502);
    assert_eq!(
        hits.load(Ordering::Relaxed),
        1,
        "oversized upstream body must not be retried"
    );

    // Next normal-sized response must succeed (breaker must still be CLOSED)
    send_large.store(0, Ordering::Relaxed);
    let r2 = client
        .get(format!("{gw_url}/bounded"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r2.status(),
        200,
        "oversized upstream body must not trip circuit breaker"
    );
    assert_eq!(hits.load(Ordering::Relaxed), 2);

    let metrics = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("axle_backend_retries_total 0"));
    assert!(metrics.contains("axle_circuit_open_total 0"));

    let _ = shutdown.send(());
}

/// Regression test: long-lived streaming responses (SSE / large download / gRPC)
/// lasting longer than `server.idle_timeout + IDLE_GRACEFUL_DRAIN_CAP` must NOT be cut off.
#[tokio::test]
async fn test_regression_sse_stream_exceeding_idle_timeout() {
    // Raw HTTP/1.1 chunked SSE upstream emitting 10 events spaced 300ms apart (~3.0s total).
    // With server.idle_timeout = 200ms, the old code fired graceful_shutdown at 200ms and
    // forcibly aborted the connection at ~2.2s (losing the final events).
    let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sse_addr = sse_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = sse_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let head = "HTTP/1.1 200 OK\r\n\
                            Content-Type: text/event-stream\r\n\
                            Cache-Control: no-cache\r\n\
                            Transfer-Encoding: chunked\r\n\r\n";
                if sock.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                for i in 1..=10 {
                    let event = format!("data: event-{i}\n\n");
                    let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                    if sock.write_all(chunk.as_bytes()).await.is_err() {
                        return;
                    }
                    if i < 10 {
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            });
        }
    });

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  idle_timeout: "200ms"
  header_read_timeout: "2s"
endpoints:
  - path: "/sse"
    method: "GET"
    timeout: "10s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{sse_addr}"]
        url_pattern: "/events"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();
    let resp = client.get(format!("{gw_url}/sse")).send().await.unwrap();
    assert_eq!(resp.status(), 200);

    let full_text = resp
        .text()
        .await
        .expect("SSE stream must complete cleanly without premature EOF");
    for i in 1..=10 {
        let expected = format!("data: event-{i}\n\n");
        assert!(
            full_text.contains(&expected),
            "missing event {i} in SSE stream; got:\n{full_text}"
        );
    }

    let _ = shutdown.send(());
}

/// Regression test: slow POST body upload (~250ms delay) followed by a hanging
/// backend must still deterministically trip the circuit breaker (no outer-vs-inner timer race)
/// for both no-op passthrough and multi-backend JSON fan-out.
#[tokio::test]
async fn test_regression_slow_post_upload_still_trips_breaker_on_hanging_backend() {
    let hang_hits_noop = Arc::new(AtomicUsize::new(0));
    let hang_hits_agg = Arc::new(AtomicUsize::new(0));

    let hn = Arc::clone(&hang_hits_noop);
    let ha = Arc::clone(&hang_hits_agg);
    let upstream_url = spawn_mock_server(move |req| {
        let hn = Arc::clone(&hn);
        let ha = Arc::clone(&ha);
        async move {
            match req.uri().path() {
                "/fast" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(b"{\"fast\":true}")))
                    .unwrap(),
                "/hang-noop" => {
                    hn.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
                _ => {
                    ha.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from_static(b"{}")))
                        .unwrap()
                }
            }
        }
    })
    .await;

    // backend.timeout defaults to endpoint.timeout (500ms); client delays POST body by 250ms,
    // leaving 250ms for the hanging backend.
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/slow-post-noop"
    method: "POST"
    timeout: "500ms"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/hang-noop"
        circuit_breaker:
          max_errors: 2
          timeout: "5s"
  - path: "/slow-post-fanout"
    method: "POST"
    timeout: "500ms"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/fast"
        group: "fast"
      - hosts: ["{upstream_url}"]
        url_pattern: "/hang-agg"
        group: "slow"
        circuit_breaker:
          max_errors: 2
          timeout: "5s"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();
    let body = br#"{"x":1234}"#;
    let delay = std::time::Duration::from_millis(250);

    // (a) no-op endpoint: 2 slow-POST timeouts must open breaker -> 3rd returns 503 immediately
    assert_eq!(
        raw_slow_post_status(gw_addr, "/slow-post-noop", body, delay).await,
        504
    );
    assert_eq!(
        raw_slow_post_status(gw_addr, "/slow-post-noop", body, delay).await,
        504
    );
    assert_eq!(hang_hits_noop.load(Ordering::Relaxed), 2);
    assert_eq!(
        raw_slow_post_status(gw_addr, "/slow-post-noop", body, std::time::Duration::ZERO).await,
        503,
        "no-op breaker must be OPEN after 2 slow-POST hanging backend timeouts"
    );
    assert_eq!(hang_hits_noop.load(Ordering::Relaxed), 2);

    // (b) multi-backend JSON fan-out: 2 slow-POST timeouts must open hanging backend's breaker -> 3rd returns 503
    assert_eq!(
        raw_slow_post_status(gw_addr, "/slow-post-fanout", body, delay).await,
        504
    );
    assert_eq!(
        raw_slow_post_status(gw_addr, "/slow-post-fanout", body, delay).await,
        504
    );
    assert_eq!(hang_hits_agg.load(Ordering::Relaxed), 2);
    assert_eq!(
        raw_slow_post_status(
            gw_addr,
            "/slow-post-fanout",
            body,
            std::time::Duration::ZERO
        )
        .await,
        503,
        "fan-out breaker must be OPEN after 2 slow-POST hanging backend timeouts"
    );
    assert_eq!(hang_hits_agg.load(Ordering::Relaxed), 2);

    let _ = shutdown.send(());
}

/// Regression test: in a 2-backend fan-out endpoint with NO circuit breaker, a hanging
/// backend with `fallback` or `on_error: ignore` must still degrade cleanly to 200 within
/// the endpoint timeout (never returning 504 from an outer timeout race).
#[tokio::test]
async fn test_regression_fanout_hanging_backend_fallback_and_ignore() {
    let upstream_url = spawn_mock_server(|req| async move {
        if req.uri().path() == "/fast" {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                .unwrap()
        } else {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{\"slow\":true}")))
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
  - path: "/fanout-fallback"
    method: "GET"
    timeout: "250ms"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/fast"
        group: "primary"
      - hosts: ["{upstream_url}"]
        url_pattern: "/hang"
        group: "secondary"
        fallback:
          degraded: true
          items: []
  - path: "/fanout-ignore"
    method: "GET"
    timeout: "250ms"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/fast"
        group: "primary"
      - hosts: ["{upstream_url}"]
        url_pattern: "/hang"
        group: "secondary"
        on_error: "ignore"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // (a) Hanging backend with fallback -> 200 with primary + fallback body
    let start_fb = std::time::Instant::now();
    let r_fb = client
        .get(format!("{gw_url}/fanout-fallback"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fb.status(), 200);
    assert!(start_fb.elapsed() < std::time::Duration::from_secs(1));
    let body_fb: Value = r_fb.json().await.unwrap();
    assert_eq!(body_fb["primary"]["ok"], true);
    assert_eq!(body_fb["secondary"]["degraded"], true);
    assert_eq!(body_fb["secondary"]["items"], json!([]));

    // (b) Hanging backend with on_error: ignore -> 200 with partial body (primary only)
    let start_ig = std::time::Instant::now();
    let r_ig = client
        .get(format!("{gw_url}/fanout-ignore"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ig.status(), 200);
    assert!(start_ig.elapsed() < std::time::Duration::from_secs(1));
    let body_ig: Value = r_ig.json().await.unwrap();
    assert_eq!(body_ig["primary"]["ok"], true);
    assert!(body_ig.get("secondary").is_none());

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_admin_listen_isolates_operational_endpoints() {
    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let pub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = pub_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let yaml = format!(
        r#"
version: 1
name: "admin-iso-gw"
server:
  listen: "{pub_addr}"
  admin_listen: "{admin_addr}"
  metrics_enabled: true
  health_enabled: true
endpoints:
  - path: "/api/ping"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ping"
"#
    );

    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let state = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg).unwrap(),
    ));
    let (pub_tx, pub_rx) = tokio::sync::oneshot::channel::<()>();
    let (admin_tx, admin_rx) = tokio::sync::oneshot::channel::<()>();

    let pub_state = Arc::clone(&state);
    tokio::spawn(async move {
        let _ = axle::server::serve_with_listener(pub_listener, pub_state, None, async {
            let _ = pub_rx.await;
        })
        .await;
    });
    let admin_state = Arc::clone(&state);
    tokio::spawn(async move {
        let _ = axle::server::serve_admin_with_listener(admin_listener, admin_state, async {
            let _ = admin_rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // Public listener must NOT serve /__health or /__metrics
    let pub_health = client
        .get(format!("http://{pub_addr}/__health"))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_health.status(), 404);
    let pub_metrics = client
        .get(format!("http://{pub_addr}/__metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_metrics.status(), 404);

    // Public listener still serves configured proxy routes
    let pub_api = client
        .get(format!("http://{pub_addr}/api/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_api.status(), 200);

    // Admin listener serves /__health and /__metrics, and returns 404 for proxy routes
    let admin_health = client
        .get(format!("http://{admin_addr}/__health"))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_health.status(), 200);
    let h_json: Value = admin_health.json().await.unwrap();
    assert_eq!(h_json["gateway"], "admin-iso-gw");

    let admin_metrics = client
        .get(format!("http://{admin_addr}/__metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_metrics.status(), 200);
    let m_text = admin_metrics.text().await.unwrap();
    assert!(m_text.contains("axle_http_requests_total"));

    let admin_api = client
        .get(format!("http://{admin_addr}/api/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_api.status(), 404);

    let _ = pub_tx.send(());
    let _ = admin_tx.send(());
}

#[tokio::test]
async fn test_group3_http_semantics_and_accept_encoding() {
    let upstream_url = spawn_mock_server(|req| async move {
        let ae = req
            .headers()
            .get("accept-encoding")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let custom_hop = req
            .headers()
            .get("x-hop-req")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let keep_hdr = req
            .headers()
            .get("x-keep")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let method = req.method().as_str().to_string();

        let payload = serde_json::json!({
            "method": method,
            "accept_encoding": ae,
            "x_hop_req": custom_hop,
            "x_keep": keep_hdr,
            "padding": "x".repeat(200),
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .header("Connection", "X-Hop-Resp, keep-alive")
            .header("X-Hop-Resp", "secret-hop-value")
            .header("X-Upstream-Keep", "kept")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&payload).unwrap(),
            )))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
name: 'axle-"quoted"\test'
server:
  listen: "127.0.0.1:0"
  compression:
    enabled: true
    min_bytes: 64
    gzip: true
    brotli: true
endpoints:
  - path: "/json-ep"
    method: "GET"
    output_encoding: "json"
    input_headers: ["*"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
  - path: "/json-cached"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
  - path: "/noop-ep"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    // Disable reqwest automatic Accept-Encoding so we control the header precisely
    let client = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .build()
        .unwrap();

    // 3a: json mode strips Accept-Encoding upstream even with input_headers: ["*"]
    let r_json = client
        .get(format!("{gw_url}/json-ep"))
        .header("Accept-Encoding", "gzip")
        .header("Connection", "X-Hop-Req")
        .header("X-Hop-Req", "must-be-stripped")
        .header("X-Keep", "must-survive")
        .send()
        .await
        .unwrap();
    assert_eq!(r_json.status(), 200);
    // Compression compressed the response because we sent Accept-Encoding: gzip; decode gzip
    assert_eq!(
        r_json
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let gz_bytes = r_json.bytes().await.unwrap();
    let mut decoder = flate2::read::GzDecoder::new(gz_bytes.as_ref());
    let mut plain = String::new();
    std::io::Read::read_to_string(&mut decoder, &mut plain).unwrap();
    let body_json: Value = serde_json::from_str(&plain).unwrap();
    assert!(
        body_json["accept_encoding"].is_null(),
        "json mode must NOT forward Accept-Encoding upstream"
    );
    assert!(
        body_json["x_hop_req"].is_null(),
        "Connection-nominated request header must be stripped"
    );
    assert_eq!(body_json["x_keep"], "must-survive");

    // 3a + 3f: no-op mode still forwards Accept-Encoding, AND strips Connection-nominated headers
    // on both incoming request and upstream response
    let r_noop = client
        .get(format!("{gw_url}/noop-ep"))
        .header("Accept-Encoding", "br")
        .header("Connection", "X-Hop-Req")
        .header("X-Hop-Req", "must-be-stripped")
        .header("X-Keep", "survives")
        .send()
        .await
        .unwrap();
    assert_eq!(r_noop.status(), 200);
    assert!(
        r_noop.headers().get("x-hop-resp").is_none(),
        "Connection-nominated response header must be stripped"
    );
    assert_eq!(
        r_noop
            .headers()
            .get("x-upstream-keep")
            .and_then(|v| v.to_str().ok()),
        Some("kept")
    );
    let body_noop: Value = r_noop.json().await.unwrap();
    assert_eq!(body_noop["accept_encoding"], "br");
    assert!(body_noop["x_hop_req"].is_null());
    assert_eq!(body_noop["x_keep"], "survives");

    // 3f: Vary: Accept-Encoding added on compression-eligible response even without Accept-Encoding (MISS + HIT)
    let r_miss = client
        .get(format!("{gw_url}/json-cached"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_miss.status(), 200);
    assert!(r_miss.headers().get("content-encoding").is_none());
    assert_eq!(
        r_miss.headers().get("vary").and_then(|v| v.to_str().ok()),
        Some("Accept-Encoding")
    );
    assert_eq!(
        r_miss
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );

    let r_hit = client
        .get(format!("{gw_url}/json-cached"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_hit.status(), 200);
    assert!(r_hit.headers().get("content-encoding").is_none());
    assert_eq!(
        r_hit.headers().get("vary").and_then(|v| v.to_str().ok()),
        Some("Accept-Encoding")
    );
    assert_eq!(
        r_hit
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );

    // 3f: 405 Method Not Allowed includes Allow header
    let r_405 = client
        .post(format!("{gw_url}/json-ep"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_405.status(), 405);
    let allow = r_405
        .headers()
        .get("allow")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(allow, "GET, HEAD");

    // 3f: HEAD falls back to GET route, preserves headers, suppresses body bytes
    let r_head_json = client
        .head(format!("{gw_url}/json-ep"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_head_json.status(), 200);
    assert_eq!(
        r_head_json
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let cl: usize = r_head_json
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert!(
        cl > 200,
        "HEAD on GET json route should preserve Content-Length (got {cl})"
    );
    assert!(r_head_json.bytes().await.unwrap().is_empty());

    let r_head_noop = client
        .head(format!("{gw_url}/noop-ep"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_head_noop.status(), 200);
    assert_eq!(
        r_head_noop
            .headers()
            .get("x-upstream-keep")
            .and_then(|v| v.to_str().ok()),
        Some("kept")
    );
    assert!(r_head_noop.bytes().await.unwrap().is_empty());

    // 3f: /__health properly JSON-escapes gateway name containing quotes and backslashes
    let r_health = client
        .get(format!("{gw_url}/__health"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_health.status(), 200);
    let health_json: Value = r_health.json().await.unwrap();
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["gateway"], r#"axle-"quoted"\test"#);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_group3_in_flight_metric_recovers_on_client_disconnect() {
    let upstream_url = spawn_mock_server(|_req| async move {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"slow":true}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  health_enabled: true
  metrics_enabled: true
endpoints:
  - path: "/slow"
    method: "GET"
    timeout: "5s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/slow"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    // Send 3 requests and drop TCP connections mid-flight
    for _ in 0..3 {
        let mut s = TcpStream::connect(gw_addr).await.unwrap();
        let req = format!("GET /slow HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(s);
    }

    // Wait briefly for server tasks to detect disconnect and drop handle_request futures
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let client = reqwest::Client::new();
    let health: Value = client
        .get(format!("{gw_url}/__health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        health["in_flight"], 0,
        "in_flight gauge must return to 0 after mid-request client disconnects"
    );

    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains("axle_http_in_flight_requests 0"),
        "metrics leaked in_flight:\n{metrics_text}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_group3_sighup_reloads_tls_cert_and_reports_restart_only_fields() {
    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let cert_a =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_b =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();

    let tmp_dir = std::env::temp_dir();
    let cert_path = tmp_dir.join(format!("axle_rot_cert_{}.pem", std::process::id()));
    let key_path = tmp_dir.join(format!("axle_rot_key_{}.pem", std::process::id()));
    std::fs::write(&cert_path, cert_a.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_a.signing_key.serialize_pem()).unwrap();

    let make_yaml = |max_conns: usize, idle: &str| {
        format!(
            r#"
version: 1
server:
  listen: "127.0.0.1:0"
  max_connections: {max_conns}
  idle_timeout: "{idle}"
  tls:
    cert_path: "{}"
    key_path: "{}"
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#,
            cert_path.display(),
            key_path.display()
        )
    };

    let cfg1 = GatewayConfig::from_yaml_str(&make_yaml(100, "60s")).unwrap();
    let state_holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg1).unwrap(),
    ));
    let initial_tls = build_tls_acceptor(cfg1.server.tls.as_ref().unwrap()).unwrap();
    let tls_holder = Arc::new(ArcSwap::from_pointee(Some(initial_tls)));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();

    let sh_srv = Arc::clone(&state_holder);
    let th_srv = Arc::clone(&tls_holder);
    tokio::spawn(async move {
        let _ = axle::server::serve_with_listener_and_tls_holder(
            listener,
            sh_srv,
            th_srv,
            async move {
                let _ = rx.await;
            },
        )
        .await;
    });

    // Client trusting ONLY cert_a succeeds before rotation
    let client_a = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(cert_a.cert.pem().as_bytes()).unwrap()])
        .build()
        .unwrap();
    let r1 = client_a
        .get(format!("https://127.0.0.1:{}/ok", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);

    // Rotate cert on disk to cert_b and reload with changed restart-only server fields
    std::fs::write(&cert_path, cert_b.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_b.signing_key.serialize_pem()).unwrap();
    let cfg2 = GatewayConfig::from_yaml_str(&make_yaml(200, "30s")).unwrap();
    let restart_only =
        axle::server::reload_state_from_config_with_tls(&state_holder, Some(&tls_holder), &cfg2)
            .unwrap();
    assert!(restart_only.contains(&"server.max_connections"));
    assert!(restart_only.contains(&"server.idle_timeout"));

    // New client trusting ONLY cert_b must succeed; new client trusting ONLY cert_a must fail
    let client_b = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(cert_b.cert.pem().as_bytes()).unwrap()])
        .build()
        .unwrap();
    let r2 = client_b
        .get(format!("https://127.0.0.1:{}/ok", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);

    let fresh_client_a = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(cert_a.cert.pem().as_bytes()).unwrap()])
        .build()
        .unwrap();
    assert!(
        fresh_client_a
            .get(format!("https://127.0.0.1:{}/ok", addr.port()))
            .send()
            .await
            .is_err(),
        "new connection after TLS reload must present cert_b, not cert_a"
    );

    let _ = tx.send(());
    let _ = std::fs::remove_file(&cert_path);
    let _ = std::fs::remove_file(&key_path);
}

#[tokio::test]
async fn test_group4_fanout_short_circuit_and_large_compression() {
    let upstream_url = spawn_mock_server(|req| async move {
        match req.uri().path() {
            "/fail-fast" => Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::from_static(b"boom")))
                .unwrap(),
            "/sleep-long" => {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"slow":true}"#)))
                    .unwrap()
            }
            "/healthy-delayed" => {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                    .unwrap()
            }
            "/large-json" => {
                let big = serde_json::json!({
                    "data": "compressible-large-payload-segment-".repeat(3000)
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(serde_json::to_vec(&big).unwrap())))
                    .unwrap()
            }
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap(),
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
    min_bytes: 256
    gzip: true
    brotli: true
endpoints:
  - path: "/short-circuit"
    method: "GET"
    timeout: "3s"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/fail-fast"
        group: "a"
      - hosts: ["{upstream_url}"]
        url_pattern: "/sleep-long"
        group: "b"
  - path: "/fallback-waits"
    method: "GET"
    timeout: "2s"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/fail-fast"
        group: "a"
        fallback:
          degraded: true
      - hosts: ["{upstream_url}"]
        url_pattern: "/healthy-delayed"
        group: "b"
  - path: "/large"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/large-json"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 4b: Fatal backend failure short-circuits immediately instead of waiting for 5s sibling / 3s timeout
    let t0 = std::time::Instant::now();
    let r_sc = client
        .get(format!("{gw_url}/short-circuit"))
        .send()
        .await
        .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(r_sc.status(), 502);
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "fan-out should short-circuit fast on fatal failure (took {elapsed:?})"
    );

    // 4b: Backend with fallback does NOT short-circuit healthy sibling
    let r_fb = client
        .get(format!("{gw_url}/fallback-waits"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fb.status(), 200);
    let body_fb: Value = r_fb.json().await.unwrap();
    assert_eq!(body_fb["a"]["degraded"], true);
    assert_eq!(body_fb["b"]["ok"], true);

    // 4a: Large body (> 64 KiB) compressed via spawn_blocking offload path
    let raw_client = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .build()
        .unwrap();
    let r_big = raw_client
        .get(format!("{gw_url}/large"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_big.status(), 200);
    assert_eq!(
        r_big
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let gz_bytes = r_big.bytes().await.unwrap();
    let mut dec = flate2::read::GzDecoder::new(gz_bytes.as_ref());
    let mut out = String::new();
    std::io::Read::read_to_string(&mut dec, &mut out).unwrap();
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert!(parsed["data"].as_str().unwrap().len() > 64 * 1024);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_review_admin_listen_reload_keeps_startup_listener_behavior() {
    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let client = reqwest::Client::new();

    // (a) Started WITHOUT admin_listen: adding admin_listen via SIGHUP reload must NOT take
    // public /__health or /__metrics offline (admin listener only binds at startup).
    let pub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = pub_listener.local_addr().unwrap();

    let yaml_no_admin = format!(
        r#"
version: 1
name: "reload-ops-a"
server:
  listen: "{pub_addr}"
  health_enabled: true
  metrics_enabled: true
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );
    let cfg1 = GatewayConfig::from_yaml_str(&yaml_no_admin).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg1).unwrap(),
    ));
    let (tx1, rx1) = oneshot::channel::<()>();
    let h_srv = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(pub_listener, h_srv, None, async {
            let _ = rx1.await;
        })
        .await;
    });

    assert_eq!(
        client
            .get(format!("http://{pub_addr}/__health"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Reload with admin_listen added
    let yaml_with_admin = format!(
        r#"
version: 1
name: "reload-ops-a"
server:
  listen: "{pub_addr}"
  admin_listen: "127.0.0.1:19991"
  health_enabled: true
  metrics_enabled: true
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );
    let cfg2 = GatewayConfig::from_yaml_str(&yaml_with_admin).unwrap();
    let restart_only =
        axle::server::reload_state_from_config_with_tls(&holder, None, &cfg2).unwrap();
    assert!(restart_only.contains(&"server.admin_listen"));

    assert_eq!(
        client
            .get(format!("http://{pub_addr}/__health"))
            .send()
            .await
            .unwrap()
            .status(),
        200,
        "public /__health must stay online after SIGHUP adds admin_listen"
    );
    let _ = tx1.send(());

    // (b) Started WITH admin_listen: removing admin_listen via SIGHUP reload must NOT expose
    // /__health or /__metrics on the public listener until restart.
    let pub_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr2 = pub_listener2.local_addr().unwrap();
    let admin_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr2 = admin_listener2.local_addr().unwrap();

    let yaml_started_with_admin = format!(
        r#"
version: 1
name: "reload-ops-b"
server:
  listen: "{pub_addr2}"
  admin_listen: "{admin_addr2}"
  health_enabled: true
  metrics_enabled: true
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );
    let cfg3 = GatewayConfig::from_yaml_str(&yaml_started_with_admin).unwrap();
    let holder2 = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg3).unwrap(),
    ));
    let (tx2_pub, rx2_pub) = oneshot::channel::<()>();
    let (tx2_adm, rx2_adm) = oneshot::channel::<()>();
    let h2_pub = Arc::clone(&holder2);
    tokio::spawn(async move {
        let _ = serve_with_listener(pub_listener2, h2_pub, None, async {
            let _ = rx2_pub.await;
        })
        .await;
    });
    let h2_adm = Arc::clone(&holder2);
    tokio::spawn(async move {
        let _ = axle::server::serve_admin_with_listener(admin_listener2, h2_adm, async {
            let _ = rx2_adm.await;
        })
        .await;
    });

    assert_eq!(
        client
            .get(format!("http://{pub_addr2}/__health"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    let yaml_removed_admin = format!(
        r#"
version: 1
name: "reload-ops-b"
server:
  listen: "{pub_addr2}"
  health_enabled: true
  metrics_enabled: true
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );
    let cfg4 = GatewayConfig::from_yaml_str(&yaml_removed_admin).unwrap();
    let restart_only2 =
        axle::server::reload_state_from_config_with_tls(&holder2, None, &cfg4).unwrap();
    assert!(restart_only2.contains(&"server.admin_listen"));

    assert_eq!(
        client
            .get(format!("http://{pub_addr2}/__health"))
            .send()
            .await
            .unwrap()
            .status(),
        404,
        "public /__health must remain isolated after SIGHUP removes admin_listen until restart"
    );
    assert_eq!(
        client
            .get(format!("http://{admin_addr2}/__health"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let _ = tx2_pub.send(());
    let _ = tx2_adm.send(());
}

#[tokio::test]
async fn test_review_head_noop_preserves_upstream_content_length() {
    const PAYLOAD_LEN: usize = 3456;
    let upstream_url = spawn_mock_server(|req| async move {
        if *req.method() == hyper::Method::HEAD {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header("content-length", PAYLOAD_LEN.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header("content-length", PAYLOAD_LEN.to_string())
                .body(Full::new(Bytes::from(vec![b'A'; PAYLOAD_LEN])))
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
  - path: "/noop-get"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/file"
  - path: "/noop-any"
    method: "ANY"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/file"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // (a) HEAD falling back to GET on no-op passthrough must preserve upstream Content-Length
    let r_fallback = client
        .head(format!("{gw_url}/noop-get"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fallback.status(), 200);
    assert_eq!(
        r_fallback
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("3456"),
        "HEAD->GET fallback on no-op must preserve upstream Content-Length"
    );
    assert!(r_fallback.bytes().await.unwrap().is_empty());

    // (b) Explicit HEAD via ANY route on no-op passthrough must preserve upstream Content-Length
    let r_head = client
        .head(format!("{gw_url}/noop-any"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_head.status(), 200);
    assert_eq!(
        r_head
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("3456"),
        "real HEAD on no-op must preserve upstream Content-Length"
    );
    assert!(r_head.bytes().await.unwrap().is_empty());

    let _ = shutdown.send(());
}

/// Requests are held in memory until they are answered.
#[tokio::test]
async fn headers_and_mirrored_bodies_of_waiting_requests_are_bounded() {
    let counting = |count: &Arc<AtomicUsize>| {
        let count = Arc::clone(count);
        spawn_mock_server(move |req| {
            let count = Arc::clone(&count);
            async move {
                let _ = http_body_util::BodyExt::collect(req.into_body()).await;
                count.fetch_add(1, Ordering::SeqCst);
                Response::new(Full::new(Bytes::from_static(b"ok")))
            }
        })
    };
    let [main, mirrored] = [(); 2].map(|()| Arc::new(AtomicUsize::new(0)));
    let (backend, mirror) = (counting(&main).await, counting(&mirrored).await);
    let yaml = format!(
        r#"
version: 1
server: {{ listen: "127.0.0.1:0", timeout: "60s" }}
endpoints:
  - path: "/"
    path_type: prefix
    method: ANY
    output_encoding: "no-op"
    input_headers: ["*"]
    backends: [{{ hosts: ["{backend}"] }}]
    mirror: {{ backend: {{ hosts: ["{mirror}"] }} }}
"#
    );
    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();
    let status = async |request: String| {
        let mut stream = TcpStream::connect(gw_addr).await.unwrap();
        let _ = stream.write_all(request.as_bytes()).await;
        let mut answer = [0; 12];
        stream.read_exact(&mut answer).await.unwrap();
        String::from_utf8_lossy(&answer[9..]).to_string()
    };
    let with_headers = |kib: usize| {
        let headers = (0..kib).map(|i| format!("x-{i:03}: {}\r\n", "v".repeat(1015)));
        let headers: String = headers.collect();
        format!("GET / HTTP/1.1\r\nhost: a\r\n{headers}\r\n")
    };
    assert_eq!(status(with_headers(60)).await, "200");
    assert_eq!(status(with_headers(130)).await, "431");

    let mirrors = async |expected: usize| {
        for _ in 0..200 {
            if mirrored.load(Ordering::SeqCst) == expected {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("{} instead of {expected}", mirrored.load(Ordering::SeqCst));
    };
    let post = "POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 2000\r\n\r\n".to_string();
    let post = post + &"b".repeat(2000);
    mirrors(1).await;
    assert_eq!(status(post.clone()).await, "200");
    mirrors(2).await;

    // Uploads that take all of the room, although none of them is complete.
    let head = "POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 1048576\r\n\r\nb";
    let mut uploads = Vec::new();
    for _ in 0..32 {
        let mut stream = TcpStream::connect(gw_addr).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        uploads.push(stream);
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(status(post.clone()).await, "200");
    assert_eq!(main.load(Ordering::SeqCst), 3);
    drop(uploads);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(mirrored.load(Ordering::SeqCst), 2, "one was only answered");
    assert_eq!(status(post).await, "200");
    mirrors(3).await;
    let _ = shutdown.send(());
}

/// Neither bodies that cannot be mirrored nor clients that send slowly keep others from being mirrored.
#[tokio::test]
async fn uploads_do_not_turn_off_mirroring() {
    let mirrored = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&mirrored);
    let mirror = spawn_mock_server(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        async { Response::new(Full::new(Bytes::from_static(b"ok"))) }
    })
    .await;
    // Reads all of a request, and only answers those for `/`.
    let backend = spawn_mock_server(|req| async move {
        let is_slow = req.uri().path() == "/wait";
        let _ = http_body_util::BodyExt::collect(req.into_body()).await;
        if is_slow {
            std::future::pending::<()>().await;
        }
        Response::new(Full::new(Bytes::from_static(b"ok")))
    })
    .await;
    let yaml = format!(
        r#"
version: 1
server: {{ listen: "127.0.0.1:0", timeout: "60s", max_body_bytes: 10485760 }}
endpoints:
  - path: "/"
    path_type: prefix
    method: ANY
    output_encoding: "no-op"
    backends: [{{ hosts: ["{backend}"] }}]
    mirror: {{ backend: {{ hosts: ["{mirror}"] }} }}
"#
    );
    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();
    let send = async |request: &str| {
        let mut stream = TcpStream::connect(gw_addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream
    };
    let is_mirrored = async || {
        let before = mirrored.load(Ordering::SeqCst);
        let post = "POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 4\r\n\r\nbody";
        let mut answer = [0; 12];
        send(post).await.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"HTTP/1.1 200");
        for _ in 0..100 {
            if mirrored.load(Ordering::SeqCst) > before {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    };
    assert!(is_mirrored().await);

    // It could be larger than what is mirrored, and nobody knows before all of it is there.
    let chunked = "POST /wait HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n";
    let mut open = Vec::new();
    for _ in 0..40 {
        open.push(send(chunked).await);
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(is_mirrored().await);

    let slow = "POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 1000\r\n\r\nb";
    for _ in 0..270 {
        open.push(send(slow).await);
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(is_mirrored().await);
    let _ = shutdown.send(());
}
