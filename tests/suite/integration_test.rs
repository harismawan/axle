use crate::common::{build_insecure_tls_connector, spawn_mock_server, start_gateway, TestCa};
use arc_swap::ArcSwap;
use axle::config::{interpolate_env_with, GatewayConfig, TlsConfig};
use axle::proxy::l7::GatewayState;
use axle::server::{build_tls_acceptor, reload_state_from_config, serve_with_listener};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use http::header::{HeaderValue, CONTENT_ENCODING, CONTENT_TYPE};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::PrivateKey;
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Start an Axle gateway on an ephemeral local port and return `(base_url, holder, shutdown_tx)`.
async fn start_gateway_with_holder(
    yaml: &str,
) -> (String, Arc<ArcSwap<GatewayState>>, oneshot::Sender<()>) {
    let (url, tx, holder) = crate::common::start_gateway_with_holder(yaml).await;
    (url, holder, tx)
}

#[tokio::test]
async fn test_fanout_aggregation_transform_and_graceful_degradation() {
    let users_url = spawn_mock_server(|req| async move {
        let path = req.uri().path().to_string();
        let body = json!({
            "data": {
                "id": 42,
                "name": "Budi",
                "email": "budi@example.com",
                "secret_token": "should-not-leak",
                "path_seen": path
            }
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    let orders_url = spawn_mock_server(|req| async move {
        let query = req.uri().query().unwrap_or("").to_string();
        let body = json!([
            { "order_id": 101, "query_seen": query },
            { "order_id": 102, "query_seen": query }
        ]);
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    let broken_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from_static(b"boom")))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
name: test-gw
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
endpoints:
  - path: "/v1/dashboard/{{id}}"
    method: "GET"
    input_query_strings: ["lang"]
    response_headers:
      X-Gateway: "axle-test"
    backends:
      - hosts: ["{users_url}"]
        url_pattern: "/users/{{id}}"
        group: "profile"
        target: "data"
        allow: ["id", "name", "email"]
        mapping:
          email: "contact_email"
      - hosts: ["{orders_url}"]
        url_pattern: "/orders?user={{id}}"
        group: "orders"
        is_collection: true
      - hosts: ["{broken_url}"]
        url_pattern: "/recommendations"
        group: "recs"
        on_error: "ignore"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("{gw_url}/v1/dashboard/42?lang=id&ignored=1"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-gateway").unwrap(),
        &HeaderValue::from_static("axle-test")
    );

    let json: Value = resp.json().await.unwrap();
    assert_eq!(json["profile"]["id"], 42);
    assert_eq!(json["profile"]["name"], "Budi");
    assert_eq!(json["profile"]["contact_email"], "budi@example.com");
    assert!(json["profile"].get("email").is_none());
    assert!(json["profile"].get("secret_token").is_none());

    assert_eq!(json["orders"]["collection"].as_array().unwrap().len(), 2);
    assert_eq!(
        json["orders"]["collection"][0]["query_seen"],
        "user=42&lang=id"
    );
    // Broken backend with on_error: ignore is omitted gracefully
    assert!(json.get("recs").is_none());

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_noop_passthrough_and_round_robin_lb() {
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));

    let ha = Arc::clone(&hits_a);
    let host_a = spawn_mock_server(move |req| {
        let ha = Arc::clone(&ha);
        async move {
            ha.fetch_add(1, Ordering::Relaxed);
            let uri = req.uri().to_string();
            Response::builder()
                .status(StatusCode::CREATED)
                .header("X-Backend", "A")
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from(format!("from-A:{uri}"))))
                .unwrap()
        }
    })
    .await;

    let hb = Arc::clone(&hits_b);
    let host_b = spawn_mock_server(move |req| {
        let hb = Arc::clone(&hb);
        async move {
            hb.fetch_add(1, Ordering::Relaxed);
            let uri = req.uri().to_string();
            Response::builder()
                .status(StatusCode::CREATED)
                .header("X-Backend", "B")
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from(format!("from-B:{uri}"))))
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
  - path: "/raw/{{*rest}}"
    method: "ANY"
    output_encoding: "no-op"
    input_headers: ["*"]
    input_query_strings: ["*"]
    backends:
      - hosts: ["{host_a}", "{host_b}"]
        url_pattern: "/{{rest}}"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    let r1 = client
        .get(format!("{gw_url}/raw/hello/world?foo=bar"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 201);
    assert_eq!(r1.headers().get("x-backend").unwrap(), "A");
    assert_eq!(r1.text().await.unwrap(), "from-A:/hello/world?foo=bar");

    let r2 = client
        .get(format!("{gw_url}/raw/hello/world?foo=bar"))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 201);
    assert_eq!(r2.headers().get("x-backend").unwrap(), "B");
    assert_eq!(r2.text().await.unwrap(), "from-B:/hello/world?foo=bar");

    assert_eq!(hits_a.load(Ordering::Relaxed), 1);
    assert_eq!(hits_b.load(Ordering::Relaxed), 1);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_auth_jwt_claim_propagation_and_api_key() {
    let echo_url = spawn_mock_server(|req| async move {
        let user_id = req
            .headers()
            .get("x-user-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let role = req
            .headers()
            .get("x-user-role")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = json!({ "user_id": user_id, "role": role });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    let secret = "test-jwt-super-secret-0123456789ab";
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/jwt-protected"
    method: "GET"
    auth:
      jwt:
        secret: "{secret}"
        algorithm: "HS256"
        propagate_claims:
          sub: "X-User-Id"
          role: "X-User-Role"
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"
  - path: "/key-protected"
    method: "GET"
    auth:
      api_key:
        header: "X-API-Key"
        keys: ["secret-123"]
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Missing JWT -> 401
    let res = client
        .get(format!("{gw_url}/jwt-protected"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);

    // Valid JWT -> 200 + claims propagated
    #[derive(Serialize)]
    struct Claims {
        sub: String,
        role: String,
        exp: usize,
    }
    let token = encode(
        &Header::default(),
        &Claims {
            sub: "usr_99".into(),
            role: "admin".into(),
            exp: 4_102_444_800, // year 2100
        },
        &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
    )
    .unwrap();

    let res = client
        .get(format!("{gw_url}/jwt-protected"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let payload: Value = res.json().await.unwrap();
    assert_eq!(payload["user_id"], "usr_99");
    assert_eq!(payload["role"], "admin");

    // API Key test
    let bad = client
        .get(format!("{gw_url}/key-protected"))
        .header("X-API-Key", "wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);

    let ok = client
        .get(format!("{gw_url}/key-protected"))
        .header("X-API-Key", "secret-123")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_rate_limit_circuit_breaker_cache_cors_and_ops() {
    let fail_mode = Arc::new(AtomicUsize::new(1));
    let backend_hits = Arc::new(AtomicUsize::new(0));

    let fm = Arc::clone(&fail_mode);
    let bh = Arc::clone(&backend_hits);
    let upstream_url = spawn_mock_server(move |req| {
        let fm = Arc::clone(&fm);
        let bh = Arc::clone(&bh);
        async move {
            bh.fetch_add(1, Ordering::Relaxed);
            if req.uri().path() == "/flaky" && fm.load(Ordering::Relaxed) == 1 {
                return Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"fail")))
                    .unwrap();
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
name: ops-gw
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
  health_enabled: true
cors:
  allow_origins: ["*"]
  allow_methods: ["GET", "OPTIONS"]
endpoints:
  - path: "/limited"
    method: "GET"
    rate_limit:
      per_second: 1
      burst: 2
      strategy: "global"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
  - path: "/cached"
    method: "GET"
    cache_ttl: "5s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
  - path: "/cb"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/flaky"
        circuit_breaker:
          max_errors: 2
          timeout: "150ms"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Rate limiter (burst = 2)
    assert_eq!(
        client
            .get(format!("{gw_url}/limited"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/limited"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/limited"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    // 2. Response Cache
    let hits_before = backend_hits.load(Ordering::Relaxed);
    let c1 = client.get(format!("{gw_url}/cached")).send().await.unwrap();
    assert_eq!(c1.status(), 200);
    assert_eq!(c1.headers().get("x-axle-cache").unwrap(), "MISS");

    let c2 = client.get(format!("{gw_url}/cached")).send().await.unwrap();
    assert_eq!(c2.status(), 200);
    assert_eq!(c2.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(backend_hits.load(Ordering::Relaxed), hits_before + 1);

    // 3. Circuit Breaker (2 errors -> open -> short-circuit -> recover after timeout)
    let hits_before_cb = backend_hits.load(Ordering::Relaxed);
    assert_eq!(
        client
            .get(format!("{gw_url}/cb"))
            .send()
            .await
            .unwrap()
            .status(),
        502
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/cb"))
            .send()
            .await
            .unwrap()
            .status(),
        502
    );
    // Now circuit is OPEN: returns 503 without touching upstream
    assert_eq!(
        client
            .get(format!("{gw_url}/cb"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(backend_hits.load(Ordering::Relaxed), hits_before_cb + 2);

    // Recover upstream and wait for breaker timeout
    fail_mode.store(0, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        client
            .get(format!("{gw_url}/cb"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 4. CORS preflight
    let preflight = client
        .request(reqwest::Method::OPTIONS, format!("{gw_url}/cached"))
        .header("Origin", "https://app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), 204);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );

    // 5. Health & Metrics endpoints
    let health: Value = client
        .get(format!("{gw_url}/__health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["gateway"], "ops-gw");

    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("axle_http_requests_total"));
    assert!(metrics_text.contains("axle_rate_limited_total 1"));
    assert!(metrics_text.contains("axle_circuit_open_total 1"));
    assert!(metrics_text.contains("axle_cache_requests_total{result=\"hit\"} 1"));

    let _ = shutdown.send(());
}

#[test]
fn test_config_validation_and_env_interpolation() {
    let rendered = interpolate_env_with(
        "host: ${AXLE_TEST_HOST} fallback: ${AXLE_MISSING:-default_val}",
        |name| match name {
            "AXLE_TEST_HOST" => Some("http://127.0.0.1:9999".to_string()),
            _ => None,
        },
    );
    assert_eq!(
        rendered,
        "host: http://127.0.0.1:9999 fallback: default_val"
    );

    // no-op with 2 backends must fail validation
    let bad_yaml = r#"
version: 1
endpoints:
  - path: "/bad"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
      - hosts: ["http://127.0.0.1:9002"]
        url_pattern: "/b"
"#;
    let err = GatewayConfig::from_yaml_str(bad_yaml).unwrap_err();
    assert!(err.to_string().contains("no-op"));

    // malformed dot-notation field path must fail validation
    let bad_dot_yaml = r#"
version: 1
endpoints:
  - path: "/bad-path"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
        allow: ["address..city"]
        mapping:
          ".email": "contact."
"#;
    let err = GatewayConfig::from_yaml_str(bad_dot_yaml).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("address..city"));
    assert!(msg.contains(".email"));
    assert!(msg.contains("contact."));
}

#[tokio::test]
async fn test_nested_allow_deny_and_mapping() {
    let upstream_url = spawn_mock_server(|_req| async move {
        let body = json!({
            "id": 7,
            "email": "siti@example.com",
            "password_hash": "super-secret",
            "address": {
                "city": "Bandung",
                "street": "Jl. Braga",
                "geo": {
                    "lat": -6.9175,
                    "lng": 107.6191
                }
            },
            "items": [
                { "sku": "A1", "name": "Kopi", "internal_cost": 5000 },
                { "sku": "B2", "name": "Teh", "internal_cost": 3000 }
            ]
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/nested-allow"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/user"
        allow:
          - "id"
          - "email"
          - "address.city"
          - "address.geo.lat"
          - "items.name"
        mapping:
          email: "contact.email"
          address.city: "city"
          address.geo.lat: "location.latitude"
  - path: "/nested-deny"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/user"
        deny:
          - "password_hash"
          - "address.street"
          - "address.geo.lng"
          - "items.internal_cost"
        mapping:
          address.geo.lat: "address.geo.latitude"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Nested allow + nested mapping (flat->nested, nested->flat, nested->nested, prune empty parent)
    let r1: Value = client
        .get(format!("{gw_url}/nested-allow"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r1["id"], 7);
    assert_eq!(r1["contact"]["email"], "siti@example.com");
    assert_eq!(r1["city"], "Bandung");
    assert_eq!(r1["location"]["latitude"], -6.9175);
    assert!(r1.get("email").is_none());
    assert!(r1.get("password_hash").is_none());
    // Both allowed children of `address` were moved out, so empty `address` was pruned
    assert!(r1.get("address").is_none());
    // Array of objects filtered via `items.name`
    assert_eq!(r1["items"], json!([{ "name": "Kopi" }, { "name": "Teh" }]));

    // 2. Nested deny + in-place nested rename
    let r2: Value = client
        .get(format!("{gw_url}/nested-deny"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r2["id"], 7);
    assert!(r2.get("password_hash").is_none());
    assert_eq!(r2["address"]["city"], "Bandung");
    assert!(r2["address"].get("street").is_none());
    assert_eq!(r2["address"]["geo"]["latitude"], -6.9175);
    assert!(r2["address"]["geo"].get("lat").is_none());
    assert!(r2["address"]["geo"].get("lng").is_none());
    assert_eq!(
        r2["items"],
        json!([
            { "sku": "A1", "name": "Kopi" },
            { "sku": "B2", "name": "Teh" }
        ])
    );

    let _ = shutdown.send(());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn bench_local_throughput() {
    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"id":1,"name":"Axle","role":"gateway","secret":"drop"}"#,
            )))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  pool_max_idle_per_host: 256
endpoints:
  - path: "/noop"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/data"
  - path: "/agg"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/a"
        group: "a"
        deny: ["secret"]
      - hosts: ["{upstream_url}"]
        url_pattern: "/b"
        group: "b"
        deny: ["secret"]
  - path: "/cached"
    method: "GET"
    cache_ttl: "30s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/data"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(128)
        .build()
        .unwrap();

    // Warmup
    for path in ["/noop", "/agg", "/cached"] {
        let _ = client.get(format!("{gw_url}{path}")).send().await.unwrap();
    }

    let concurrency = 32usize;
    let per_worker = 500usize;
    let total = concurrency * per_worker;

    for (label, path) in [
        ("no-op passthrough", "/noop"),
        ("2-backend JSON fan-out", "/agg"),
        ("in-memory cached GET", "/cached"),
    ] {
        let start = std::time::Instant::now();
        let mut handles = Vec::with_capacity(concurrency);
        for _ in 0..concurrency {
            let c = client.clone();
            let url = format!("{gw_url}{path}");
            handles.push(tokio::spawn(async move {
                for _ in 0..per_worker {
                    let resp = c.get(&url).send().await.unwrap();
                    assert_eq!(resp.status(), 200);
                    let _ = resp.bytes().await.unwrap();
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let elapsed = start.elapsed();
        let rps = total as f64 / elapsed.as_secs_f64();
        println!(
            "[BENCH] {label:<24}: {total} reqs in {:.3}s => {:.0} req/s (avg {:.2} ms/req @ {concurrency} conc)",
            elapsed.as_secs_f64(),
            rps,
            elapsed.as_secs_f64() * 1000.0 * concurrency as f64 / total as f64
        );
    }

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_trusted_proxies_retry_failover_fallback_compression_request_id_and_metrics() {
    let healthy_url = spawn_mock_server(|req| async move {
        let req_id = req
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        // Large repetitive payload so compression triggers cleanly
        let big = "axle-gateway-fast-".repeat(120);
        let body = json!({
            "ok": true,
            "req_id_seen": req_id,
            "payload": big
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    let dead_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from_static(b"upstream dead")))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  trusted_proxies: ["127.0.0.1/32"]
  request_id_header: "X-Request-Id"
  compression:
    enabled: true
    min_bytes: 128
    gzip: true
    brotli: true
endpoints:
  - path: "/resilient"
    method: "GET"
    rate_limit:
      per_second: 1
      burst: 1
      strategy: "ip"
    backends:
      - hosts: ["{dead_url}", "{healthy_url}"]
        url_pattern: "/data"
        group: "primary"
        retries: 1
        retry_backoff: "1ms"
      - hosts: ["{dead_url}"]
        url_pattern: "/down"
        group: "secondary"
        fallback:
          items: []
          degraded: true
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    // Disable auto decompression on raw_client so we can inspect Content-Encoding header directly
    let raw_client = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .build()
        .unwrap();
    let auto_client = reqwest::Client::new();

    // 1. Real client IP via X-Forwarded-For (IP 10.1.1.1 gets 1 burst, IP 10.1.1.2 gets separate bucket)
    let r1 = auto_client
        .get(format!("{gw_url}/resilient"))
        .header("X-Forwarded-For", "203.0.113.10, 127.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    let generated_rid = r1
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    assert!(!generated_rid.is_empty());

    let body: Value = r1.json().await.unwrap();
    assert_eq!(body["primary"]["ok"], true);
    assert_eq!(body["primary"]["req_id_seen"], generated_rid);
    assert_eq!(body["secondary"]["degraded"], true);
    assert_eq!(body["secondary"]["items"], json!([]));

    // Second request from same client IP 203.0.113.10 -> 429
    let r2 = auto_client
        .get(format!("{gw_url}/resilient"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 429);

    // Request from a DIFFERENT client IP 203.0.113.20 -> succeeds & tests Brotli compression!
    let r3 = raw_client
        .get(format!("{gw_url}/resilient"))
        .header("X-Forwarded-For", "203.0.113.20")
        .header("Accept-Encoding", "gzip, br")
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 200);
    assert_eq!(r3.headers().get(CONTENT_ENCODING).unwrap(), "br");

    // Request from third IP 203.0.113.30 requesting gzip only
    let r4 = raw_client
        .get(format!("{gw_url}/resilient"))
        .header("X-Forwarded-For", "203.0.113.30")
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 200);
    assert_eq!(r4.headers().get(CONTENT_ENCODING).unwrap(), "gzip");

    // Verify per-endpoint & retry metrics in /__metrics
    let metrics = auto_client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics
        .contains("axle_endpoint_requests_total{endpoint=\"GET /resilient\",class=\"2xx\"} 3"));
    assert!(metrics
        .contains("axle_endpoint_requests_total{endpoint=\"GET /resilient\",class=\"4xx\"} 1"));
    assert!(metrics.contains("axle_backend_retries_total"));

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_jwks_rs256_auth() {
    // Generate a real 2048-bit RSA keypair for JWKS testing
    let mut rng = rand::rng();
    let priv_key = PrivateKey::new(&mut rng, 2048).unwrap();
    let priv_pem = priv_key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();

    let n_b64 = URL_SAFE_NO_PAD.encode(priv_key.n().as_ref().to_be_bytes_trimmed_vartime());
    let e_b64 = URL_SAFE_NO_PAD.encode(priv_key.e().to_be_bytes_trimmed_vartime());

    let jwks_doc = json!({
        "keys": [{
            "kty": "RSA",
            "kid": "key-2026",
            "alg": "RS256",
            "use": "sig",
            "n": n_b64,
            "e": e_b64
        }]
    });
    let jwks_bytes = Bytes::from(serde_json::to_vec(&jwks_doc).unwrap());

    let jwks_url = spawn_mock_server(move |_req| {
        let data = jwks_bytes.clone();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(data))
                .unwrap()
        }
    })
    .await;

    let echo_url = spawn_mock_server(|req| async move {
        let sub = req
            .headers()
            .get("x-jwks-sub")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&json!({ "sub": sub })).unwrap(),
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
  - path: "/jwks-secure"
    method: "GET"
    auth:
      jwt:
        jwks_url: "{jwks_url}/.well-known/jwks.json"
        jwks_refresh_interval: "1m"
        algorithm: "RS256"
        propagate_claims:
          sub: "X-Jwks-Sub"
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    #[derive(Serialize)]
    struct Claims {
        sub: String,
        exp: usize,
    }
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("key-2026".to_string());
    let token = encode(
        &header,
        &Claims {
            sub: "jwks_user_1".into(),
            exp: 4_102_444_800,
        },
        &EncodingKey::from_rsa_pem(priv_pem.as_bytes()).unwrap(),
    )
    .unwrap();

    let resp = client
        .get(format!("{gw_url}/jwks-secure"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["sub"], "jwks_user_1");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_websocket_upgrade_passthrough() {
    // Raw TCP upstream that completes an HTTP 101 WebSocket handshake and echoes bytes back
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = ws_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 101 Switching Protocols\r\n\
                        Upgrade: websocket\r\n\
                        Connection: Upgrade\r\n\
                        Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;

            // Echo payload over upgraded full-duplex stream
            let mut msg = [0u8; 64];
            if let Ok(n) = sock.read(&mut msg).await {
                let _ = sock.write_all(&msg[..n]).await;
            }
        }
    });

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/ws/{{*rest}}"
    method: "ANY"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["http://{ws_addr}"]
        url_pattern: "/{{rest}}"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(gw_addr).await.unwrap();

    let upgrade_req = format!(
        "GET /ws/chat HTTP/1.1\r\n\
         Host: {gw_addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(upgrade_req.as_bytes()).await.unwrap();

    let mut head = vec![0u8; 1024];
    let n = stream.read(&mut head).await.unwrap();
    let head_str = String::from_utf8_lossy(&head[..n]);
    assert!(head_str.starts_with("HTTP/1.1 101"), "got: {head_str}");

    // Send data across the upgraded tunnel and verify echo
    stream.write_all(b"ping-axle-ws").await.unwrap();
    let mut echoed = [0u8; 12];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping-axle-ws");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_tls_termination_and_hot_reload() {
    let upstream_v1 = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{\"ver\":1}")))
            .unwrap()
    })
    .await;

    let upstream_v2 = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{\"ver\":2}")))
            .unwrap()
    })
    .await;

    // Generate self-signed cert for localhost/127.0.0.1
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let tmp_dir = std::env::temp_dir();
    let cert_path = tmp_dir.join(format!("axle_test_cert_{}.pem", std::process::id()));
    let key_path = tmp_dir.join(format!("axle_test_key_{}.pem", std::process::id()));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let yaml_v1 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  tls:
    cert_path: "{}"
    key_path: "{}"
endpoints:
  - path: "/ver"
    method: "GET"
    backends:
      - hosts: ["{upstream_v1}"]
        url_pattern: "/v"
"#,
        cert_path.display(),
        key_path.display()
    );

    let cfg_v1 = GatewayConfig::from_yaml_str(&yaml_v1).unwrap();
    let tls_acceptor = build_tls_acceptor(&TlsConfig {
        cert_path: cert_path.display().to_string(),
        key_path: key_path.display().to_string(),
        certificates: Vec::new(),
        client_auth: None,
        ..Default::default()
    })
    .unwrap();
    let state = GatewayState::from_config(&cfg_v1).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();

    let h = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, h, Some(tls_acceptor), async move {
            let _ = rx.await;
        })
        .await;
    });

    let https_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();

    // Verify HTTPS v1
    let r1: Value = https_client
        .get(format!("https://{addr}/ver"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["ver"], 1);

    // Hot-reload config to v2 without restarting server!
    let yaml_v2 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/ver"
    method: "GET"
    backends:
      - hosts: ["{upstream_v2}"]
        url_pattern: "/v"
"#
    );
    let cfg_v2 = GatewayConfig::from_yaml_str(&yaml_v2).unwrap();
    reload_state_from_config(&holder, &cfg_v2).unwrap();

    // Verify HTTPS immediately serves v2 and metrics kept reload counter = 1
    let r2: Value = https_client
        .get(format!("https://{addr}/ver"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["ver"], 2);

    let metrics = https_client
        .get(format!("https://{addr}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("axle_config_reloads_total 1"));

    let _ = tx.send(());
    let _ = std::fs::remove_file(cert_path);
    let _ = std::fs::remove_file(key_path);
}

#[tokio::test]
async fn test_global_defaults_and_per_endpoint_overrides() {
    let echo_url = spawn_mock_server(|req| async move {
        let custom = req
            .headers()
            .get("x-custom")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let big = "override-compression-test-".repeat(40);
        let body = json!({ "ok": true, "x_custom": custom, "pad": big });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  max_body_bytes: 16
  compression:
    enabled: true
    min_bytes: 64
    gzip: true
    brotli: false
cors:
  allow_origins: ["*"]
rate_limit:
  per_second: 1
  burst: 1
  strategy: "global"
auth:
  api_key:
    header: "X-API-Key"
    keys: ["global-key"]
input_headers: ["X-Custom"]
response_headers:
  X-Global: "yes"
  X-Shared: "from-global"
endpoints:
  # 1. Inherits ALL global defaults
  - path: "/default"
    method: "POST"
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"

  # 2. Overrides auth/rate_limit/cors/compression/max_body_bytes/response_headers/input_headers
  - path: "/public-override"
    method: "POST"
    max_body_bytes: 4096
    access_log: true
    auth:
      disabled: true
    rate_limit:
      per_second: 100
      burst: 10
      strategy: "global"
    cors:
      allow_origins: ["https://allowed.example.com"]
    compression:
      enabled: false
    input_headers: []
    response_headers:
      X-Shared: "from-endpoint"
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"

  # 3. Explicitly disables global CORS & rate_limit & auth
  - path: "/no-cors"
    method: "GET"
    max_body_bytes: 4096
    auth:
      disabled: true
    rate_limit:
      disabled: true
    cors:
      disabled: true
    backends:
      - hosts: ["{echo_url}"]
        url_pattern: "/echo"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let raw_client = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .build()
        .unwrap();

    // 1. /default inherits global auth -> missing key rejected (401)
    let unauth = raw_client
        .post(format!("{gw_url}/default"))
        .body("hi")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // 2. /public-override disables global auth, allows larger body (32 bytes > global 16),
    //    allows higher burst than global burst=1, disables compression, overrides CORS & headers!
    let payload_32 = "0123456789abcdef0123456789abcdef";
    for i in 0..3 {
        let resp = raw_client
            .post(format!("{gw_url}/public-override"))
            .header("Origin", "https://allowed.example.com")
            .header("Accept-Encoding", "gzip")
            .header("X-Custom", "should-not-forward")
            .body(payload_32)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "iteration {i} should bypass global burst=1"
        );
        // Compression disabled on endpoint
        assert!(resp.headers().get(CONTENT_ENCODING).is_none());
        // Overridden CORS
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "https://allowed.example.com"
        );
        // Merged response headers: X-Global inherited, X-Shared overridden
        assert_eq!(resp.headers().get("x-global").unwrap(), "yes");
        assert_eq!(resp.headers().get("x-shared").unwrap(), "from-endpoint");

        let json: Value = resp.json().await.unwrap();
        // input_headers overridden to [] so X-Custom was not forwarded
        assert_eq!(json["x_custom"], "");
    }

    // 3. /default enforces global max_body_bytes=16 -> 413 Payload Too Large
    // (wait: global rate_limit burst=1 was already consumed by the 401 above? Yes! Let's check /no-cors first!)
    // Actually /default should also test global compression & inherited input_headers on fresh burst or wait:
    // Let's verify /no-cors has NO CORS headers on GET and OPTIONS preflight and NO rate limit!
    for _ in 0..3 {
        let resp = raw_client
            .get(format!("{gw_url}/no-cors"))
            .header("Origin", "https://any.example.com")
            .header("Accept-Encoding", "gzip")
            .header("X-Custom", "forwarded-val")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        // Inherited global compression (gzip)
        assert_eq!(resp.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    }

    // OPTIONS preflight on /no-cors must NOT return CORS headers (since cors.disabled: true)
    let opt = raw_client
        .request(reqwest::Method::OPTIONS, format!("{gw_url}/no-cors"))
        .header("Origin", "https://any.example.com")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert!(opt.headers().get("access-control-allow-origin").is_none());

    // OPTIONS preflight on /public-override uses its overridden CORS origin
    let opt2 = raw_client
        .request(
            reqwest::Method::OPTIONS,
            format!("{gw_url}/public-override"),
        )
        .header("Origin", "https://allowed.example.com")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(opt2.status(), 204);
    assert_eq!(
        opt2.headers().get("access-control-allow-origin").unwrap(),
        "https://allowed.example.com"
    );

    // Wait 1.1s so global rate_limit refills 1 token, then verify /default enforces global max_body_bytes=16
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let too_big = raw_client
        .post(format!("{gw_url}/default"))
        .header("X-API-Key", "global-key")
        .body(payload_32)
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), 413);
    assert_eq!(
        too_big
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );

    let _ = shutdown.send(());
}

/// Regression test for Issue 1: client-sent claim target headers and backend extra_headers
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

/// Regression test for Issue 2: cache must bypass authenticated endpoints, never store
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

/// Send a raw HTTP/1.1 GET without client-side URL normalization and return the HTTP status code.
async fn raw_http_get_status(gw_addr: &str, raw_target: &str) -> u16 {
    let mut stream = TcpStream::connect(gw_addr).await.unwrap();
    let req = format!("GET {raw_target} HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let status_line = text.lines().next().unwrap_or("");
    status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

/// Regression test for Issue 3: dot-segments (raw and percent-encoded) and encoded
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

/// Regression test for Issue 4: params rendered into query templates must be percent-encoded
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

/// Regression test for Issue 5: client-supplied X-Forwarded-*, X-Real-IP, and Forwarded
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

/// Regression test for Issue 6: hanging backend where backend.timeout == endpoint.timeout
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

/// Regression test for Issue 7: Slowloris header timeout, TLS handshake timeout,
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

/// Regression test for Review Fix 1: client disconnects while upstream is still processing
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

/// Regression test for Review Fix 2: idle TCP sockets that never send a byte and idle HTTP/2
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

/// Regression test for Review Fix 3: matrix-parameter dot-segments (`..;`, `.;`, `..;x`,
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

/// Regression test for Review Fix 4: cache key must exclude request_id_header so endpoints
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

/// Regression test for Review Fix 5: behind a trusted TLS-terminating LB, valid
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

/// Regression test for Review Fix 6: oversized upstream responses exceeding max_body_bytes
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

/// Regression test for Blocker 1: long-lived streaming responses (SSE / large download / gRPC)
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

/// Send a POST request whose body is delayed by `body_delay` after headers, returning HTTP status.
async fn raw_slow_post_status(
    gw_addr: &str,
    path: &str,
    body: &[u8],
    body_delay: std::time::Duration,
) -> u16 {
    let mut stream = TcpStream::connect(gw_addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {gw_addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    tokio::time::sleep(body_delay).await;
    stream.write_all(body).await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    text.lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

/// Regression test for Issue 2: slow POST body upload (~250ms delay) followed by a hanging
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

#[tokio::test]
async fn test_item2_keepalive_sees_reload_and_does_not_pin_old_state() {
    let up_v1 = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"v":1}"#)))
            .unwrap()
    })
    .await;
    let up_v2 = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"v":2}"#)))
            .unwrap()
    })
    .await;

    let make_yaml = |up: &str| {
        format!(
            r#"
version: 1
server:
  listen: "127.0.0.1:0"
  idle_timeout: "30s"
endpoints:
  - path: "/ver"
    method: "GET"
    backends:
      - hosts: ["{up}"]
        url_pattern: "/ver"
"#
        )
    };

    let cfg1 = GatewayConfig::from_yaml_str(&make_yaml(&up_v1)).unwrap();
    let state1 = Arc::new(GatewayState::from_config(&cfg1).unwrap());
    let weak_v1 = Arc::downgrade(&state1);
    let holder = Arc::new(ArcSwap::new(state1));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let h_srv = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, h_srv, None, async {
            let _ = rx.await;
        })
        .await;
    });

    // Reuse one persistent HTTP/1.1 keep-alive connection across the reload
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(1)
        .build()
        .unwrap();
    let r1: Value = client
        .get(format!("http://{addr}/ver"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["v"], 1);

    // Reload to v2 while the keep-alive connection stays open and idle
    let cfg2 = GatewayConfig::from_yaml_str(&make_yaml(&up_v2)).unwrap();
    reload_state_from_config(&holder, &cfg2).unwrap();

    // Idle keep-alive connection must NOT pin old GatewayState v1
    assert!(
        weak_v1.upgrade().is_none(),
        "idle keep-alive connection must not pin old GatewayState after reload"
    );

    // Next request on the same keep-alive connection sees v2 immediately
    let r2: Value = client
        .get(format!("http://{addr}/ver"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["v"], 2);

    let _ = tx.send(());
}

#[tokio::test]
async fn test_item3_noop_streams_request_body_and_enforces_max_body_bytes() {
    use http_body_util::BodyExt as _;

    // Signal fired by upstream as soon as it receives the FIRST chunk, BEFORE client finishes sending.
    let (chunk1_tx, chunk1_rx) = tokio::sync::oneshot::channel::<()>();
    let chunk1_tx = Arc::new(parking_lot::Mutex::new(Some(chunk1_tx)));

    let c1_tx = Arc::clone(&chunk1_tx);
    let upstream_url = spawn_mock_server(move |req| {
        let c1_tx = Arc::clone(&c1_tx);
        async move {
            let mut body = req.into_body();
            let mut total = Vec::new();
            while let Some(frame_res) = body.frame().await {
                match frame_res {
                    Ok(frame) => {
                        if let Some(data) = frame.data_ref() {
                            if !data.is_empty() {
                                total.extend_from_slice(data);
                                if let Some(tx) = c1_tx.lock().take() {
                                    let _ = tx.send(());
                                }
                            }
                        }
                    }
                    Err(_) => {
                        return Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Full::new(Bytes::from_static(b"stream-aborted")))
                            .unwrap();
                    }
                }
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(Full::new(Bytes::from(total)))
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
  - path: "/upload"
    method: "POST"
    timeout: "5s"
    max_body_bytes: 64
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/upload"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    // (a) Incremental streaming test: send chunk 1, wait for upstream to observe chunk 1 BEFORE
    // sending chunk 2 and terminating chunked encoding. If Axle buffered, this would deadlock/timeout!
    let mut sock = TcpStream::connect(gw_addr).await.unwrap();
    let head_and_c1 = format!(
        "POST /upload HTTP/1.1\r\nHost: {gw_addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n"
    );
    sock.write_all(head_and_c1.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(2), chunk1_rx)
        .await
        .expect("upstream must receive first chunk before client finishes body (no buffering)")
        .unwrap();

    // Now send chunk 2 and end-of-stream
    sock.write_all(b"6\r\n world\r\n0\r\n\r\n").await.unwrap();
    sock.flush().await.unwrap();

    let mut resp_buf = Vec::new();
    sock.read_to_end(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "got: {resp_str}");
    assert!(resp_str.ends_with("hello world"), "got: {resp_str}");

    // (b) Streaming chunked upload exceeding max_body_bytes (64) without Content-Length -> 413
    let mut sock2 = TcpStream::connect(gw_addr).await.unwrap();
    let chunk_50 = "a".repeat(50);
    let oversized_chunked = format!(
        "POST /upload HTTP/1.1\r\nHost: {gw_addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n32\r\n{chunk_50}\r\n32\r\n{chunk_50}\r\n0\r\n\r\n"
    );
    sock2.write_all(oversized_chunked.as_bytes()).await.unwrap();
    sock2.flush().await.unwrap();

    let mut resp2_buf = Vec::new();
    sock2.read_to_end(&mut resp2_buf).await.unwrap();
    let resp2_str = String::from_utf8_lossy(&resp2_buf);
    assert!(
        resp2_str.starts_with("HTTP/1.1 413 "),
        "chunked upload exceeding max_body_bytes should return 413, got: {resp2_str}"
    );

    // (c) Upload with Content-Length > max_body_bytes -> immediate 413
    let client = reqwest::Client::new();
    let r_cl = client
        .post(format!("{gw_url}/upload"))
        .body(vec![b'z'; 100])
        .send()
        .await
        .unwrap();
    assert_eq!(r_cl.status(), 413);

    // (d) Spoofed WebSocket upgrade headers with Content-Length > max_body_bytes -> still immediate 413
    let mut sock3 = TcpStream::connect(gw_addr).await.unwrap();
    sock3
        .write_all(
            b"POST /upload HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\nUpgrade: websocket\r\nContent-Length: 100\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp3_buf = Vec::new();
    sock3.read_to_end(&mut resp3_buf).await.unwrap();
    let resp3_str = String::from_utf8_lossy(&resp3_buf);
    assert!(
        resp3_str.starts_with("HTTP/1.1 413 "),
        "spoofed WebSocket upgrade with oversized Content-Length must return 413, got: {resp3_str}"
    );

    let _ = shutdown.send(());
}

struct MpscFrameBody {
    rx: tokio::sync::mpsc::UnboundedReceiver<hyper::body::Frame<Bytes>>,
}

impl hyper::body::Body for MpscFrameBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(frame)) => std::task::Poll::Ready(Some(Ok(frame))),
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[tokio::test]
async fn test_item1_grpc_bidi_and_client_streaming_over_h2c() {
    use http_body_util::BodyExt as _;
    use hyper::body::Frame;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    // Spawn a real HTTP/2-only (h2c) mock gRPC server
    let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = h2_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().to_string();
                        let te_header = req
                            .headers()
                            .get("te")
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string());

                        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Frame<Bytes>>();

                        match path.as_str() {
                            "/grpc.Echo/Bidi" => {
                                let mut in_body = req.into_body();
                                tokio::spawn(async move {
                                    let mut seen_req_trailer = String::new();
                                    while let Some(Ok(frame)) = in_body.frame().await {
                                        if let Some(data) = frame.data_ref() {
                                            let mut echoed = Vec::with_capacity(5 + data.len());
                                            echoed.extend_from_slice(b"echo:");
                                            echoed.extend_from_slice(data);
                                            let _ = tx.send(Frame::data(Bytes::from(echoed)));
                                        } else if let Some(tr) = frame.trailers_ref() {
                                            if let Some(v) = tr
                                                .get("x-req-trailer")
                                                .and_then(|v| v.to_str().ok())
                                            {
                                                seen_req_trailer = v.to_string();
                                            }
                                        }
                                    }
                                    let mut resp_tr = http::HeaderMap::new();
                                    resp_tr
                                        .insert("grpc-status", http::HeaderValue::from_static("0"));
                                    if let Ok(hv) = http::HeaderValue::from_str(&seen_req_trailer) {
                                        resp_tr.insert("x-echoed-trailer", hv);
                                    }
                                    if let Some(te) = te_header {
                                        if let Ok(hv) = http::HeaderValue::from_str(&te) {
                                            resp_tr.insert("x-saw-te", hv);
                                        }
                                    }
                                    let _ = tx.send(Frame::trailers(resp_tr));
                                });
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/grpc")
                                        .body(MpscFrameBody { rx })
                                        .unwrap(),
                                )
                            }
                            "/grpc.Echo/ClientStream" => {
                                let mut in_body = req.into_body();
                                let mut parts = Vec::new();
                                let mut cs_trailer = String::new();
                                while let Some(Ok(frame)) = in_body.frame().await {
                                    if let Some(data) = frame.data_ref() {
                                        parts.push(String::from_utf8_lossy(data).to_string());
                                    } else if let Some(tr) = frame.trailers_ref() {
                                        if let Some(v) =
                                            tr.get("x-cs-trailer").and_then(|v| v.to_str().ok())
                                        {
                                            cs_trailer = v.to_string();
                                        }
                                    }
                                }
                                let summary = format!(
                                    "{}|tr={}|te={}",
                                    parts.join(","),
                                    cs_trailer,
                                    te_header.as_deref().unwrap_or("none")
                                );
                                let _ = tx.send(Frame::data(Bytes::from(summary)));
                                let mut resp_tr = http::HeaderMap::new();
                                resp_tr.insert("grpc-status", http::HeaderValue::from_static("0"));
                                let _ = tx.send(Frame::trailers(resp_tr));
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/grpc")
                                        .body(MpscFrameBody { rx })
                                        .unwrap(),
                                )
                            }
                            _ => {
                                let body_str = te_header.unwrap_or_else(|| "none".to_string());
                                let _ = tx.send(Frame::data(Bytes::from(body_str)));
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(MpscFrameBody { rx })
                                        .unwrap(),
                                )
                            }
                        }
                    },
                );
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/{{*rest}}"
    method: "ANY"
    timeout: "5s"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["http://{h2_addr}"]
        url_pattern: "/{{rest}}"
        http2_only: true
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    // Connect an HTTP/2 (h2c) client directly to Axle
    let tcp = TcpStream::connect(gw_addr).await.unwrap();
    let (mut sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // (a) Bidi gRPC streaming: verify frames are echoed incrementally BEFORE client finishes!
    let (req_tx, req_rx) = tokio::sync::mpsc::unbounded_channel::<Frame<Bytes>>();
    let bidi_req = hyper::Request::builder()
        .method("POST")
        .uri("/grpc.Echo/Bidi")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(MpscFrameBody { rx: req_rx })
        .unwrap();

    let mut bidi_resp = sender.send_request(bidi_req).await.unwrap();
    assert_eq!(bidi_resp.status(), StatusCode::OK);

    // Send frame 1 and verify echo arrives BEFORE sending frame 2
    req_tx
        .send(Frame::data(Bytes::from_static(b"msg-1")))
        .unwrap();
    let f1 = tokio::time::timeout(std::time::Duration::from_secs(2), bidi_resp.frame())
        .await
        .expect("bidi frame 1 must arrive incrementally before client finishes")
        .unwrap()
        .unwrap();
    assert_eq!(f1.into_data().unwrap(), Bytes::from_static(b"echo:msg-1"));

    // Send frame 2 and verify echo arrives BEFORE closing request stream
    req_tx
        .send(Frame::data(Bytes::from_static(b"msg-2")))
        .unwrap();
    let f2 = tokio::time::timeout(std::time::Duration::from_secs(2), bidi_resp.frame())
        .await
        .expect("bidi frame 2 must arrive incrementally")
        .unwrap()
        .unwrap();
    assert_eq!(f2.into_data().unwrap(), Bytes::from_static(b"echo:msg-2"));

    // Send request trailer and finish client stream
    let mut req_tr = http::HeaderMap::new();
    req_tr.insert("x-req-trailer", http::HeaderValue::from_static("bidi-ok"));
    req_tx.send(Frame::trailers(req_tr)).unwrap();
    drop(req_tx);

    // Receive response trailers including grpc-status and echoed request trailer
    let f_tr = tokio::time::timeout(std::time::Duration::from_secs(2), bidi_resp.frame())
        .await
        .expect("bidi response trailers must arrive")
        .unwrap()
        .unwrap();
    let tr = f_tr
        .into_trailers()
        .expect("expected response trailers frame");
    assert_eq!(tr.get("grpc-status").unwrap(), "0");
    assert_eq!(tr.get("x-echoed-trailer").unwrap(), "bidi-ok");
    assert_eq!(tr.get("x-saw-te").unwrap(), "trailers");

    // (b) Client-streaming gRPC over h2c with request trailers + response grpc-status trailer
    let (cs_tx, cs_rx) = tokio::sync::mpsc::unbounded_channel::<Frame<Bytes>>();
    let cs_req = hyper::Request::builder()
        .method("POST")
        .uri("/grpc.Echo/ClientStream")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(MpscFrameBody { rx: cs_rx })
        .unwrap();
    let cs_fut = sender.send_request(cs_req);
    cs_tx.send(Frame::data(Bytes::from_static(b"a"))).unwrap();
    cs_tx.send(Frame::data(Bytes::from_static(b"b"))).unwrap();
    let mut cs_tr = http::HeaderMap::new();
    cs_tr.insert("x-cs-trailer", http::HeaderValue::from_static("fin"));
    cs_tx.send(Frame::trailers(cs_tr)).unwrap();
    drop(cs_tx);

    let mut cs_resp = cs_fut.await.unwrap();
    assert_eq!(cs_resp.status(), StatusCode::OK);
    let mut cs_data = Vec::new();
    let mut cs_grpc_status = None;
    while let Some(Ok(frame)) = cs_resp.frame().await {
        if let Some(d) = frame.data_ref() {
            cs_data.extend_from_slice(d);
        } else if let Some(t) = frame.trailers_ref() {
            cs_grpc_status = t
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
        }
    }
    assert_eq!(
        String::from_utf8(cs_data).unwrap(),
        "a,b|tr=fin|te=trailers"
    );
    assert_eq!(cs_grpc_status.as_deref(), Some("0"));

    // (c) Non-"trailers" TE values must be stripped (even over HTTP/1.1 with input_headers: ["*"])
    let http1_client = reqwest::Client::new();
    let r_bad_te = http1_client
        .get(format!("{gw_url}/grpc.Echo/CheckTe"))
        .header("TE", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_te.text().await.unwrap(), "none");

    let r_mixed_te = http1_client
        .get(format!("{gw_url}/grpc.Echo/CheckTe"))
        .header("TE", "deflate, trailers")
        .send()
        .await
        .unwrap();
    assert_eq!(r_mixed_te.text().await.unwrap(), "none");

    let r_ok_te = http1_client
        .get(format!("{gw_url}/grpc.Echo/CheckTe"))
        .header("TE", "trailers")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok_te.text().await.unwrap(), "trailers");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_item4_upstream_tls_custom_ca_mtls_server_name_and_skip_verify() {
    use hyper_util::rt::TokioIo;
    use tokio_rustls::TlsAcceptor;

    #[allow(deprecated)]
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // 1. Generate a private CA + server/client leaf certs
    let ca = TestCa::generate("Axle Test CA");
    let (srv_cert, srv_key) = ca.sign_leaf(
        Some("upstream.internal"),
        vec!["upstream.internal".to_string()],
    );
    let (cli_cert, cli_key) = ca.sign_leaf(Some("axle-client"), vec!["axle-client".to_string()]);
    let ca_cert = ca.cert;

    // Write PEM files to temp dir
    let tmp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let ca_path = tmp_dir.join(format!("axle_up_ca_{pid}.pem"));
    let cli_cert_path = tmp_dir.join(format!("axle_up_cli_cert_{pid}.pem"));
    let cli_key_path = tmp_dir.join(format!("axle_up_cli_key_{pid}.pem"));
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
    std::fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();

    // Helper to spawn an HTTPS upstream server (optionally requiring client mTLS cert)
    let spawn_tls_upstream = |require_client_cert: bool| {
        let srv_cert_der = srv_cert.der().clone();
        let srv_key_der =
            rustls::pki_types::PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap();
        let ca_der = ca_cert.der().clone();

        async move {
            let mut srv_cfg = if require_client_cert {
                let mut client_roots = rustls::RootCertStore::empty();
                client_roots.add(ca_der).unwrap();
                let verifier =
                    rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots))
                        .build()
                        .unwrap();
                rustls::ServerConfig::builder()
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(vec![srv_cert_der], srv_key_der)
                    .unwrap()
            } else {
                rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(vec![srv_cert_der], srv_key_der)
                    .unwrap()
            };
            srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acc.accept(stream).await else {
                            return;
                        };
                        let io = TokioIo::new(tls_stream);
                        let svc = hyper::service::service_fn(|_req| async {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from_static(br#"{"tls":"ok"}"#)))
                                    .unwrap(),
                            )
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            });
            format!("https://{addr}")
        }
    };

    let tls_upstream = spawn_tls_upstream(false).await;
    let mtls_upstream = spawn_tls_upstream(true).await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/untrusted"
    method: "GET"
    backends:
      - hosts: ["{tls_upstream}"]
        url_pattern: "/ok"
  - path: "/custom-ca"
    method: "GET"
    backends:
      - hosts: ["{tls_upstream}"]
        url_pattern: "/ok"
        tls:
          ca_file: "{ca}"
          server_name: "upstream.internal"
  - path: "/custom-ca-dup"
    method: "GET"
    backends:
      - hosts: ["{tls_upstream}"]
        url_pattern: "/ok"
        tls:
          ca_file: "{ca}"
          server_name: "upstream.internal"
  - path: "/mtls-missing-client-cert"
    method: "GET"
    backends:
      - hosts: ["{mtls_upstream}"]
        url_pattern: "/ok"
        tls:
          ca_file: "{ca}"
          server_name: "upstream.internal"
  - path: "/mtls-ok"
    method: "GET"
    backends:
      - hosts: ["{mtls_upstream}"]
        url_pattern: "/ok"
        tls:
          ca_file: "{ca}"
          client_cert_file: "{cc}"
          client_key_file: "{ck}"
          server_name: "upstream.internal"
  - path: "/skip-verify"
    method: "GET"
    backends:
      - hosts: ["{tls_upstream}"]
        url_pattern: "/ok"
        tls:
          insecure_skip_verify: true
"#,
        ca = ca_path.display(),
        cc = cli_cert_path.display(),
        ck = cli_key_path.display(),
    );

    // Verify two backends with identical TLS config share the exact same compiled Arc<UpstreamClient>
    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let c1 = state.config.endpoints[1].backends[0]
        .client
        .as_ref()
        .unwrap();
    let c2 = state.config.endpoints[2].backends[0]
        .client
        .as_ref()
        .unwrap();
    assert!(
        Arc::ptr_eq(c1, c2),
        "identical backend TLS configs must reuse one compiled UpstreamClient"
    );
    drop(state);

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Default client rejects private CA cert -> 502
    assert_eq!(
        client
            .get(format!("{gw_url}/untrusted"))
            .send()
            .await
            .unwrap()
            .status(),
        502
    );

    // 2. Custom CA + server_name override succeeds -> 200
    let r_ca = client
        .get(format!("{gw_url}/custom-ca"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ca.status(), 200);
    assert_eq!(r_ca.json::<Value>().await.unwrap()["tls"], "ok");

    // 3. mTLS upstream rejects connection without client cert -> 502
    assert_eq!(
        client
            .get(format!("{gw_url}/mtls-missing-client-cert"))
            .send()
            .await
            .unwrap()
            .status(),
        502
    );

    // 4. mTLS with valid client cert + key + custom CA succeeds -> 200
    let r_mtls = client
        .get(format!("{gw_url}/mtls-ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_mtls.status(), 200);
    assert_eq!(r_mtls.json::<Value>().await.unwrap()["tls"], "ok");

    // 5. insecure_skip_verify succeeds against untrusted self-signed cert -> 200
    let r_skip = client
        .get(format!("{gw_url}/skip-verify"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_skip.status(), 200);
    assert_eq!(r_skip.json::<Value>().await.unwrap()["tls"], "ok");

    let _ = shutdown.send(());
    let _ = std::fs::remove_file(&ca_path);
    let _ = std::fs::remove_file(&cli_cert_path);
    let _ = std::fs::remove_file(&cli_key_path);
}

#[tokio::test]
async fn test_item6_backend_host_header_and_preserve_host() {
    let upstream_url = spawn_mock_server(|req| async move {
        let host = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let payload = serde_json::json!({ "host": host });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&payload).unwrap(),
            )))
            .unwrap()
    })
    .await;
    let upstream_authority = upstream_url.strip_prefix("http://").unwrap().to_string();

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/default-host"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
  - path: "/fixed-host-noop"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
        host_header: "virtual.internal.example"
  - path: "/preserve-host-noop"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
        preserve_host: true
  - path: "/fixed-host-json"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
        host_header: "json-vhost.example:8443"
  - path: "/preserve-host-json"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
        preserve_host: true
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Default derives Host from upstream URL
    let r_def: Value = client
        .get(format!("{gw_url}/default-host"))
        .header("Host", "client.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_def["host"], upstream_authority);

    // 2. Fixed host_header (no-op + json)
    let r_fix_noop: Value = client
        .get(format!("{gw_url}/fixed-host-noop"))
        .header("Host", "client.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_fix_noop["host"], "virtual.internal.example");

    let r_fix_json: Value = client
        .get(format!("{gw_url}/fixed-host-json"))
        .header("Host", "client.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_fix_json["host"], "json-vhost.example:8443");

    // 3. preserve_host forwards incoming client's Host (no-op + json)
    let r_pres_noop: Value = client
        .get(format!("{gw_url}/preserve-host-noop"))
        .header("Host", "tenant-a.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_pres_noop["host"], "tenant-a.public.example");

    let r_pres_json: Value = client
        .get(format!("{gw_url}/preserve-host-json"))
        .header("Host", "tenant-b.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_pres_json["host"], "tenant-b.public.example");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_item5_active_health_check_outlier_detection_metrics_and_reload_cleanup() {
    use std::sync::atomic::AtomicBool;
    let up1_health_ok = Arc::new(AtomicBool::new(true));
    let up2_health_ok = Arc::new(AtomicBool::new(true));
    let up1_probes = Arc::new(AtomicUsize::new(0));
    let up2_probes = Arc::new(AtomicUsize::new(0));

    let h1 = Arc::clone(&up1_health_ok);
    let p1 = Arc::clone(&up1_probes);
    let up1 = spawn_mock_server(move |req| {
        let h1 = Arc::clone(&h1);
        let p1 = Arc::clone(&p1);
        async move {
            if req.uri().path() == "/health" {
                p1.fetch_add(1, Ordering::Relaxed);
                let code = if h1.load(Ordering::Relaxed) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                Response::builder()
                    .status(code)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"host":"up1"}"#)))
                    .unwrap()
            }
        }
    })
    .await;

    let h2 = Arc::clone(&up2_health_ok);
    let p2 = Arc::clone(&up2_probes);
    let up2 = spawn_mock_server(move |req| {
        let h2 = Arc::clone(&h2);
        let p2 = Arc::clone(&p2);
        async move {
            if req.uri().path() == "/health" {
                p2.fetch_add(1, Ordering::Relaxed);
                let code = if h2.load(Ordering::Relaxed) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                Response::builder()
                    .status(code)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"host":"up2"}"#)))
                    .unwrap()
            }
        }
    })
    .await;

    let od_good = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"host":"good"}"#)))
            .unwrap()
    })
    .await;

    let od_bad_hits = Arc::new(AtomicUsize::new(0));
    let b_hits = Arc::clone(&od_bad_hits);
    let od_bad = spawn_mock_server(move |_req| {
        let b_hits = Arc::clone(&b_hits);
        async move {
            b_hits.fetch_add(1, Ordering::Relaxed);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::from_static(b"err")))
                .unwrap()
        }
    })
    .await;

    let yaml_v1 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - path: "/active"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{up1}", "{up2}"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "35ms"
          timeout: "500ms"
          healthy_threshold: 2
          unhealthy_threshold: 2
          expected_status: 200
  - path: "/outlier"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{od_bad}", "{od_good}"]
        url_pattern: "/data"
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "2s"
          max_ejection_time: "10s"
"#
    );

    let cfg1 = GatewayConfig::from_yaml_str(&yaml_v1).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg1).unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let h_srv = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, h_srv, None, async {
            let _ = rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();
    let gw_url = format!("http://{addr}");

    // 1. Mark up2 unhealthy via active health check -> traffic routes exclusively to up1
    up2_health_ok.store(false, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;

    let metrics_1 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_1.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /active\",backend=\"0\",host=\"{up1}\"}} 1"
        )),
        "expected up1 healthy=1 in metrics:\n{metrics_1}"
    );
    assert!(
        metrics_1.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /active\",backend=\"0\",host=\"{up2}\"}} 0"
        )),
        "expected up2 healthy=0 in metrics:\n{metrics_1}"
    );

    for _ in 0..6 {
        let v: Value = client
            .get(format!("{gw_url}/active"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["host"], "up1", "unhealthy up2 must be skipped");
    }

    // 2. Mark up1 unhealthy too -> all hosts unhealthy -> fail open still serves 200
    up1_health_ok.store(false, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;
    let r_fail_open = client.get(format!("{gw_url}/active")).send().await.unwrap();
    assert_eq!(
        r_fail_open.status(),
        200,
        "all hosts unhealthy must fail open and still try hosts"
    );

    // 3. Recover both hosts -> up2 becomes healthy again
    up1_health_ok.store(true, Ordering::Relaxed);
    up2_health_ok.store(true, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;
    let mut seen_up2 = false;
    for _ in 0..6 {
        let v: Value = client
            .get(format!("{gw_url}/active"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if v["host"] == "up2" {
            seen_up2 = true;
        }
    }
    assert!(seen_up2, "recovered up2 must re-enter round-robin");

    // 4. Passive outlier detection: 2 consecutive 5xx on od_bad ejects it
    // Trigger enough requests for od_bad to receive 2 5xx responses
    for _ in 0..4 {
        let _ = client
            .get(format!("{gw_url}/outlier"))
            .send()
            .await
            .unwrap();
    }
    assert_eq!(
        od_bad_hits.load(Ordering::Relaxed),
        2,
        "od_bad should be ejected right after 2 consecutive 5xx failures"
    );
    // Next 5 requests must ALL hit od_good (od_bad stays ejected)
    for _ in 0..5 {
        let r = client
            .get(format!("{gw_url}/outlier"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["host"], "good");
    }
    assert_eq!(od_bad_hits.load(Ordering::Relaxed), 2);

    let metrics_2 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_2.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /outlier\",backend=\"0\",host=\"{od_bad}\"}} 0"
        )),
        "ejected outlier host must report 0 in metrics:\n{metrics_2}"
    );

    // 5. Reload config removing health-checked backend -> old probe tasks MUST abort (no leak)
    let yaml_v2 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/simple"
    method: "GET"
    backends:
      - hosts: ["{od_good}"]
        url_pattern: "/data"
"#
    );
    let cfg2 = GatewayConfig::from_yaml_str(&yaml_v2).unwrap();
    reload_state_from_config(&holder, &cfg2).unwrap();
    // Wait a tick for aborted tasks to drop cleanly, then snapshot probe counts
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let p1_after = up1_probes.load(Ordering::Relaxed);
    let p2_after = up2_probes.load(Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        up1_probes.load(Ordering::Relaxed),
        p1_after,
        "old health check probe task for up1 leaked after reload"
    );
    assert_eq!(
        up2_probes.load(Ordering::Relaxed),
        p2_after,
        "old health check probe task for up2 leaked after reload"
    );

    let _ = tx.send(());
}

#[tokio::test]
async fn test_item7_dns_discovery_end_to_end() {
    use std::sync::atomic::AtomicBool;

    // Spawn mock upstream on 127.0.0.1:<port> with /health endpoint
    let health_ok = Arc::new(AtomicBool::new(true));
    let h_flag = Arc::clone(&health_ok);
    let up_url = spawn_mock_server(move |req| {
        let h_flag = Arc::clone(&h_flag);
        async move {
            if req.uri().path() == "/health" {
                let code = if h_flag.load(Ordering::Relaxed) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                Response::builder()
                    .status(code)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"discovered":true}"#)))
                    .unwrap()
            }
        }
    })
    .await;
    let up_port: u16 = up_url.rsplit(':').next().unwrap().parse().unwrap();

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - path: "/dns-ok"
    method: "GET"
    output_encoding: "json"
    backends:
      - discovery:
          dns: "127.0.0.1"
          port: {up_port}
          scheme: "http"
          refresh_interval: "100ms"
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "40ms"
          timeout: "500ms"
          healthy_threshold: 1
          unhealthy_threshold: 1
          expected_status: 200
        outlier_detection:
          consecutive_failures: 3
          base_ejection_time: "1s"
          max_ejection_time: "5s"
  - path: "/dns-fail"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - discovery:
          dns: "does-not-exist.invalid"
          port: 9999
          scheme: "http"
          refresh_interval: "5s"
        url_pattern: "/data"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Wait briefly for initial background DNS discovery & health check tick
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    // 1. Discovered host resolves and serves 200
    let r_ok = client.get(format!("{gw_url}/dns-ok")).send().await.unwrap();
    assert_eq!(r_ok.status(), 200);
    let body_ok: Value = r_ok.json().await.unwrap();
    assert_eq!(body_ok["discovered"], true);

    // 2. Active health check applies to discovered host and exposes gauge in /__metrics
    let m1 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        m1.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /dns-ok\",backend=\"0\",host=\"http://127.0.0.1:{up_port}\"}} 1"
        )),
        "discovered host should appear healthy in /__metrics:\n{m1}"
    );

    health_ok.store(false, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let m2 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        m2.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /dns-ok\",backend=\"0\",host=\"http://127.0.0.1:{up_port}\"}} 0"
        )),
        "health check must mark unhealthy discovered host as 0 in /__metrics:\n{m2}"
    );

    // 3. Initial DNS resolution failure returns 503 with a clear error message
    let r_503 = client
        .get(format!("{gw_url}/dns-fail"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_503.status(), 503);
    let body_503: Value = r_503.json().await.unwrap();
    assert!(
        body_503["error"]
            .as_str()
            .unwrap_or("")
            .contains("no upstream hosts available"),
        "expected clear 503 discovery error, got: {body_503}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_review_client_aborted_upload_does_not_trip_breaker_or_outlier() {
    use http_body_util::BodyExt as _;

    let upstream_url = spawn_mock_server(|req| async move {
        let mut body = req.into_body();
        let mut total = 0usize;
        while let Some(frame_res) = body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(d) = frame.data_ref() {
                        total += d.len();
                    }
                }
                Err(_) => {
                    return Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::new(Bytes::from_static(b"client-aborted")))
                        .unwrap();
                }
            }
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(format!(r#"{{"bytes":{total}}}"#))))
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
  - path: "/upload"
    method: "POST"
    timeout: "3s"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/upload"
        circuit_breaker:
          max_errors: 2
          timeout: "10s"
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "10s"
          max_ejection_time: "30s"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    // Send 3 aborted uploads: Content-Length: 100, only 10 bytes sent, then shutdown write side.
    for i in 0..3 {
        let mut sock = TcpStream::connect(gw_addr).await.unwrap();
        let partial = format!(
            "POST /upload HTTP/1.1\r\nHost: {gw_addr}\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789"
        );
        sock.write_all(partial.as_bytes()).await.unwrap();
        sock.shutdown().await.unwrap();

        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 "),
            "aborted upload #{i} must return 400 (not 502/503), got: {resp_str}"
        );
    }

    // Normal upload right after must return 200 (breaker NOT open, host NOT ejected)
    let client = reqwest::Client::new();
    let ok_resp = client
        .post(format!("{gw_url}/upload"))
        .body("hello-world")
        .send()
        .await
        .unwrap();
    assert_eq!(
        ok_resp.status(),
        200,
        "client-aborted uploads must not open circuit breaker"
    );
    let ok_json: Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_json["bytes"], 11);

    let metrics = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics.contains("axle_backend_errors_total 0"),
        "client-aborted uploads must not increment backend_errors:\n{metrics}"
    );
    assert!(
        metrics.contains("axle_circuit_open_total 0"),
        "client-aborted uploads must not open circuit breaker:\n{metrics}"
    );
    assert!(
        metrics.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"POST /upload\",backend=\"0\",host=\"{upstream_url}\"}} 1"
        )),
        "client-aborted uploads must not eject host:\n{metrics}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_review_health_probes_run_concurrently_not_sequentially() {
    let spawn_hanging = || async {
        spawn_mock_server(|_req| async move {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::new()))
                .unwrap()
        })
        .await
    };
    let h1 = spawn_hanging().await;
    let h2 = spawn_hanging().await;
    let h3 = spawn_hanging().await;

    let fast_probes = Arc::new(AtomicUsize::new(0));
    let fp = Arc::clone(&fast_probes);
    let fast = spawn_mock_server(move |_req| {
        let fp = Arc::clone(&fp);
        async move {
            fp.fetch_add(1, Ordering::Relaxed);
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;

    // 3 hanging hosts (timeout=180ms each) + 1 fast host; unhealthy_threshold=2, interval=100ms.
    // Sequentially, 2 probe rounds would take >= 2 * (3 * 180ms) = 1080ms.
    // Concurrently, 2 probe rounds complete in ~360ms (< 650ms).
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - path: "/pool"
    method: "GET"
    backends:
      - hosts: ["{h1}", "{h2}", "{h3}", "{fast}"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "100ms"
          timeout: "180ms"
          healthy_threshold: 1
          unhealthy_threshold: 2
          expected_status: 200
"#
    );

    let t0 = std::time::Instant::now();
    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Poll until all 3 hanging hosts are marked unhealthy (0)
    let mut all_marked = false;
    while t0.elapsed() < std::time::Duration::from_millis(700) {
        let m = client
            .get(format!("{gw_url}/__metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let h1_down = m.contains(&format!("host=\"{h1}\"}} 0"));
        let h2_down = m.contains(&format!("host=\"{h2}\"}} 0"));
        let h3_down = m.contains(&format!("host=\"{h3}\"}} 0"));
        let fast_up = m.contains(&format!("host=\"{fast}\"}} 1"));
        if h1_down && h2_down && h3_down && fast_up {
            all_marked = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }

    assert!(
        all_marked,
        "concurrent probes must mark all 3 hanging hosts unhealthy within 700ms (elapsed={:?})",
        t0.elapsed()
    );
    assert!(
        fast_probes.load(Ordering::Relaxed) >= 2,
        "fast host must be probed promptly without waiting behind hanging hosts"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_review_https_discovery_defaults_tls_server_name_to_dns() {
    use hyper_util::rt::TokioIo;
    use tokio_rustls::TlsAcceptor;

    #[allow(deprecated)]
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Generate CA + server cert whose SAN is ONLY "localhost" (NOT 127.0.0.1 or ::1!)
    let ca = TestCa::generate("Axle Disc CA");
    let (srv_cert, srv_key) = ca.sign_leaf(None, vec!["localhost".to_string()]);
    let ca_cert = ca.cert;

    let tmp_dir = std::env::temp_dir();
    let ca_path = tmp_dir.join(format!("axle_disc_https_ca_{}.pem", std::process::id()));
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();

    let mut srv_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap(),
        )
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    // Bind on 127.0.0.1:<port> AND (if available) [::1]:<same_port> so `localhost` resolves cleanly on IPv4/IPv6
    let v4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = v4_listener.local_addr().unwrap().port();
    let v6_listener = TcpListener::bind(format!("[::1]:{port}")).await.ok();

    let spawn_accept = |listener: TcpListener, acc: TlsAcceptor| {
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acc = acc.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acc.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = hyper::service::service_fn(|_req| async {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from_static(br#"{"https_disc":"ok"}"#)))
                                .unwrap(),
                        )
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
    };
    spawn_accept(v4_listener, acceptor.clone());
    if let Some(l6) = v6_listener {
        spawn_accept(l6, acceptor);
    }

    // Notice: discovery.scheme = "https", tls.ca_file set, NO explicit tls.server_name!
    // Must automatically default TLS server_name to discovery.dns ("localhost") so cert verification passes.
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/disc-https"
    method: "GET"
    backends:
      - discovery:
          dns: "localhost"
          port: {port}
          scheme: "https"
          refresh_interval: "100ms"
        url_pattern: "/ok"
        tls:
          ca_file: "{}"
"#,
        ca_path.display()
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{gw_url}/disc-https"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "HTTPS discovery must default TLS server_name to discovery.dns ('localhost')"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["https_disc"], "ok");

    let _ = shutdown.send(());
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn test_slow_reader_disconnected_by_write_timeout_and_releases_permit() {
    // Raw HTTP/1.1 upstream serving:
    // - GET /stream: large chunked stream (up to 32 MiB in 64 KiB chunks) to fill loopback TCP buffers
    // - GET /ok: tiny JSON 200 response
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let payload = vec![b'x'; 64 * 1024];
        let chunk_header = format!("{:x}\r\n", payload.len());
        while let Ok((mut sock, _)) = up_listener.accept().await {
            let payload = payload.clone();
            let chunk_header = chunk_header.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let n = match sock.read(&mut req_buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.starts_with("GET /ok ") {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                if sock.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                for _ in 0..512 {
                    if sock.write_all(chunk_header.as_bytes()).await.is_err()
                        || sock.write_all(&payload).await.is_err()
                        || sock.write_all(b"\r\n").await.is_err()
                    {
                        return;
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
  max_connections: 1
  write_timeout: "250ms"
  idle_timeout: "30s"
  header_read_timeout: "5s"
endpoints:
  - path: "/stream"
    method: "GET"
    timeout: "30s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/stream"
  - path: "/ok"
    method: "GET"
    timeout: "5s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/ok"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap().to_string();

    // Slow reader holds the single max_connections=1 slot, sends GET /stream, and never reads
    let mut slow_sock = TcpStream::connect(&gw_addr).await.unwrap();
    let req = format!("GET /stream HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n");
    slow_sock.write_all(req.as_bytes()).await.unwrap();

    // Give the gateway a moment to start streaming and fill the client socket buffer
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    // A second client requesting /ok must succeed once write_timeout (~250ms) hard-closes the
    // slow reader and releases its max_connections permit (far before idle_timeout=30s).
    let t0 = std::time::Instant::now();
    let status = tokio::time::timeout(
        std::time::Duration::from_millis(2000),
        raw_http_get_status(&gw_addr, "/ok"),
    )
    .await
    .expect("slow reader was not disconnected by write_timeout to release max_connections permit");
    let elapsed = t0.elapsed();
    assert_eq!(status, 200);
    assert!(
        elapsed >= std::time::Duration::from_millis(150),
        "expected write_timeout delay before permit release, elapsed={elapsed:?}"
    );

    drop(slow_sock);
    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_quiet_sse_stream_exceeding_write_timeout_not_disconnected() {
    // Raw chunked SSE upstream emitting 4 events spaced 400ms apart (~1.2s total).
    // With server.write_timeout = 200ms, each quiet interval is 2x write_timeout while the
    // client is actively reading; Poll::Pending must NOT trigger write_timeout.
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
                for i in 1..=4 {
                    let event = format!("data: quiet-event-{i}\n\n");
                    let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                    if sock.write_all(chunk.as_bytes()).await.is_err() {
                        return;
                    }
                    if i < 4 {
                        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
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
  write_timeout: "200ms"
  idle_timeout: "30s"
  header_read_timeout: "5s"
endpoints:
  - path: "/quiet-sse"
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
    let resp = client
        .get(format!("{gw_url}/quiet-sse"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let full_text = resp
        .text()
        .await
        .expect("quiet SSE stream must complete cleanly without write_timeout disconnect");
    for i in 1..=4 {
        let expected = format!("data: quiet-event-{i}\n\n");
        assert!(
            full_text.contains(&expected),
            "missing event {i} in quiet SSE stream; got:\n{full_text}"
        );
    }

    let _ = shutdown.send(());
}

/// Spawn a raw HTTP/1.1 upstream for HTTP/2 `write_timeout` tests:
/// - `GET /stream`: streams 32 MiB in 64 KiB chunks and notifies `stream_dropped` if aborted early
/// - `GET /sse`: emits 4 chunked SSE events spaced 350ms apart
/// - `GET /ok`: returns tiny `{"ok":true}` JSON response
async fn spawn_h2_write_timeout_upstream() -> (std::net::SocketAddr, Arc<tokio::sync::Notify>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stream_dropped = Arc::new(tokio::sync::Notify::new());
    let dropped_tx = Arc::clone(&stream_dropped);

    tokio::spawn(async move {
        let payload = vec![b'z'; 64 * 1024];
        let chunk_header = format!("{:x}\r\n", payload.len());
        while let Ok((mut sock, _)) = listener.accept().await {
            let payload = payload.clone();
            let chunk_header = chunk_header.clone();
            let dropped_tx = Arc::clone(&dropped_tx);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let n = match sock.read(&mut req_buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.starts_with("GET /ok ") {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if req_str.starts_with("GET /sse ") {
                    let head = "HTTP/1.1 200 OK\r\n\
                                Content-Type: text/event-stream\r\n\
                                Cache-Control: no-cache\r\n\
                                Transfer-Encoding: chunked\r\n\r\n";
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    for i in 1..=4 {
                        let event = format!("data: h2-event-{i}\n\n");
                        let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                        if sock.write_all(chunk.as_bytes()).await.is_err() {
                            return;
                        }
                        if i < 4 {
                            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                        }
                    }
                    let _ = sock.write_all(b"0\r\n\r\n").await;
                    return;
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                if sock.write_all(head.as_bytes()).await.is_err() {
                    dropped_tx.notify_waiters();
                    return;
                }
                for _ in 0..512 {
                    if sock.write_all(chunk_header.as_bytes()).await.is_err()
                        || sock.write_all(&payload).await.is_err()
                        || sock.write_all(b"\r\n").await.is_err()
                    {
                        dropped_tx.notify_waiters();
                        return;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            });
        }
    });

    (addr, stream_dropped)
}

async fn connect_h2_small_window(
    gw_addr: &str,
) -> (
    hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    tokio::task::JoinHandle<()>,
) {
    let tcp = TcpStream::connect(gw_addr).await.unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .initial_stream_window_size(16 * 1024)
            .initial_connection_window_size(1024 * 1024)
            .handshake(TokioIo::new(tcp))
            .await
            .unwrap();
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (sender, task)
}

fn h2_write_timeout_yaml(up_addr: std::net::SocketAddr) -> String {
    format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  write_timeout: "250ms"
  idle_timeout: "30s"
  header_read_timeout: "5s"
endpoints:
  - path: "/stream"
    method: "GET"
    timeout: "30s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/stream"
  - path: "/sse"
    method: "GET"
    timeout: "10s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/sse"
  - path: "/ok"
    method: "GET"
    timeout: "5s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/ok"
"#
    )
}

#[tokio::test]
async fn test_h2_stalled_stream_reset_without_killing_quiet_sse_stream() {
    use http_body_util::BodyExt;
    let (up_addr, stream_dropped) = spawn_h2_write_timeout_upstream().await;
    let (gw_url, shutdown) = start_gateway(&h2_write_timeout_yaml(up_addr)).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap().to_string();

    let (mut sender, h2_task) = connect_h2_small_window(&gw_addr).await;

    // Stream 1: large response left unread -> stalls on 16 KiB stream flow-control window
    let req1 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/stream"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let stalled_resp = sender.send_request(req1).await.unwrap();
    assert_eq!(stalled_resp.status(), StatusCode::OK);

    // Stream 2: quiet SSE stream on the SAME HTTP/2 connection (350ms gaps > 250ms write_timeout)
    let req2 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/sse"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let sse_resp = sender.send_request(req2).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // Wait for Stream 1 to be reset while Stream 2 reads all 4 SSE events cleanly
    let dropped_fut = tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        stream_dropped.notified(),
    );
    let sse_fut = sse_resp.into_body().collect();
    let (drop_res, sse_res) = tokio::join!(dropped_fut, sse_fut);

    drop_res.expect("stalled HTTP/2 stream must be reset within write_timeout");
    let sse_bytes = sse_res
        .expect("quiet SSE stream on same HTTP/2 connection must not be killed")
        .to_bytes();
    let sse_text = String::from_utf8(sse_bytes.to_vec()).unwrap();
    for i in 1..=4 {
        let expected = format!("data: h2-event-{i}\n\n");
        assert!(
            sse_text.contains(&expected),
            "missing event {i} on HTTP/2 SSE stream; got:\n{sse_text}"
        );
    }

    // Stalled stream must report a stream reset error when drained (not the full 32 MiB stream)
    let stalled_res = stalled_resp.into_body().collect().await;
    assert!(
        stalled_res.is_err(),
        "stalled HTTP/2 stream should have been reset with RST_STREAM"
    );

    // Connection itself must still be open and serve a fresh request
    let req3 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/ok"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ok_resp = sender.send_request(req3).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let _ = ok_resp.into_body().collect().await.unwrap();

    drop(sender);
    let _ = h2_task.await;
    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_h2_sole_stalled_stream_reset_within_write_timeout_and_releases_slot() {
    use http_body_util::BodyExt;
    let (up_addr, stream_dropped) = spawn_h2_write_timeout_upstream().await;
    let (gw_url, shutdown) = start_gateway(&h2_write_timeout_yaml(up_addr)).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap().to_string();

    let (mut sender, h2_task) = connect_h2_small_window(&gw_addr).await;

    // Only one stream on the HTTP/2 connection, left unread -> stalls on stream window
    let t0 = std::time::Instant::now();
    let req1 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/stream"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let stalled_resp = sender.send_request(req1).await.unwrap();
    assert_eq!(stalled_resp.status(), StatusCode::OK);

    // Stream must be reset within ~write_timeout (250ms), far before idle_timeout (30s)
    tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        stream_dropped.notified(),
    )
    .await
    .expect("sole stalled HTTP/2 stream was not reset within write_timeout");
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= std::time::Duration::from_millis(150),
        "expected write_timeout delay before reset, elapsed={elapsed:?}"
    );

    // Draining the stalled response yields RST_STREAM error
    let stalled_res = stalled_resp.into_body().collect().await;
    assert!(
        stalled_res.is_err(),
        "sole stalled HTTP/2 stream must terminate with RST_STREAM error"
    );

    // In-flight slot is released and a new stream on the same connection succeeds immediately
    let req2 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/ok"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ok_resp = sender.send_request(req2).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let _ = ok_resp.into_body().collect().await.unwrap();

    // Verify gateway in-flight gauge returned to 0
    let metrics = reqwest::Client::new()
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics.contains("axle_http_in_flight_requests 0"),
        "in-flight slot should be released after H2 stream reset; metrics:\n{metrics}"
    );

    drop(sender);
    let _ = h2_task.await;
    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_h2_busy_sibling_stream_does_not_mask_stalled_stream() {
    use http_body_util::BodyExt;
    let (up_addr, stream_dropped) = spawn_h2_write_timeout_upstream().await;
    let (gw_url, shutdown) = start_gateway(&h2_write_timeout_yaml(up_addr)).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap().to_string();

    let (mut sender, h2_task) = connect_h2_small_window(&gw_addr).await;

    // Stream 1: stalled unread stream
    let req1 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/stream"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let stalled_resp = sender.send_request(req1).await.unwrap();
    assert_eq!(stalled_resp.status(), StatusCode::OK);

    // Concurrently send busy /ok requests every 25ms on the SAME HTTP/2 connection.
    // Under the old shared connection marker, these would continuously clear pending_write_since_ms
    // and mask Stream 1's stall forever.
    let mut busy_ok_count = 0usize;
    let mut detected = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1500);
    let notified = stream_dropped.notified();
    tokio::pin!(notified);

    while tokio::time::Instant::now() < deadline {
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://{gw_addr}/ok"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        busy_ok_count += 1;

        tokio::select! {
            _ = &mut notified => {
                detected = true;
                break;
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
        }
    }

    assert!(
        detected,
        "stalled HTTP/2 stream was masked by {busy_ok_count} busy sibling requests"
    );
    assert!(
        busy_ok_count >= 4,
        "expected multiple busy requests to overlap with stall detection, got {busy_ok_count}"
    );

    // Stalled stream must report RST_STREAM error, while connection keeps serving
    assert!(
        stalled_resp.into_body().collect().await.is_err(),
        "stalled HTTP/2 stream must be reset even with busy sibling streams"
    );
    let req_after = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/ok"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ok_after = sender.send_request(req_after).await.unwrap();
    assert_eq!(ok_after.status(), StatusCode::OK);
    let _ = ok_after.into_body().collect().await.unwrap();

    drop(sender);
    let _ = h2_task.await;
    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_reload_preserves_state_and_upstream_connection_pool() {
    // Counting upstream that keeps HTTP/1.1 keep-alive connections open and counts TCP accepts
    let accepts = Arc::new(AtomicUsize::new(0));
    let pool_hits = Arc::new(AtomicUsize::new(0));
    let cache_hits_upstream = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let keepalive_addr = listener.local_addr().unwrap();
    let acc = Arc::clone(&accepts);
    let ph = Arc::clone(&pool_hits);
    let ch = Arc::clone(&cache_hits_upstream);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            acc.fetch_add(1, Ordering::Relaxed);
            let ph = Arc::clone(&ph);
            let ch = Arc::clone(&ch);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ph = Arc::clone(&ph);
                    let ch = Arc::clone(&ch);
                    async move {
                        let body = if req.uri().path() == "/cached" {
                            let n = ch.fetch_add(1, Ordering::Relaxed) + 1;
                            format!(r#"{{"cached_seq":{n}}}"#)
                        } else {
                            let n = ph.fetch_add(1, Ordering::Relaxed) + 1;
                            format!(r#"{{"pool_seq":{n}}}"#)
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // Failing upstream (for circuit breaker + outlier ejection) and good upstream (for failover)
    let fail_hits = Arc::new(AtomicUsize::new(0));
    let fh = Arc::clone(&fail_hits);
    let failing_url = spawn_mock_server(move |_req| {
        let fh = Arc::clone(&fh);
        async move {
            fh.fetch_add(1, Ordering::Relaxed);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::from_static(b"err")))
                .unwrap()
        }
    })
    .await;

    let good_url = spawn_mock_server(|_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"host":"good"}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  pool_max_idle_per_host: 16
  pool_idle_timeout: "60s"
rate_limit:
  per_second: 0.05
  burst: 1
  strategy: "global"
endpoints:
  - path: "/global-rl"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{good_url}"]
        url_pattern: "/ok"
  - path: "/ep-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 1
      strategy: "ip"
    backends:
      - hosts: ["{good_url}"]
        url_pattern: "/ok"
  - path: "/cached"
    method: "GET"
    output_encoding: "json"
    rate_limit:
      disabled: true
    cache_ttl: "30s"
    backends:
      - hosts: ["http://{keepalive_addr}"]
        url_pattern: "/cached"
  - path: "/breaker"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      disabled: true
    backends:
      - hosts: ["{failing_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 2
          timeout: "30s"
  - path: "/outlier"
    method: "GET"
    output_encoding: "json"
    rate_limit:
      disabled: true
    backends:
      - hosts: ["{failing_url}", "{good_url}"]
        url_pattern: "/data"
        retries: 1
        retry_backoff: "0ms"
        outlier_detection:
          consecutive_failures: 1
          base_ejection_time: "30s"
          max_ejection_time: "60s"
  - path: "/pool"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      disabled: true
    backends:
      - hosts: ["http://{keepalive_addr}"]
        url_pattern: "/pool"
"#
    );

    let (gw_url, holder, shutdown) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Exhaust global and per-endpoint rate limits
    assert_eq!(
        client
            .get(format!("{gw_url}/global-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/global-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/ep-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/ep-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    // 2. Warm response cache and keep-alive upstream pool (reuses 1 TCP socket)
    let c1 = client.get(format!("{gw_url}/cached")).send().await.unwrap();
    assert_eq!(c1.status(), 200);
    assert_eq!(c1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(c1.json::<Value>().await.unwrap()["cached_seq"], 1);
    let c2 = client.get(format!("{gw_url}/cached")).send().await.unwrap();
    assert_eq!(c2.headers().get("x-axle-cache").unwrap(), "HIT");

    assert_eq!(
        client
            .get(format!("{gw_url}/pool"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let accepts_before = accepts.load(Ordering::Relaxed);
    assert_eq!(
        accepts_before, 1,
        "keep-alive pool should open only 1 upstream TCP connection"
    );

    // 3. Trip circuit breaker OPEN
    assert_eq!(
        client
            .get(format!("{gw_url}/breaker"))
            .send()
            .await
            .unwrap()
            .status(),
        500
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/breaker"))
            .send()
            .await
            .unwrap()
            .status(),
        500
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/breaker"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );

    // 4. Eject failing_url via outlier detection (retries=1 fails over to good_url)
    for _ in 0..2 {
        let r = client
            .get(format!("{gw_url}/outlier"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.json::<Value>().await.unwrap()["host"], "good");
    }
    let fail_hits_after_ejection = fail_hits.load(Ordering::Relaxed);

    // Perform no-op reload with identical config
    let cfg_same = GatewayConfig::from_yaml_str(&yaml).unwrap();
    reload_state_from_config(&holder, &cfg_same).unwrap();

    // Verify ALL state and the upstream TCP pool were preserved across reload
    assert_eq!(
        client
            .get(format!("{gw_url}/global-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429,
        "global rate limiter must stay exhausted after no-op reload"
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/ep-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429,
        "per-endpoint rate limiter must stay exhausted after no-op reload"
    );
    let c3 = client.get(format!("{gw_url}/cached")).send().await.unwrap();
    assert_eq!(c3.status(), 200);
    assert_eq!(
        c3.headers().get("x-axle-cache").unwrap(),
        "HIT",
        "response cache must remain warm after no-op reload"
    );
    assert_eq!(cache_hits_upstream.load(Ordering::Relaxed), 1);
    assert_eq!(
        client
            .get(format!("{gw_url}/breaker"))
            .send()
            .await
            .unwrap()
            .status(),
        503,
        "OPEN circuit breaker must stay OPEN after no-op reload"
    );
    for _ in 0..3 {
        let r = client
            .get(format!("{gw_url}/outlier"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.json::<Value>().await.unwrap()["host"], "good");
    }
    assert_eq!(
        fail_hits.load(Ordering::Relaxed),
        fail_hits_after_ejection,
        "ejected outlier host must remain ejected after no-op reload"
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/pool"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        accepts_before,
        "upstream TCP connection pool must be reused across no-op reload"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_reload_changing_one_endpoint_resets_only_that_endpoint() {
    let ok_url = spawn_mock_server(|_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"id":1,"name":"alice","extra":"visible"}"#,
            )))
            .unwrap()
    })
    .await;

    let fail_url = spawn_mock_server(|_req| async {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from_static(b"fail")))
            .unwrap()
    })
    .await;

    let yaml_v1 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/a-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 1
      strategy: "global"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
  - path: "/b-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 1
      strategy: "global"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
  - path: "/a-cache"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
        allow: ["id", "name"]
  - path: "/b-cache"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
        allow: ["id", "name"]
  - path: "/a-cb"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{fail_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 1
          timeout: "30s"
  - path: "/b-cb"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{fail_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 1
          timeout: "30s"
"#
    );

    let (gw_url, holder, shutdown) = start_gateway_with_holder(&yaml_v1).await;
    let client = reqwest::Client::new();

    // Exhaust both rate limiters
    assert_eq!(
        client
            .get(format!("{gw_url}/a-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/a-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/b-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/b-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    // Warm both caches
    let a1 = client
        .get(format!("{gw_url}/a-cache"))
        .send()
        .await
        .unwrap();
    assert_eq!(a1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert!(a1.json::<Value>().await.unwrap().get("extra").is_none());
    let b1 = client
        .get(format!("{gw_url}/b-cache"))
        .send()
        .await
        .unwrap();
    assert_eq!(b1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert!(b1.json::<Value>().await.unwrap().get("extra").is_none());

    // Open both circuit breakers
    assert_eq!(
        client
            .get(format!("{gw_url}/a-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        500
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/a-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/b-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        500
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/b-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );

    // Reload: keep /a-* identical, modify ONLY /b-* (burst=2, allow includes "extra", max_errors=2)
    let yaml_v2 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/a-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 1
      strategy: "global"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
  - path: "/b-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 2
      strategy: "global"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
  - path: "/a-cache"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
        allow: ["id", "name"]
  - path: "/b-cache"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
        allow: ["id", "name", "extra"]
  - path: "/a-cb"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{fail_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 1
          timeout: "30s"
  - path: "/b-cb"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{fail_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 2
          timeout: "30s"
"#
    );

    let cfg_v2 = GatewayConfig::from_yaml_str(&yaml_v2).unwrap();
    reload_state_from_config(&holder, &cfg_v2).unwrap();

    // /a-* preserved
    assert_eq!(
        client
            .get(format!("{gw_url}/a-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429,
        "unchanged /a-rl must keep exhausted rate limit"
    );
    let a2 = client
        .get(format!("{gw_url}/a-cache"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        a2.headers().get("x-axle-cache").unwrap(),
        "HIT",
        "unchanged /a-cache must remain cached"
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/a-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        503,
        "unchanged /a-cb must remain OPEN"
    );

    // /b-* reset because its config changed
    assert_eq!(
        client
            .get(format!("{gw_url}/b-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200,
        "changed /b-rl must reset rate limiter"
    );
    let b2 = client
        .get(format!("{gw_url}/b-cache"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        b2.headers().get("x-axle-cache").unwrap(),
        "MISS",
        "changed /b-cache transform must invalidate old cache"
    );
    assert_eq!(b2.json::<Value>().await.unwrap()["extra"], "visible");
    assert_eq!(
        client
            .get(format!("{gw_url}/b-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        500,
        "changed /b-cb must reset circuit breaker to CLOSED"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_metrics_per_endpoint_and_per_backend_histograms_with_custom_buckets() {
    let upstream_url = spawn_mock_server(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/slow" {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
metrics:
  latency_buckets: [0.005, 0.02, 0.2]
endpoints:
  - path: "/v1/pass"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/fast"
  - path: "/v1/agg"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/fast"
        group: "a"
      - hosts: ["{upstream_url}"]
        url_pattern: "/slow"
        group: "b"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    assert_eq!(
        client
            .get(format!("{gw_url}/v1/pass"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/v1/agg"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let prom = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    // Existing metric names preserved with custom bucket bounds
    assert!(
        prom.contains("axle_request_duration_seconds_bucket{le=\"0.005\"}"),
        "missing global custom bucket: {prom}"
    );
    assert!(
        prom.contains("axle_request_duration_seconds_bucket{le=\"0.02\"}"),
        "missing global 0.02 bucket"
    );
    assert!(
        prom.contains("axle_request_duration_seconds_bucket{le=\"0.2\"}"),
        "missing global 0.2 bucket"
    );
    assert!(prom.contains("axle_endpoint_duration_seconds_sum{endpoint=\"GET /v1/pass\"}"));
    assert!(prom.contains("axle_endpoint_requests_total{endpoint=\"GET /v1/agg\",class=\"2xx\"} 1"));

    // Per-endpoint gateway request duration histograms
    assert!(prom.contains("# TYPE axle_endpoint_request_duration_seconds histogram"));
    assert!(prom.contains(
        "axle_endpoint_request_duration_seconds_bucket{endpoint=\"GET /v1/pass\",le=\"0.2\"} 1"
    ));
    assert!(
        prom.contains("axle_endpoint_request_duration_seconds_count{endpoint=\"GET /v1/pass\"} 1")
    );
    assert!(prom.contains(
        "axle_endpoint_request_duration_seconds_bucket{endpoint=\"GET /v1/agg\",le=\"0.02\"} 0"
    ));
    assert!(prom.contains(
        "axle_endpoint_request_duration_seconds_bucket{endpoint=\"GET /v1/agg\",le=\"0.2\"} 1"
    ));
    assert!(
        prom.contains("axle_endpoint_request_duration_seconds_count{endpoint=\"GET /v1/agg\"} 1")
    );

    // Per-endpoint+backend upstream call duration histograms
    assert!(prom.contains("# TYPE axle_backend_request_duration_seconds histogram"));
    assert!(prom.contains(
        "axle_backend_request_duration_seconds_count{endpoint=\"GET /v1/pass\",backend=\"0\"} 1"
    ));
    assert!(prom.contains(
        "axle_backend_request_duration_seconds_count{endpoint=\"GET /v1/agg\",backend=\"0\"} 1"
    ));
    assert!(prom.contains(
        "axle_backend_request_duration_seconds_bucket{endpoint=\"GET /v1/agg\",backend=\"1\",le=\"0.02\"} 0"
    ));
    assert!(prom.contains(
        "axle_backend_request_duration_seconds_bucket{endpoint=\"GET /v1/agg\",backend=\"1\",le=\"0.2\"} 1"
    ));
    assert!(prom.contains(
        "axle_backend_request_duration_seconds_count{endpoint=\"GET /v1/agg\",backend=\"1\"} 1"
    ));

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_listener_mtls_required_optional_san_header_stripping_and_sighup_ca_rotation() {
    use axle::server::{
        build_tls_acceptor, reload_state_from_config_with_tls, run_server_with_tls_holder,
    };

    #[allow(deprecated)]
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let echo_upstream = spawn_mock_server(|req| async move {
        let subj = req
            .headers()
            .get("x-client-cert-subject")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let san = req
            .headers()
            .get("x-client-cert-san")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = serde_json::to_vec(&json!({ "subject": subj, "san": san })).unwrap();
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;

    let tmp = std::env::temp_dir().join(format!(
        "axle_mtls_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    // Generate server cert
    let srv =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let srv_cert_path = tmp.join("server.crt");
    let srv_key_path = tmp.join("server.key");
    std::fs::write(&srv_cert_path, srv.cert.pem()).unwrap();
    std::fs::write(&srv_key_path, srv.signing_key.serialize_pem()).unwrap();

    let ca1 = TestCa::generate("Axle Client CA 1");
    let ca2 = TestCa::generate("Axle Client CA 2");
    let ca1_path = tmp.join("ca1.pem");
    let ca2_path = tmp.join("ca2.pem");
    std::fs::write(&ca1_path, ca1.cert.pem()).unwrap();
    std::fs::write(&ca2_path, ca2.cert.pem()).unwrap();

    let cli_a_pem = ca1.sign_leaf_pem_bundle("svc-a", vec!["svc-a.internal".into()]);
    let cli_b_pem = ca1.sign_leaf_pem_bundle("svc-b", vec!["svc-b.internal".into()]);
    let cli_ca2_pem = ca2.sign_leaf_pem_bundle("svc-a", vec!["svc-a.internal".into()]);

    let make_client = |identity_pem: Option<&str>| {
        let mut b = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .pool_max_idle_per_host(0);
        if let Some(pem) = identity_pem {
            b = b.identity(reqwest::Identity::from_pem(pem.as_bytes()).unwrap());
        }
        b.build().unwrap()
    };

    // 1. Required mode: rejects handshake without cert, accepts valid cert, strips spoofed headers
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    drop(listener1);

    let yaml_req = format!(
        r#"
version: 1
server:
  listen: "{addr1}"
  timeout: "5s"
  tls:
    cert_path: "{}"
    key_path: "{}"
    client_auth:
      mode: "required"
      ca_file: "{}"
endpoints:
  - path: "/echo"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["{echo_upstream}"]
        url_pattern: "/echo"
"#,
        srv_cert_path.display(),
        srv_key_path.display(),
        ca1_path.display(),
    );
    let cfg_req = GatewayConfig::from_yaml_str(&yaml_req).unwrap();
    let state_req = GatewayState::from_config(&cfg_req).unwrap();
    let tls_req = build_tls_acceptor(cfg_req.server.tls.as_ref().unwrap()).unwrap();
    let holder1 = Arc::new(ArcSwap::from_pointee(state_req));
    let tls_holder1 = Arc::new(ArcSwap::from_pointee(Some(tls_req)));
    let (tx1, rx1) = oneshot::channel::<()>();
    let h1_clone = Arc::clone(&holder1);
    let th1_clone = Arc::clone(&tls_holder1);
    tokio::spawn(async move {
        let _ = run_server_with_tls_holder(h1_clone, th1_clone, async {
            let _ = rx1.await;
        })
        .await;
    });
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr1).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // Without client cert -> TLS handshake failure
    let no_cert_client = make_client(None);
    assert!(
        no_cert_client
            .get(format!("https://{addr1}/echo"))
            .send()
            .await
            .is_err(),
        "required mode must reject TLS handshake without a client cert"
    );

    // With valid CA1 client cert + spoofed identity headers -> 200 with verified identity only
    let cli_a = make_client(Some(&cli_a_pem));
    let r = cli_a
        .get(format!("https://{addr1}/echo"))
        .header("X-Client-Cert-Subject", "CN=spoofed")
        .header("X-Client-Cert-SAN", "evil.attacker")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["subject"], "CN=svc-a");
    assert_eq!(body["san"], "svc-a.internal");

    // 2. SIGHUP CA rotation: switch ca_file to CA2 -> CA1 cert rejected, CA2 cert succeeds
    let yaml_rot = yaml_req.replace(
        &ca1_path.display().to_string(),
        &ca2_path.display().to_string(),
    );
    let cfg_rot = GatewayConfig::from_yaml_str(&yaml_rot).unwrap();
    reload_state_from_config_with_tls(&holder1, Some(&tls_holder1), &cfg_rot).unwrap();

    assert!(
        cli_a
            .get(format!("https://{addr1}/echo"))
            .send()
            .await
            .is_err(),
        "CA1 cert must be rejected after SIGHUP rotation to CA2"
    );
    let cli_ca2 = make_client(Some(&cli_ca2_pem));
    let r_rot = cli_ca2
        .get(format!("https://{addr1}/echo"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_rot.status(), 200);
    let body_rot: Value = r_rot.json().await.unwrap();
    assert_eq!(body_rot["subject"], "CN=svc-a");
    assert_eq!(body_rot["san"], "svc-a.internal");

    let _ = tx1.send(());

    // 3. Optional mode + per-route auth.mtls (allowed_sans) + spoofed header stripping on unauthenticated requests
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    drop(listener2);

    let yaml_opt = format!(
        r#"
version: 1
server:
  listen: "{addr2}"
  timeout: "5s"
  tls:
    cert_path: "{}"
    key_path: "{}"
    client_auth:
      mode: "optional"
      ca_file: "{}"
endpoints:
  - path: "/public"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["{echo_upstream}"]
        url_pattern: "/echo"
  - path: "/admin"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    auth:
      mtls:
        required: true
        allowed_sans: ["svc-a.internal"]
    backends:
      - hosts: ["{echo_upstream}"]
        url_pattern: "/echo"
"#,
        srv_cert_path.display(),
        srv_key_path.display(),
        ca1_path.display(),
    );
    let cfg_opt = GatewayConfig::from_yaml_str(&yaml_opt).unwrap();
    let state_opt = GatewayState::from_config(&cfg_opt).unwrap();
    let tls_opt = build_tls_acceptor(cfg_opt.server.tls.as_ref().unwrap()).unwrap();
    let holder2 = Arc::new(ArcSwap::from_pointee(state_opt));
    let tls_holder2 = Arc::new(ArcSwap::from_pointee(Some(tls_opt)));
    let (tx2, rx2) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = run_server_with_tls_holder(holder2, tls_holder2, async {
            let _ = rx2.await;
        })
        .await;
    });
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr2).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // Public route without cert succeeds AND strips spoofed client cert headers
    let r_pub = no_cert_client
        .get(format!("https://{addr2}/public"))
        .header("X-Client-Cert-Subject", "CN=spoofed")
        .header("X-Client-Cert-SAN", "svc-a.internal")
        .send()
        .await
        .unwrap();
    assert_eq!(r_pub.status(), 200);
    let pub_body: Value = r_pub.json().await.unwrap();
    assert_eq!(pub_body["subject"], "");
    assert_eq!(pub_body["san"], "");

    // Protected route without cert -> 403
    let r_no_cert = no_cert_client
        .get(format!("https://{addr2}/admin"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_no_cert.status(), 403);

    // Protected route with valid CA1 cert but disallowed SAN (svc-b.internal) -> 403
    let cli_b = make_client(Some(&cli_b_pem));
    let r_wrong_san = cli_b
        .get(format!("https://{addr2}/admin"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_wrong_san.status(), 403);

    // Protected route with allowed SAN (svc-a.internal) -> 200
    let r_ok = cli_a
        .get(format!("https://{addr2}/admin"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    let admin_body: Value = r_ok.json().await.unwrap();
    assert_eq!(admin_body["subject"], "CN=svc-a");
    assert_eq!(admin_body["san"], "svc-a.internal");

    let _ = tx2.send(());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn test_per_route_jwt_authorization_scopes_roles_nested_paths_and_www_authenticate() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header};

    let secret = "0123456789abcdef0123456789abcdef";
    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
auth:
  jwt:
    secret: "{secret}"
    algorithm: "HS256"
endpoints:
  - path: "/v1/orders"
    method: "POST"
    output_encoding: "no-op"
    authorization:
      scopes_all: ["orders:read", "orders:write"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/orders"
  - path: "/v1/reports"
    method: "GET"
    output_encoding: "no-op"
    authorization:
      scopes_any: ["reports:read", "admin"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/reports"
  - path: "/v1/admin"
    method: "GET"
    output_encoding: "no-op"
    authorization:
      roles_all: ["ops"]
      roles_any: ["superadmin", "admin"]
      roles_claim: "realm_access.roles"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/admin"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let sign = |claims: Value| {
        jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
        )
        .unwrap()
    };

    // 1. Missing / invalid token stays 401
    let r_missing = client
        .post(format!("{gw_url}/v1/orders"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_missing.status(), 401);
    let r_bad = client
        .post(format!("{gw_url}/v1/orders"))
        .header("Authorization", "Bearer not-a-jwt")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 401);

    // 2. Valid token missing one scope in scopes_all -> 403 + WWW-Authenticate: Bearer error="insufficient_scope"
    let tok_partial = sign(json!({ "sub": "u1", "exp": exp, "scope": "orders:read" }));
    let r_scope_fail = client
        .post(format!("{gw_url}/v1/orders"))
        .header("Authorization", format!("Bearer {tok_partial}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_scope_fail.status(), 403);
    let www_auth = r_scope_fail
        .headers()
        .get("www-authenticate")
        .expect("missing WWW-Authenticate header on scope failure")
        .to_str()
        .unwrap();
    assert!(
        www_auth.contains("Bearer") && www_auth.contains("error=\"insufficient_scope\""),
        "unexpected WWW-Authenticate: {www_auth}"
    );

    // 3. Valid token with both scopes via space-delimited `scope` -> 200
    let tok_full = sign(json!({ "sub": "u1", "exp": exp, "scope": "orders:read orders:write" }));
    let r_scope_ok = client
        .post(format!("{gw_url}/v1/orders"))
        .header("Authorization", format!("Bearer {tok_full}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_scope_ok.status(), 200);

    // 4. `scp` JSON array claim accepted automatically when default `scope_claim` ("scope") is absent
    let tok_scp = sign(json!({ "sub": "u2", "exp": exp, "scp": ["profile", "reports:read"] }));
    let r_scp_ok = client
        .get(format!("{gw_url}/v1/reports"))
        .header("Authorization", format!("Bearer {tok_scp}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_scp_ok.status(), 200);

    // 5. Nested dot-path `realm_access.roles`: missing role -> 403; matching roles_all + roles_any -> 200
    let tok_no_role = sign(json!({
        "sub": "u3",
        "exp": exp,
        "realm_access": { "roles": ["ops", "viewer"] }
    }));
    let r_role_fail = client
        .get(format!("{gw_url}/v1/admin"))
        .header("Authorization", format!("Bearer {tok_no_role}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_role_fail.status(), 403);

    let tok_admin = sign(json!({
        "sub": "u3",
        "exp": exp,
        "realm_access": { "roles": ["ops", "admin"] }
    }));
    let r_role_ok = client
        .get(format!("{gw_url}/v1/admin"))
        .header("Authorization", format!("Bearer {tok_admin}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_role_ok.status(), 200);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_oauth2_token_introspection_caching_exp_coalescing_fail_closed_and_authz() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use http_body_util::BodyExt as _;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let upstream_url = spawn_mock_server(|req| async move {
        let user = req
            .headers()
            .get("x-user-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = serde_json::to_vec(&json!({ "user": user })).unwrap();
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;

    let idp_hits = Arc::new(AtomicUsize::new(0));
    let idp_down = Arc::new(AtomicBool::new(false));
    let last_basic_hdr: Arc<parking_lot::Mutex<Option<String>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let last_form_body: Arc<parking_lot::Mutex<String>> =
        Arc::new(parking_lot::Mutex::new(String::new()));

    let hits_c = Arc::clone(&idp_hits);
    let down_c = Arc::clone(&idp_down);
    let basic_c = Arc::clone(&last_basic_hdr);
    let form_c = Arc::clone(&last_form_body);

    let idp_url = spawn_mock_server(move |req| {
        let hits_c = Arc::clone(&hits_c);
        let down_c = Arc::clone(&down_c);
        let basic_c = Arc::clone(&basic_c);
        let form_c = Arc::clone(&form_c);
        async move {
            hits_c.fetch_add(1, Ordering::SeqCst);
            let auth_hdr = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            *basic_c.lock() = auth_hdr;

            let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
            let form = String::from_utf8_lossy(&body_bytes).to_string();
            *form_c.lock() = form.clone();

            if down_c.load(Ordering::SeqCst) {
                return Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"idp outage")))
                    .unwrap();
            }

            let token = form
                .split('&')
                .find_map(|kv| kv.strip_prefix("token="))
                .unwrap_or("");

            if token == "coalesce-tok" {
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            }

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();

            let payload = match token {
                "active-ok" | "coalesce-tok" => json!({
                    "active": true,
                    "sub": "alice",
                    "scope": "orders:read orders:write",
                    "exp": now + 300
                }),
                "active-readonly" => json!({
                    "active": true,
                    "sub": "bob",
                    "scope": "orders:read",
                    "exp": now + 300
                }),
                "short-exp" => json!({
                    "active": true,
                    "sub": "carol",
                    "scope": "orders:read orders:write",
                    "exp": now + 1
                }),
                "inactive-tok" => json!({ "active": false }),
                _ => json!({ "active": false }),
            };

            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(&payload).unwrap(),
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
  timeout: "5s"
auth:
  introspection:
    url: "{idp_url}/introspect"
    client_id: "axle-gw"
    client_secret: "s3cr3t"
    client_auth: "basic"
    token_type_hint: "access_token"
    timeout: "2s"
    cache_ttl: "60s"
    cache_max_entries: 100
    negative_cache_ttl: "5s"
    propagate_claims:
      sub: "X-User-Id"
    circuit_breaker:
      max_errors: 2
      timeout: "30s"
endpoints:
  - path: "/v1/orders"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    authorization:
      scopes_all: ["orders:write"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/orders"
  - path: "/v1/post-auth"
    method: "GET"
    output_encoding: "no-op"
    auth:
      introspection:
        url: "{idp_url}/introspect"
        client_id: "post-client"
        client_secret: "post-secret"
        client_auth: "post"
        cache_ttl: "60s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/orders"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Active token: 200, Basic auth + token_type_hint sent to IdP, sub propagated & spoofed stripped
    let r1 = client
        .get(format!("{gw_url}/v1/orders"))
        .header("Authorization", "Bearer active-ok")
        .header("X-User-Id", "spoofed-user")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.json::<Value>().await.unwrap()["user"], "alice");
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);
    let expected_basic = format!("Basic {}", B64.encode("axle-gw:s3cr3t"));
    assert_eq!(
        last_basic_hdr.lock().as_deref(),
        Some(expected_basic.as_str())
    );
    assert!(last_form_body
        .lock()
        .contains("token_type_hint=access_token"));

    // 2. Cache hit: second request with same active token makes NO second IdP call
    let r2 = client
        .get(format!("{gw_url}/v1/orders"))
        .header("Authorization", "Bearer active-ok")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        1,
        "cached active token must not trigger a second IdP call"
    );

    // 3. Inactive token -> 401 and negative cache avoids second IdP call
    let r_inact1 = client
        .get(format!("{gw_url}/v1/orders"))
        .header("Authorization", "Bearer inactive-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(r_inact1.status(), 401);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 2);
    let r_inact2 = client
        .get(format!("{gw_url}/v1/orders"))
        .header("Authorization", "Bearer inactive-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(r_inact2.status(), 401);
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        2,
        "negative cache must prevent duplicate IdP calls for inactive token"
    );

    // 4. Scope authorization via introspected claims -> 403 + WWW-Authenticate insufficient_scope
    let r_scope = client
        .get(format!("{gw_url}/v1/orders"))
        .header("Authorization", "Bearer active-readonly")
        .send()
        .await
        .unwrap();
    assert_eq!(r_scope.status(), 403);
    assert!(r_scope
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("error=\"insufficient_scope\""));

    // 5. Token `exp` bound: cached <= exp (1s), then re-introspected after expiry even though cache_ttl=60s
    let hits_before_exp = idp_hits.load(Ordering::SeqCst);
    let r_short1 = client
        .get(format!("{gw_url}/v1/orders"))
        .header("Authorization", "Bearer short-exp")
        .send()
        .await
        .unwrap();
    assert_eq!(r_short1.status(), 200);
    assert_eq!(idp_hits.load(Ordering::SeqCst), hits_before_exp + 1);
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let r_short2 = client
        .get(format!("{gw_url}/v1/orders"))
        .header("Authorization", "Bearer short-exp")
        .send()
        .await
        .unwrap();
    assert_eq!(r_short2.status(), 200);
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        hits_before_exp + 2,
        "cache entry must not outlive token exp"
    );

    // 6. Concurrent miss coalescing (singleflight): 10 parallel requests -> strictly 1 IdP call
    let hits_before_sf = idp_hits.load(Ordering::SeqCst);
    let mut handles = Vec::new();
    for _ in 0..10 {
        let c = client.clone();
        let url = format!("{gw_url}/v1/orders");
        handles.push(tokio::spawn(async move {
            c.get(url)
                .header("Authorization", "Bearer coalesce-tok")
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), 200);
    }
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        hits_before_sf + 1,
        "10 concurrent misses for the same token must coalesce into 1 IdP call"
    );

    // 7. client_auth: post sends client_id & client_secret in form body (no Authorization header)
    let r_post = client
        .get(format!("{gw_url}/v1/post-auth"))
        .header("Authorization", "Bearer active-ok")
        .send()
        .await
        .unwrap();
    assert_eq!(r_post.status(), 200);
    assert!(last_basic_hdr.lock().is_none());
    let post_form = last_form_body.lock().clone();
    assert!(post_form.contains("client_id=post-client"));
    assert!(post_form.contains("client_secret=post-secret"));

    // 8. IdP outage -> fail closed with 503 (never fail open) and circuit breaker opens
    idp_down.store(true, Ordering::SeqCst);
    let hits_before_down = idp_hits.load(Ordering::SeqCst);
    for i in 0..3 {
        let r_down = client
            .get(format!("{gw_url}/v1/orders"))
            .header("Authorization", format!("Bearer uncached-down-{i}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_down.status(),
            503,
            "unreachable/failing IdP must fail closed with 503"
        );
    }
    // max_errors=2 opened the breaker on attempt 2, so attempt 3 was short-circuited without calling IdP
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        hits_before_down + 2,
        "open circuit breaker must short-circuit 3rd call without hitting IdP"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_cache_stampede_singleflight_coalescing_non_cacheable_and_distinct_keys() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let json_calls = Arc::new(AtomicUsize::new(0));
    let noop_calls = Arc::new(AtomicUsize::new(0));
    let cookie_calls = Arc::new(AtomicUsize::new(0));
    let err500_calls = Arc::new(AtomicUsize::new(0));
    let item_calls = Arc::new(AtomicUsize::new(0));

    let jc = Arc::clone(&json_calls);
    let nc = Arc::clone(&noop_calls);
    let cc = Arc::clone(&cookie_calls);
    let ec = Arc::clone(&err500_calls);
    let ic = Arc::clone(&item_calls);

    let upstream_url = spawn_mock_server(move |req| {
        let jc = Arc::clone(&jc);
        let nc = Arc::clone(&nc);
        let cc = Arc::clone(&cc);
        let ec = Arc::clone(&ec);
        let ic = Arc::clone(&ic);
        async move {
            let path = req.uri().path().to_string();
            match path.as_str() {
                "/slow-json" => {
                    let n = jc.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                    let body = format!(r#"{{"gen":{n}}}"#);
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(body)))
                        .unwrap()
                }
                "/slow-noop" => {
                    let n = nc.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/plain")
                        .body(Full::new(Bytes::from(format!("noop-gen-{n}"))))
                        .unwrap()
                }
                "/with-cookie" => {
                    let n = cc.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .header("set-cookie", format!("sid={n}; HttpOnly"))
                        .body(Full::new(Bytes::from(format!(r#"{{"call":{n}}}"#))))
                        .unwrap()
                }
                "/fail500" => {
                    ec.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .body(Full::new(Bytes::from_static(b"upstream boom")))
                        .unwrap()
                }
                "/items/slow" => {
                    ic.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from_static(br#"{"id":"slow"}"#)))
                        .unwrap()
                }
                "/items/fast" => {
                    ic.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from_static(br#"{"id":"fast"}"#)))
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
  timeout: "5s"
endpoints:
  - path: "/cached-json"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "150ms"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/slow-json"
  - path: "/cached-noop"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/slow-noop"
  - path: "/cached-cookie"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/with-cookie"
  - path: "/cached-500"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/fail500"
  - path: "/items/{{id}}"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/items/{{id}}"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. 50 concurrent requests on missing key (json mode) -> strictly 1 upstream call, 1 MISS + 49 COALESCED
    let mut handles = Vec::with_capacity(50);
    for i in 0..50 {
        let c = client.clone();
        let url = format!("{gw_url}/cached-json");
        handles.push(tokio::spawn(async move {
            let rid = format!("req-{i}");
            let r = c
                .get(url)
                .header("x-request-id", &rid)
                .send()
                .await
                .unwrap();
            let status = r.status();
            let x_cache = r
                .headers()
                .get("x-axle-cache")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let echo_rid = r
                .headers()
                .get("x-request-id")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let body = r.text().await.unwrap();
            (status, x_cache, rid, echo_rid, body)
        }));
    }
    let mut misses = 0usize;
    let mut coalesced = 0usize;
    for h in handles {
        let (status, x_cache, rid, echo_rid, body) = h.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(echo_rid, rid, "each waiter keeps its own X-Request-Id");
        assert_eq!(body, r#"{"gen":1}"#);
        match x_cache.as_str() {
            "MISS" => misses += 1,
            "COALESCED" => coalesced += 1,
            other => panic!("unexpected x-axle-cache: {other}"),
        }
    }
    assert_eq!(json_calls.load(Ordering::SeqCst), 1);
    assert_eq!(misses, 1);
    assert_eq!(coalesced, 49);

    let prom = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        prom.contains("axle_cache_coalesced_total 49\n"),
        "expected axle_cache_coalesced_total 49, got:\n{prom}"
    );

    // Wait for TTL (150ms) to expire and repeat 50 concurrent requests -> strictly 1 more upstream call
    tokio::time::sleep(std::time::Duration::from_millis(180)).await;
    let mut exp_handles = Vec::with_capacity(50);
    for _ in 0..50 {
        let c = client.clone();
        let url = format!("{gw_url}/cached-json");
        exp_handles.push(tokio::spawn(async move {
            let r = c.get(url).send().await.unwrap();
            (r.status(), r.text().await.unwrap())
        }));
    }
    for h in exp_handles {
        let (status, body) = h.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, r#"{"gen":2}"#);
    }
    assert_eq!(json_calls.load(Ordering::SeqCst), 2);

    // 2. Also coalesces in no-op passthrough cached mode
    let mut noop_handles = Vec::with_capacity(20);
    for _ in 0..20 {
        let c = client.clone();
        let url = format!("{gw_url}/cached-noop");
        noop_handles.push(tokio::spawn(async move {
            let r = c.get(url).send().await.unwrap();
            (r.status(), r.text().await.unwrap())
        }));
    }
    for h in noop_handles {
        let (status, body) = h.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "noop-gen-1");
    }
    assert_eq!(noop_calls.load(Ordering::SeqCst), 1);

    // 3. Non-cacheable Set-Cookie response is NEVER shared: 5 concurrent callers -> 5 distinct Set-Cookie values
    let mut cookie_handles = Vec::with_capacity(5);
    for _ in 0..5 {
        let c = client.clone();
        let url = format!("{gw_url}/cached-cookie");
        cookie_handles.push(tokio::spawn(async move {
            let r = c.get(url).send().await.unwrap();
            let status = r.status();
            let cookie = r
                .headers()
                .get("set-cookie")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let x_cache = r
                .headers()
                .get("x-axle-cache")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            (status, cookie, x_cache)
        }));
    }
    let mut seen_cookies = std::collections::HashSet::new();
    for h in cookie_handles {
        let (status, cookie, x_cache) = h.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(x_cache, "MISS");
        assert!(
            seen_cookies.insert(cookie.clone()),
            "Set-Cookie was shared across callers: {cookie}"
        );
    }
    assert_eq!(cookie_calls.load(Ordering::SeqCst), 5);

    // 4. Non-cacheable 500 response is NOT shared: all 5 callers make their own upstream call
    let mut err_handles = Vec::with_capacity(5);
    for _ in 0..5 {
        let c = client.clone();
        let url = format!("{gw_url}/cached-500");
        err_handles.push(tokio::spawn(async move {
            c.get(url).send().await.unwrap().status()
        }));
    }
    for h in err_handles {
        assert_eq!(h.await.unwrap(), 500);
    }
    assert_eq!(err500_calls.load(Ordering::SeqCst), 5);

    // 5. Different keys are not coalesced together: /items/fast finishes immediately while /items/slow is in-flight
    let slow_c = client.clone();
    let slow_url = format!("{gw_url}/items/slow");
    let slow_task = tokio::spawn(async move { slow_c.get(slow_url).send().await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let fast_start = std::time::Instant::now();
    let fast_resp = client
        .get(format!("{gw_url}/items/fast"))
        .send()
        .await
        .unwrap();
    assert_eq!(fast_resp.status(), 200);
    assert!(
        fast_start.elapsed() < std::time::Duration::from_millis(120),
        "distinct key /items/fast waited behind /items/slow ({:?})",
        fast_start.elapsed()
    );
    assert_eq!(slow_task.await.unwrap().status(), 200);
    assert_eq!(item_calls.load(Ordering::SeqCst), 2);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_cache_singleflight_leader_disconnect_and_leader_timeout_takeover() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;

    let disc_calls = Arc::new(AtomicUsize::new(0));
    let first_started = Arc::new(tokio::sync::Notify::new());
    let timeout_calls = Arc::new(AtomicUsize::new(0));

    let dc = Arc::clone(&disc_calls);
    let fs = Arc::clone(&first_started);
    let tc = Arc::clone(&timeout_calls);

    let upstream_url = spawn_mock_server(move |req| {
        let dc = Arc::clone(&dc);
        let fs = Arc::clone(&fs);
        let tc = Arc::clone(&tc);
        async move {
            match req.uri().path() {
                "/disconnect-case" => {
                    let n = dc.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        fs.notify_one();
                        // Hold first call until cancelled by leader client disconnect
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    } else {
                        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(format!(r#"{{"attempt":{n}}}"#))))
                        .unwrap()
                }
                "/timeout-takeover" => {
                    let n = tc.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(format!(r#"{{"attempt":{n}}}"#))))
                        .unwrap()
                }
                "/hang-all" => {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(br#"{}"#)))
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
  timeout: "5s"
endpoints:
  - path: "/disc"
    method: "GET"
    timeout: "2s"
    output_encoding: "json"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/disconnect-case"
  - path: "/to-takeover"
    method: "GET"
    timeout: "220ms"
    output_encoding: "json"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/timeout-takeover"
  - path: "/hang"
    method: "GET"
    timeout: "150ms"
    output_encoding: "json"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/hang-all"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap().to_string();
    let client = reqwest::Client::new();

    // 1. Leader connects on raw TCP, triggers upstream call #1, then disconnects mid-flight;
    //    5 waiting clients must complete with 200 and strictly 1 waiter takes over (total upstream calls == 2).
    let mut raw_leader = tokio::net::TcpStream::connect(&gw_addr).await.unwrap();
    raw_leader
        .write_all(b"GET /disc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    first_started.notified().await;

    let mut waiters = Vec::with_capacity(5);
    for _ in 0..5 {
        let c = client.clone();
        let url = format!("{gw_url}/disc");
        waiters.push(tokio::spawn(async move {
            let r = c.get(url).send().await.unwrap();
            (r.status(), r.text().await.unwrap())
        }));
    }
    // Give waiters a moment to queue on the leader's in-flight watch channel
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    // Abort leader client connection mid-flight
    drop(raw_leader);

    for w in waiters {
        let (status, body) = w.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, r#"{"attempt":2}"#);
    }
    assert_eq!(
        disc_calls.load(Ordering::SeqCst),
        2,
        "exactly 1 waiter must take over after leader disconnect"
    );

    // 2. Leader times out at 220ms; staggered waiter (started at +100ms, deadline +320ms) takes over and succeeds
    let leader_c = client.clone();
    let leader_url = format!("{gw_url}/to-takeover");
    let leader_task = tokio::spawn(async move { leader_c.get(leader_url).send().await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let waiter_resp = client
        .get(format!("{gw_url}/to-takeover"))
        .send()
        .await
        .unwrap();
    assert_eq!(leader_task.await.unwrap().status(), 504);
    assert_eq!(waiter_resp.status(), 200);
    assert_eq!(waiter_resp.text().await.unwrap(), r#"{"attempt":2}"#);

    // 3. When all upstream attempts hang, all concurrent waiters get 504 within their deadline and none hangs
    let hang_start = std::time::Instant::now();
    let mut hang_handles = Vec::with_capacity(5);
    for _ in 0..5 {
        let c = client.clone();
        let url = format!("{gw_url}/hang");
        hang_handles.push(tokio::spawn(async move {
            c.get(url).send().await.unwrap().status()
        }));
    }
    for h in hang_handles {
        assert_eq!(h.await.unwrap(), 504);
    }
    assert!(
        hang_start.elapsed() < std::time::Duration::from_millis(800),
        "waiters hung past endpoint deadline: {:?}",
        hang_start.elapsed()
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_cache_stale_while_revalidate_refresh_failure_and_reload_cancellation() {
    use axle::server::{reload_state_from_config, run_server};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let version = Arc::new(AtomicUsize::new(1));
    let calls = Arc::new(AtomicUsize::new(0));
    let slow_ms = Arc::new(AtomicUsize::new(0));
    let fail_mode = Arc::new(AtomicBool::new(false));
    let reload_refresh_started = Arc::new(tokio::sync::Notify::new());
    let reload_refresh_completed = Arc::new(AtomicBool::new(false));
    let hold_reload_refresh = Arc::new(AtomicBool::new(false));

    let v_c = Arc::clone(&version);
    let c_c = Arc::clone(&calls);
    let s_c = Arc::clone(&slow_ms);
    let f_c = Arc::clone(&fail_mode);
    let rs_c = Arc::clone(&reload_refresh_started);
    let rc_c = Arc::clone(&reload_refresh_completed);
    let hr_c = Arc::clone(&hold_reload_refresh);

    let upstream_url = spawn_mock_server(move |req| {
        let v_c = Arc::clone(&v_c);
        let c_c = Arc::clone(&c_c);
        let s_c = Arc::clone(&s_c);
        let f_c = Arc::clone(&f_c);
        let rs_c = Arc::clone(&rs_c);
        let rc_c = Arc::clone(&rc_c);
        let hr_c = Arc::clone(&hr_c);
        async move {
            let path = req.uri().path().to_string();
            c_c.fetch_add(1, Ordering::SeqCst);
            if path == "/reload-swr" && hr_c.load(Ordering::SeqCst) {
                rs_c.notify_one();
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                rc_c.store(true, Ordering::SeqCst);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"v":"reloaded"}"#)))
                    .unwrap();
            }
            let delay = s_c.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay as u64)).await;
            }
            if f_c.load(Ordering::SeqCst) {
                return Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"fail")))
                    .unwrap();
            }
            let v = v_c.load(Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(format!(r#"{{"v":{v}}}"#))))
                .unwrap()
        }
    })
    .await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let yaml_v1 = format!(
        r#"
version: 1
server:
  listen: "{addr}"
  timeout: "2s"
endpoints:
  - path: "/swr"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "120ms"
    cache_stale_while_revalidate: "500ms"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/data"
  - path: "/reload-swr"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "80ms"
    cache_stale_while_revalidate: "1s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/reload-swr"
"#
    );

    let cfg_v1 = GatewayConfig::from_yaml_str(&yaml_v1).unwrap();
    let state_v1 = GatewayState::from_config(&cfg_v1).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state_v1));
    let (tx, rx) = oneshot::channel::<()>();
    let h_clone = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = run_server(h_clone, async {
            let _ = rx.await;
        })
        .await;
    });
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let gw_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Prime cache with v1
    let r1 = client.get(format!("{gw_url}/swr")).send().await.unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(r1.text().await.unwrap(), r#"{"v":1}"#);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 2. Wait past TTL (120ms) into SWR window (500ms); slow upstream to 180ms returning v2
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    version.store(2, Ordering::SeqCst);
    slow_ms.store(180, Ordering::SeqCst);

    // 10 concurrent requests within SWR window get STALE instantly (<80ms, well under 180ms upstream)
    // and trigger strictly 1 background refresh.
    let swr_start = std::time::Instant::now();
    let mut swr_handles = Vec::with_capacity(10);
    for _ in 0..10 {
        let c = client.clone();
        let url = format!("{gw_url}/swr");
        swr_handles.push(tokio::spawn(async move {
            let r = c.get(url).send().await.unwrap();
            let status = r.status();
            let x_cache = r
                .headers()
                .get("x-axle-cache")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let body = r.text().await.unwrap();
            (status, x_cache, body)
        }));
    }
    for h in swr_handles {
        let (status, x_cache, body) = h.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(x_cache, "STALE");
        assert_eq!(body, r#"{"v":1}"#);
    }
    assert!(
        swr_start.elapsed() < std::time::Duration::from_millis(100),
        "STALE responses must return immediately without waiting for slow upstream ({:?})",
        swr_start.elapsed()
    );

    // Wait for the single background refresh (180ms) to finish -> next request is HIT with v2
    tokio::time::sleep(std::time::Duration::from_millis(230)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "strictly 1 background refresh must have occurred"
    );
    let r_hit = client.get(format!("{gw_url}/swr")).send().await.unwrap();
    assert_eq!(r_hit.status(), 200);
    assert_eq!(r_hit.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(r_hit.text().await.unwrap(), r#"{"v":2}"#);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // 3. Refresh failure keeps serving stale until SWR window ends, then behaves as normal miss
    slow_ms.store(0, Ordering::SeqCst);
    fail_mode.store(true, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let r_stale_fail = client.get(format!("{gw_url}/swr")).send().await.unwrap();
    assert_eq!(r_stale_fail.status(), 200);
    assert_eq!(r_stale_fail.headers().get("x-axle-cache").unwrap(), "STALE");
    assert_eq!(r_stale_fail.text().await.unwrap(), r#"{"v":2}"#);
    // Let failed background refresh finish; stale entry must still be served within window
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    let r_still_stale = client.get(format!("{gw_url}/swr")).send().await.unwrap();
    assert_eq!(r_still_stale.status(), 200);
    assert_eq!(
        r_still_stale.headers().get("x-axle-cache").unwrap(),
        "STALE"
    );
    assert_eq!(r_still_stale.text().await.unwrap(), r#"{"v":2}"#);

    // Wait past the 500ms SWR window -> normal miss (upstream is failing -> 502)
    tokio::time::sleep(std::time::Duration::from_millis(480)).await;
    let r_expired_miss = client.get(format!("{gw_url}/swr")).send().await.unwrap();
    assert_eq!(r_expired_miss.status(), 502);

    // 4. SWR + reload: background refresh aborts when old GatewayState drops on reload
    fail_mode.store(false, Ordering::SeqCst);
    let r_prime = client
        .get(format!("{gw_url}/reload-swr"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_prime.status(), 200);
    tokio::time::sleep(std::time::Duration::from_millis(110)).await;

    hold_reload_refresh.store(true, Ordering::SeqCst);
    let r_trig = client
        .get(format!("{gw_url}/reload-swr"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_trig.status(), 200);
    assert_eq!(r_trig.headers().get("x-axle-cache").unwrap(), "STALE");

    // Wait until the background refresh actually reaches the mock upstream
    reload_refresh_started.notified().await;
    assert!(!reload_refresh_completed.load(Ordering::SeqCst));

    let old_cache = holder
        .load()
        .config
        .endpoints
        .iter()
        .find(|e| e.path == "/reload-swr")
        .unwrap()
        .cache
        .clone()
        .unwrap();
    assert_eq!(
        old_cache.in_flight_len(),
        1,
        "SWR background refresh must be in-flight before reload"
    );

    // Reload config so old GatewayState drops -> SwrLifecycle aborts background refresh immediately
    let yaml_v2 = yaml_v1.replace("cache_ttl: \"80ms\"", "cache_ttl: \"5s\"");
    let cfg_v2 = GatewayConfig::from_yaml_str(&yaml_v2).unwrap();
    reload_state_from_config(&holder, &cfg_v2).unwrap();

    // Give cancellation a brief moment (far less than the 400ms upstream sleep);
    // old SWR task must abort immediately and release its in_flight slot.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        old_cache.in_flight_len(),
        0,
        "aborted old SWR background task must release its singleflight slot immediately on GatewayState drop"
    );
    let new_cache = holder
        .load()
        .config
        .endpoints
        .iter()
        .find(|e| e.path == "/reload-swr")
        .unwrap()
        .cache
        .clone()
        .unwrap();
    assert_eq!(new_cache.in_flight_len(), 0);
    assert!(
        new_cache.is_empty(),
        "aborted old SWR task must never populate the reloaded cache"
    );

    let _ = tx.send(());
}

#[tokio::test]
async fn test_health_probe_drains_body_and_reuses_keepalive_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let probe_requests = Arc::new(AtomicUsize::new(0));

    let accepts_c = Arc::clone(&tcp_accepts);
    let reqs_c = Arc::clone(&probe_requests);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            accepts_c.fetch_add(1, Ordering::SeqCst);
            let reqs_inner = Arc::clone(&reqs_c);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    reqs_inner.fetch_add(1, Ordering::SeqCst);
                    let body = br#"{"status":"healthy","details":"non-empty-payload"}"#;
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(body);
                    if stream.write_all(&resp).await.is_err() {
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
  timeout: "2s"
endpoints:
  - path: "/hc"
    method: "GET"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/health"
        health_check:
          path: "/health"
          interval: "30ms"
          timeout: "500ms"
          healthy_threshold: 1
          unhealthy_threshold: 2
"#
    );

    let (_gw_url, tx) = start_gateway(&yaml).await;
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;

    let probes = probe_requests.load(Ordering::SeqCst);
    let accepts = tcp_accepts.load(Ordering::SeqCst);
    assert!(
        probes >= 3,
        "expected >= 3 active health probes, got {probes}"
    );
    assert_eq!(
        accepts, 1,
        "active health probes must drain body and reuse 1 keep-alive TCP connection (got {accepts} accepts for {probes} probes)"
    );

    let _ = tx.send(());
}

#[tokio::test]
async fn test_aggregate_body_error_triggers_passive_outlier_ejection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Broken host: sends valid HTTP 200 headers with Content-Length: 100 then drops TCP mid-body
    let broken_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broken_addr = broken_listener.local_addr().unwrap();
    let broken_hits = Arc::new(AtomicUsize::new(0));
    let broken_hits_c = Arc::clone(&broken_hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = broken_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&broken_hits_c);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if stream.read(&mut buf).await.is_ok() {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"partial\":",
                        )
                        .await;
                    // Abruptly close socket mid-body -> triggers BodyReadError::Io
                }
            });
        }
    });

    // Healthy host
    let good_hits = Arc::new(AtomicUsize::new(0));
    let good_hits_c = Arc::clone(&good_hits);
    let good_url = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&good_hits_c);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
endpoints:
  - path: "/agg-outlier"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://{broken_addr}", "{good_url}"]
        url_pattern: "/data"
        retries: 0
        outlier_detection:
          consecutive_failures: 1
          base_ejection_time: "5s"
          max_ejection_time: "10s"
"#
    );

    let (gw_url, tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // First request hits broken_addr (idx 0) -> 502 due to mid-body EOF -> must eject broken_addr!
    let r1 = client
        .get(format!("{gw_url}/agg-outlier"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 502);
    assert_eq!(broken_hits.load(Ordering::SeqCst), 1);

    // Subsequent 4 requests must all skip ejected broken_addr and succeed via good_url!
    for _ in 0..4 {
        let r = client
            .get(format!("{gw_url}/agg-outlier"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    assert_eq!(
        broken_hits.load(Ordering::SeqCst),
        1,
        "broken host must remain ejected after mid-body read failure"
    );
    assert_eq!(good_hits.load(Ordering::SeqCst), 4);

    let _ = tx.send(());
}

#[tokio::test]
async fn test_cors_preflight_rate_limited_non_cors_options_routed_and_cached_head_preserves_cl() {
    let options_hits = Arc::new(AtomicUsize::new(0));
    let head_hits = Arc::new(AtomicUsize::new(0));

    let opt_c = Arc::clone(&options_hits);
    let head_c = Arc::clone(&head_hits);
    let upstream_url = spawn_mock_server(move |req| {
        let opt_c = Arc::clone(&opt_c);
        let head_c = Arc::clone(&head_c);
        async move {
            if req.method() == http::Method::OPTIONS {
                opt_c.fetch_add(1, Ordering::SeqCst);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("X-Custom-Options", "from-upstream")
                    .body(Full::new(Bytes::from_static(b"options-ok")))
                    .unwrap();
            }
            if req.method() == http::Method::HEAD {
                head_c.fetch_add(1, Ordering::SeqCst);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_LENGTH, "12345")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
cors:
  allow_origins: ["https://allowed.example.com"]
  allow_methods: ["GET", "OPTIONS"]
  allow_credentials: true
endpoints:
  - path: "/custom-opt"
    method: "OPTIONS"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/custom-opt"

  - path: "/limited"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 1
      burst: 1
      strategy: "ip"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/limited"

  - path: "/cached-head"
    method: "HEAD"
    output_encoding: "no-op"
    cache_ttl: "60s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/cached-head"
"#
    );

    let (gw_url, tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Non-CORS OPTIONS (no Origin header) routes to explicit OPTIONS endpoint
    let non_cors = client
        .request(reqwest::Method::OPTIONS, format!("{gw_url}/custom-opt"))
        .send()
        .await
        .unwrap();
    assert_eq!(non_cors.status(), 200);
    assert_eq!(
        non_cors.headers().get("x-custom-options").unwrap(),
        "from-upstream"
    );
    assert_eq!(options_hits.load(Ordering::SeqCst), 1);

    // 2. CORS preflight on /limited consumes rate limit and returns 429 with Retry-After + RateLimit-*
    let pre1 = client
        .request(reqwest::Method::OPTIONS, format!("{gw_url}/limited"))
        .header("Origin", "https://allowed.example.com")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(pre1.status(), 204);

    let pre2 = client
        .request(reqwest::Method::OPTIONS, format!("{gw_url}/limited"))
        .header("Origin", "https://allowed.example.com")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(pre2.status(), 429);
    assert!(pre2.headers().get("retry-after").is_some());
    assert_eq!(pre2.headers().get("ratelimit-limit").unwrap(), "1");
    assert_eq!(pre2.headers().get("ratelimit-remaining").unwrap(), "0");
    assert!(pre2.headers().get("ratelimit-reset").is_some());

    // 3. Explicit HEAD route with cache_ttl preserves Content-Length: 12345 on both MISS and HIT
    let h1 = client
        .head(format!("{gw_url}/cached-head"))
        .send()
        .await
        .unwrap();
    assert_eq!(h1.status(), 200);
    assert_eq!(h1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(
        h1.headers().get(http::header::CONTENT_LENGTH).unwrap(),
        "12345"
    );

    let h2 = client
        .head(format!("{gw_url}/cached-head"))
        .send()
        .await
        .unwrap();
    assert_eq!(h2.status(), 200);
    assert_eq!(h2.headers().get("x-axle-cache").unwrap(), "HIT");
    assert_eq!(
        h2.headers().get(http::header::CONTENT_LENGTH).unwrap(),
        "12345",
        "cached explicit HEAD route must preserve upstream Content-Length instead of overwriting with 0"
    );
    assert_eq!(head_hits.load(Ordering::SeqCst), 1);

    let _ = tx.send(());
}

#[tokio::test]
async fn test_retry_status_filter_budget_metrics_pruning_and_readiness_probe() {
    let calls_501 = Arc::new(AtomicUsize::new(0));
    let calls_429 = Arc::new(AtomicUsize::new(0));
    let calls_budget = Arc::new(AtomicUsize::new(0));

    let c501 = Arc::clone(&calls_501);
    let c429 = Arc::clone(&calls_429);
    let cbud = Arc::clone(&calls_budget);
    let upstream_url = spawn_mock_server(move |req| {
        let c501 = Arc::clone(&c501);
        let c429 = Arc::clone(&c429);
        let cbud = Arc::clone(&cbud);
        async move {
            match req.uri().path() {
                "/not-impl" => {
                    c501.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::NOT_IMPLEMENTED)
                        .body(Full::new(Bytes::from_static(b"not impl")))
                        .unwrap()
                }
                "/retry-429" => {
                    let n = c429.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Response::builder()
                            .status(StatusCode::TOO_MANY_REQUESTS)
                            .body(Full::new(Bytes::from_static(b"slow down")))
                            .unwrap()
                    } else {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::from_static(br#"{"retried":true}"#)))
                            .unwrap()
                    }
                }
                "/always-503" => {
                    cbud.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .body(Full::new(Bytes::from_static(b"down")))
                        .unwrap()
                }
                _ => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                    .unwrap(),
            }
        }
    })
    .await;

    let yaml_v1 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
  connect_timeout: "1s"
endpoints:
  - path: "/ep-501"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/not-impl"
        retries: 3
        retry_backoff: "1ms"

  - path: "/ep-429"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/retry-429"
        retries: 2
        retry_backoff: "1ms"
        retry_on_status: [429, 503]

  - path: "/ep-budget"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/always-503"
        retries: 3
        retry_backoff: "1ms"
        retry_budget:
          ratio: 0.1
          min_retries_per_sec: 0
        circuit_breaker:
          max_errors: 10
          timeout: "30s"

  - path: "/ep-cached"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "60s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"

  - path: "/ep-removed-on-reload"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );

    let (gw_url, holder, tx) = start_gateway_with_holder(&yaml_v1).await;
    let client = reqwest::Client::new();

    // 1. HEAD /__health and GET/HEAD /__ready return 200 OK
    let head_health = client
        .head(format!("{gw_url}/__health"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_health.status(), 200);
    assert!(head_health
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .is_some());

    let ready_get = client
        .get(format!("{gw_url}/__ready"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready_get.status(), 200);
    let ready_json: Value = ready_get.json().await.unwrap();
    assert_eq!(ready_json["status"], "ready");

    let ready_head = client
        .head(format!("{gw_url}/__ready"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready_head.status(), 200);

    // 2. 501 Not Implemented is NOT retried by default
    let r501 = client.get(format!("{gw_url}/ep-501")).send().await.unwrap();
    assert_eq!(r501.status(), 501);
    assert_eq!(
        calls_501.load(Ordering::SeqCst),
        1,
        "501 Not Implemented must not be retried"
    );

    // 3. Explicit retry_on_status: [429, 503] retries 429 and succeeds on attempt 2
    let r429 = client.get(format!("{gw_url}/ep-429")).send().await.unwrap();
    assert_eq!(r429.status(), 200);
    assert_eq!(calls_429.load(Ordering::SeqCst), 2);

    // 4. Retry budget (ratio=0.1, min_retries_per_sec=0) blocks retry on first failing request
    let rbud = client
        .get(format!("{gw_url}/ep-budget"))
        .send()
        .await
        .unwrap();
    assert_eq!(rbud.status(), 503);
    assert_eq!(
        calls_budget.load(Ordering::SeqCst),
        1,
        "exhausted retry budget must skip retry attempts"
    );

    // 5. Prime cache & removed endpoint, then check new operational metrics
    assert_eq!(
        client
            .get(format!("{gw_url}/ep-cached"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/ep-removed-on-reload"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let m1 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(m1.contains("axle_active_connections "));
    assert!(m1.contains("axle_max_connections "));
    assert!(m1.contains("axle_retry_budget_exhausted_total 1"));
    assert!(m1.contains("axle_circuit_breaker_state{endpoint=\"GET /ep-budget\",backend=\"0\"} 0"));
    assert!(m1.contains("axle_cache_bytes{endpoint=\"GET /ep-cached\"}"));
    assert!(m1.contains("axle_cache_entries{endpoint=\"GET /ep-cached\"} 1"));
    assert!(m1.contains("axle_cache_total_bytes "));
    assert!(m1.contains("axle_rate_limit_overflow_total 0"));
    assert!(m1.contains("/ep-removed-on-reload"));

    // 6. SIGHUP reload removing /ep-removed-on-reload prunes stale metric series
    let yaml_v2 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
  connect_timeout: "1s"
endpoints:
  - path: "/ep-cached"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "60s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );
    let cfg_v2 = GatewayConfig::from_yaml_str(&yaml_v2).unwrap();
    reload_state_from_config(&holder, &cfg_v2).unwrap();

    let m2 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !m2.contains("/ep-removed-on-reload"),
        "removed endpoint metrics must be pruned on SIGHUP reload:\n{m2}"
    );
    assert!(m2.contains("/ep-cached"));

    // 7. Draining flag causes /__ready to return 503 while /__health stays 200
    holder.load().metrics.set_draining();
    let r_draining = client
        .get(format!("{gw_url}/__ready"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_draining.status(), 503);
    let r_live = client
        .get(format!("{gw_url}/__health"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_live.status(), 200);

    let _ = tx.send(());
}

#[tokio::test]
async fn test_auth_async_io_clamped_to_endpoint_deadline() {
    // Slow introspection IdP that sleeps 500ms before responding
    let slow_idp = spawn_mock_server(|_req| async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"active":true}"#)))
            .unwrap()
    })
    .await;

    let upstream_url = spawn_mock_server(|_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
endpoints:
  - path: "/short-deadline"
    method: "GET"
    timeout: "120ms"
    auth:
      introspection:
        url: "{slow_idp}/introspect"
        client_id: "gw"
        client_secret: "secret"
        timeout: "3s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );

    let (gw_url, tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    let t0 = std::time::Instant::now();
    let resp = client
        .get(format!("{gw_url}/short-deadline"))
        .header("Authorization", "Bearer tok-123")
        .send()
        .await
        .unwrap();
    let elapsed = t0.elapsed();

    assert_eq!(resp.status(), 504);
    assert!(
        elapsed < std::time::Duration::from_millis(350),
        "auth introspection must be clamped to 120ms endpoint_deadline, took {elapsed:?}"
    );

    let _ = tx.send(());
}

#[tokio::test]
async fn test_path_and_header_manipulation_strip_add_prefix_and_request_response_headers() {
    let upstream_url = spawn_mock_server(|req| async move {
        let uri = req.uri().to_string();
        let mut echo_hdrs = serde_json::Map::new();
        for (k, v) in req.headers() {
            if let Ok(s) = v.to_str() {
                echo_hdrs.insert(k.as_str().to_string(), Value::String(s.to_string()));
            }
        }
        let body = serde_json::json!({
            "upstream_uri": uri,
            "headers": echo_hdrs,
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .header("Server", "nginx/1.25-internal")
            .header("X-Powered-By", "secret-framework")
            .header("X-Upstream-Only", "strip-me")
            .header("Cache-Control", "public, max-age=999")
            .header("X-Appended", "from-upstream")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
request_headers:
  X-Layer: "global"
  X-Global-Only: "yes"
remove_request_headers:
  - "X-Strip-Global"
set_response_headers:
  Cache-Control: "public, max-age=60"
  X-Frame-Options: "DENY"
remove_response_headers:
  - "Server"
  - "X-Powered-By"
response_headers:
  X-Appended: "from-gateway"
endpoints:
  # 1. Omitted url_pattern + strip_prefix + add_prefix + full header manipulation in no-op mode
  - path: "/api/v1/{{*rest}}"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    input_query_strings: ["*"]
    request_headers:
      X-Layer: "endpoint"
      X-Ep-Only: "yes"
    remove_request_headers:
      - "X-Strip-Endpoint"
    set_response_headers:
      Cache-Control: "private, max-age=10"
    remove_response_headers:
      - "X-Upstream-Only"
    backends:
      - hosts: ["{upstream_url}"]
        strip_prefix: "/api/v1"
        add_prefix: "/internal/v2"
        extra_headers:
          X-Layer: "backend"
        remove_request_headers:
          - "X-Strip-Backend"

  # 2. Segment boundary test: /api/v10/... must NOT have /api/v1 stripped
  - path: "/api/v10/{{*rest}}"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        strip_prefix: "/api/v1"
        add_prefix: "/internal/v2"

  # 3. Exact prefix match with strip_prefix only -> "/"
  - path: "/legacy"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        strip_prefix: "/legacy"

  # 4. Parameterized url_pattern with static query + strip_prefix + add_prefix in json mode
  - path: "/items/{{id}}"
    method: "GET"
    output_encoding: "json"
    input_headers: ["*"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/v1/catalog/{{id}}?fmt=full"
        strip_prefix: "/v1"
        add_prefix: "/v3"
        remove_request_headers: ["X-Strip-Backend"]
"#
    );

    let (gw_url, tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Omitted url_pattern + strip_prefix + add_prefix + header rules
    let r1 = client
        .get(format!("{gw_url}/api/v1/users/42?lang=id"))
        .header("X-Keep-Me", "kept")
        .header("X-Strip-Global", "bad1")
        .header("X-Strip-Endpoint", "bad2")
        .header("X-Strip-Backend", "bad3")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    // Response headers: removed upstream headers are gone
    assert!(r1.headers().get("server").is_none());
    assert!(r1.headers().get("x-powered-by").is_none());
    assert!(r1.headers().get("x-upstream-only").is_none());
    // set_response_headers replaced upstream Cache-Control (strictly 1 value, endpoint won over global)
    let cc_vals: Vec<&str> = r1
        .headers()
        .get_all("cache-control")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(cc_vals, vec!["private, max-age=10"]);
    assert_eq!(r1.headers().get("x-frame-options").unwrap(), "DENY");
    // response_headers preserved backwards-compatible append behavior
    let app_vals: Vec<&str> = r1
        .headers()
        .get_all("x-appended")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(app_vals, vec!["from-upstream", "from-gateway"]);

    let j1: Value = r1.json().await.unwrap();
    assert_eq!(j1["upstream_uri"], "/internal/v2/users/42?lang=id");
    assert_eq!(j1["headers"]["x-keep-me"], "kept");
    assert!(j1["headers"].get("x-strip-global").is_none());
    assert!(j1["headers"].get("x-strip-endpoint").is_none());
    assert!(j1["headers"].get("x-strip-backend").is_none());
    // Request header override precedence: global < endpoint < backend extra_headers
    assert_eq!(j1["headers"]["x-layer"], "backend");
    assert_eq!(j1["headers"]["x-global-only"], "yes");
    assert_eq!(j1["headers"]["x-ep-only"], "yes");

    // 2. Segment boundary safety: /api/v10/users must NOT strip /api/v1
    let j2: Value = client
        .get(format!("{gw_url}/api/v10/users"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(j2["upstream_uri"], "/internal/v2/api/v10/users");

    // 3. Exact match with strip_prefix only -> "/"
    let j3: Value = client
        .get(format!("{gw_url}/legacy"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(j3["upstream_uri"], "/");

    // 4. Parameterized url_pattern with static query + strip_prefix + add_prefix in json mode
    let j4: Value = client
        .get(format!("{gw_url}/items/99"))
        .header("X-Strip-Backend", "gone")
        .header("X-Keep-Json", "ok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(j4["upstream_uri"], "/v3/catalog/99?fmt=full");
    assert!(j4["headers"].get("x-strip-backend").is_none());
    assert_eq!(j4["headers"]["x-keep-json"], "ok");
    assert_eq!(j4["headers"]["x-layer"], "global");

    let _ = tx.send(());
}

#[tokio::test]
async fn test_rate_limit_by_identity_header_api_key_and_jwt_claim() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header};

    let upstream_url = spawn_mock_server(|_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let jwt_secret = "identity-rl-jwt-secret-0123456789abcdef";
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
endpoints:
  - path: "/rl-header"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.5
      burst: 1
      strategy: "header"
      header: "X-Tenant-Id"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"

  - path: "/rl-apikey"
    method: "GET"
    output_encoding: "no-op"
    auth:
      api_key:
        header: "X-API-Key"
        keys: ["key-alpha", "key-beta"]
    rate_limit:
      per_second: 0.5
      burst: 1
      strategy: "api_key"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"

  - path: "/rl-jwt"
    method: "GET"
    output_encoding: "no-op"
    auth:
      jwt:
        secret: "{jwt_secret}"
        algorithm: "HS256"
    rate_limit:
      per_second: 0.5
      burst: 1
      strategy: "jwt_claim"
      claim: "tenant.id"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ok"
"#
    );

    let (gw_url, tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. strategy: header (independent buckets per X-Tenant-Id from the same IP; missing falls back to IP)
    let h_a1 = client
        .get(format!("{gw_url}/rl-header"))
        .header("X-Tenant-Id", "tenant-a")
        .send()
        .await
        .unwrap();
    assert_eq!(h_a1.status(), 200);
    let h_a2 = client
        .get(format!("{gw_url}/rl-header"))
        .header("X-Tenant-Id", "tenant-a")
        .send()
        .await
        .unwrap();
    assert_eq!(h_a2.status(), 429);
    assert!(h_a2.headers().get("retry-after").is_some());

    // Different tenant from same IP is NOT blocked
    let h_b1 = client
        .get(format!("{gw_url}/rl-header"))
        .header("X-Tenant-Id", "tenant-b")
        .send()
        .await
        .unwrap();
    assert_eq!(h_b1.status(), 200);

    // Missing header falls back to IP bucket
    let h_no1 = client
        .get(format!("{gw_url}/rl-header"))
        .send()
        .await
        .unwrap();
    assert_eq!(h_no1.status(), 200);
    let h_no2 = client
        .get(format!("{gw_url}/rl-header"))
        .send()
        .await
        .unwrap();
    assert_eq!(h_no2.status(), 429);

    // 2. strategy: api_key (runs post-auth: invalid keys get 401; valid keys get isolated buckets)
    let k_bad = client
        .get(format!("{gw_url}/rl-apikey"))
        .header("X-API-Key", "bogus-key")
        .send()
        .await
        .unwrap();
    assert_eq!(k_bad.status(), 401);

    let k_a1 = client
        .get(format!("{gw_url}/rl-apikey"))
        .header("X-API-Key", "key-alpha")
        .send()
        .await
        .unwrap();
    assert_eq!(k_a1.status(), 200);
    let k_a2 = client
        .get(format!("{gw_url}/rl-apikey"))
        .header("X-API-Key", "key-alpha")
        .send()
        .await
        .unwrap();
    assert_eq!(k_a2.status(), 429);

    let k_b1 = client
        .get(format!("{gw_url}/rl-apikey"))
        .header("X-API-Key", "key-beta")
        .send()
        .await
        .unwrap();
    assert_eq!(k_b1.status(), 200);

    // 3. strategy: jwt_claim (nested dot-path `tenant.id`; missing claim falls back to IP)
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let make_tok = |claims: Value| {
        jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(jwt_secret.as_bytes()).unwrap(),
        )
        .unwrap()
    };
    let tok_t1 = make_tok(serde_json::json!({ "exp": exp, "tenant": { "id": "org-1" } }));
    let tok_t2 = make_tok(serde_json::json!({ "exp": exp, "tenant": { "id": "org-2" } }));
    let tok_no_claim = make_tok(serde_json::json!({ "exp": exp, "sub": "anon" }));

    assert_eq!(
        client
            .get(format!("{gw_url}/rl-jwt"))
            .header("Authorization", format!("Bearer {tok_t1}"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/rl-jwt"))
            .header("Authorization", format!("Bearer {tok_t1}"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/rl-jwt"))
            .header("Authorization", format!("Bearer {tok_t2}"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // Missing claim falls back to IP bucket
    assert_eq!(
        client
            .get(format!("{gw_url}/rl-jwt"))
            .header("Authorization", format!("Bearer {tok_no_claim}"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/rl-jwt"))
            .header("Authorization", format!("Bearer {tok_no_claim}"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    let _ = tx.send(());
}

#[tokio::test]
async fn test_weighted_canary_lb_failover_and_least_connections() {
    let stable_hits = Arc::new(AtomicUsize::new(0));
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let fail_stable = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let sh_c = Arc::clone(&stable_hits);
    let fs_c = Arc::clone(&fail_stable);
    let stable_url = spawn_mock_server(move |_req| {
        let sh = Arc::clone(&sh_c);
        let fs = Arc::clone(&fs_c);
        async move {
            sh.fetch_add(1, Ordering::SeqCst);
            if fs.load(Ordering::SeqCst) {
                return Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(Full::new(Bytes::from_static(b"down")))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"variant":"stable"}"#)))
                .unwrap()
        }
    })
    .await;

    let ch_c = Arc::clone(&canary_hits);
    let canary_url = spawn_mock_server(move |_req| {
        let ch = Arc::clone(&ch_c);
        async move {
            ch.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"variant":"canary"}"#)))
                .unwrap()
        }
    })
    .await;

    // Slow host (holds /slow open for 200ms) vs fast host for least_connections test
    let slow_started = Arc::new(tokio::sync::Notify::new());
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let fast_hits = Arc::new(AtomicUsize::new(0));

    let ss_c = Arc::clone(&slow_started);
    let slh_c = Arc::clone(&slow_hits);
    let slow_url = spawn_mock_server(move |_req| {
        let ss = Arc::clone(&ss_c);
        let slh = Arc::clone(&slh_c);
        async move {
            slh.fetch_add(1, Ordering::SeqCst);
            ss.notify_one();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"slow")))
                .unwrap()
        }
    })
    .await;

    let fh_c = Arc::clone(&fast_hits);
    let fast_url = spawn_mock_server(move |_req| {
        let fh = Arc::clone(&fh_c);
        async move {
            fh.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"fast")))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
endpoints:
  - path: "/canary"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts:
          - url: "{stable_url}"
            weight: 90
          - url: "{canary_url}"
            weight: 10
        url_pattern: "/ok"
        retries: 1
        retry_backoff: "1ms"

  - path: "/lc"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - lb_strategy: "least_connections"
        hosts: ["{slow_url}", "{fast_url}"]
        url_pattern: "/work"
"#
    );

    let (gw_url, tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. 20 requests to /canary -> exact smooth 90/10 split (18 stable, 2 canary)
    for _ in 0..20 {
        let r = client.get(format!("{gw_url}/canary")).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let _ = r.bytes().await.unwrap();
    }
    assert_eq!(stable_hits.load(Ordering::SeqCst), 18);
    assert_eq!(canary_hits.load(Ordering::SeqCst), 2);

    // 2. Retry failover: when stable (weight 90) returns 503, retry steps to canary and succeeds
    fail_stable.store(true, Ordering::SeqCst);
    let r_failover = client.get(format!("{gw_url}/canary")).send().await.unwrap();
    assert_eq!(r_failover.status(), 200);
    assert_eq!(r_failover.text().await.unwrap(), r#"{"variant":"canary"}"#);

    // 3. Least-connections: hold 1 slow request on slow_url (idx 0), then send 5 fast requests;
    //    all 5 must route to idle fast_url (0 in-flight < 1 in-flight)!
    let c_bg = client.clone();
    let gw_bg = gw_url.clone();
    let slow_task = tokio::spawn(async move {
        let r = c_bg.get(format!("{gw_bg}/lc")).send().await.unwrap();
        assert_eq!(r.status(), 200);
        r.text().await.unwrap()
    });
    slow_started.notified().await;

    for _ in 0..5 {
        let r = client.get(format!("{gw_url}/lc")).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.text().await.unwrap(), "fast");
    }
    assert_eq!(slow_hits.load(Ordering::SeqCst), 1);
    assert_eq!(fast_hits.load(Ordering::SeqCst), 5);
    assert_eq!(slow_task.await.unwrap(), "slow");

    let _ = tx.send(());
}

#[tokio::test]
async fn test_prometheus_metrics_non_interleaved_and_429_deadline_does_not_trip_breaker() {
    let up_429_hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&up_429_hits);
    let up_url = spawn_mock_server(move |req| {
        let hits = Arc::clone(&hits_c);
        async move {
            if req.uri().path() == "/limited" {
                hits.fetch_add(1, Ordering::SeqCst);
                // Sleep 40ms so remaining endpoint_timeout (< 80ms) cannot fit retry_backoff (200ms)
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                return Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .header("retry-after", "7")
                    .body(Full::new(Bytes::from_static(b"upstream-429-body")))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
endpoints:
  - path: "/cached-a"
    method: "GET"
    cache_ttl: "30s"
    backends:
      - lb_strategy: "least_connections"
        hosts: ["{up_url}"]
        url_pattern: "/ok"
  - path: "/cached-b"
    method: "GET"
    cache_ttl: "30s"
    backends:
      - lb_strategy: "least_connections"
        hosts: ["{up_url}"]
        url_pattern: "/ok"
  - path: "/retry-429"
    method: "GET"
    output_encoding: "no-op"
    timeout: "100ms"
    backends:
      - hosts: ["{up_url}"]
        url_pattern: "/limited"
        retries: 2
        retry_backoff: "200ms"
        retry_on_status: [429]
        circuit_breaker:
          max_errors: 1
          timeout: "30s"
"#
    );

    let (gw_url, tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Trigger 429 where retry_backoff (200ms) exceeds remaining endpoint_deadline (~60ms):
    //    must preserve upstream 429 body + Retry-After header and NOT trip circuit breaker!
    let r1 = client
        .get(format!("{gw_url}/retry-429"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 429);
    assert_eq!(
        r1.headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("7")
    );
    assert_eq!(r1.text().await.unwrap(), "upstream-429-body");

    // Second request must still reach upstream (breaker stays closed, not 503)
    let r2 = client
        .get(format!("{gw_url}/retry-429"))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 429);
    assert_eq!(up_429_hits.load(Ordering::SeqCst), 2);

    // 2. Scrape /__metrics and verify every Prometheus metric family is emitted contiguously (no interleaving)
    let _ = client
        .get(format!("{gw_url}/cached-a"))
        .send()
        .await
        .unwrap();
    let _ = client
        .get(format!("{gw_url}/cached-b"))
        .send()
        .await
        .unwrap();
    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    let mut seen_families = std::collections::HashSet::new();
    let mut current_family: Option<String> = None;
    for line in metrics_text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let raw_name = line.split(&['{', ' '][..]).next().unwrap();
        let family = raw_name
            .strip_suffix("_bucket")
            .or_else(|| raw_name.strip_suffix("_sum"))
            .or_else(|| raw_name.strip_suffix("_count"))
            .unwrap_or(raw_name)
            .to_string();
        if current_family.as_deref() != Some(family.as_str()) {
            assert!(
                seen_families.insert(family.clone()),
                "Prometheus metric family '{family}' was interleaved across non-contiguous blocks:\n{metrics_text}"
            );
            current_family = Some(family);
        }
    }
    assert!(seen_families.contains("axle_cache_bytes"));
    assert!(seen_families.contains("axle_backend_host_healthy"));
    assert!(seen_families.contains("axle_rate_limit_overflow_total"));

    let _ = tx.send(());
}

#[tokio::test]
async fn test_host_and_subdomain_routing_precedence_cors_405_and_metrics() {
    let api_up = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"service":"api"}"#)))
            .unwrap()
    })
    .await;

    let admin_up = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"service":"admin"}"#)))
            .unwrap()
    })
    .await;

    let tenant_up = spawn_mock_server(|req| async move {
        let xfh = req
            .headers()
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(format!(
                r#"{{"service":"tenant","xfh":"{xfh}"}}"#
            ))))
            .unwrap()
    })
    .await;

    let wild_up = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"service":"wildcard"}"#)))
            .unwrap()
    })
    .await;

    let default_up = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"service":"default"}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
name: "host-routing-test"
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - hosts: ["api.example.com", "api-alt.example.com"]
    path: "/v1/info"
    method: "GET"
    cors:
      allow_origins: ["https://api-ui.example.com"]
    backends:
      - hosts: ["{api_up}"]
        url_pattern: "/info"
  - hosts: ["admin.example.com"]
    path: "/v1/info"
    method: "POST"
    cors:
      allow_origins: ["https://admin-ui.example.com"]
    backends:
      - hosts: ["{admin_up}"]
        url_pattern: "/info"
  - hosts: ["*.tenant.example.com"]
    path: "/v1/info"
    method: "GET"
    backends:
      - hosts: ["{tenant_up}"]
        url_pattern: "/info"
  - hosts: ["*.example.com"]
    path: "/v1/info"
    method: "GET"
    backends:
      - hosts: ["{wild_up}"]
        url_pattern: "/info"
  - path: "/v1/info"
    method: "GET"
    backends:
      - hosts: ["{default_up}"]
        url_pattern: "/info"
  - hosts: ["only.example.com"]
    path: "/v1/scoped-only"
    method: "GET"
    backends:
      - hosts: ["{api_up}"]
        url_pattern: "/scoped"
"#
    );

    let (gw_url, tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Exact host match (case-insensitive + port stripped)
    let r_api = client
        .get(format!("{gw_url}/v1/info"))
        .header("Host", "API.Example.COM:8443")
        .send()
        .await
        .unwrap();
    assert_eq!(r_api.status(), 200);
    let body: serde_json::Value = r_api.json().await.unwrap();
    assert_eq!(body["service"], "api");

    // 2. Second host on the same multi-host endpoint (with FQDN trailing dot)
    let r_alt = client
        .get(format!("{gw_url}/v1/info"))
        .header("Host", "api-alt.example.com.")
        .send()
        .await
        .unwrap();
    assert_eq!(r_alt.status(), 200);
    let body: serde_json::Value = r_alt.json().await.unwrap();
    assert_eq!(body["service"], "api");

    // 3. Longest wildcard suffix (*.tenant.example.com) beats *.example.com
    let r_tenant = client
        .get(format!("{gw_url}/v1/info"))
        .header("Host", "acme.tenant.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_tenant.status(), 200);
    let body: serde_json::Value = r_tenant.json().await.unwrap();
    assert_eq!(body["service"], "tenant");
    assert_eq!(body["xfh"], "acme.tenant.example.com");

    // 4. Shorter wildcard (*.example.com) matches other subdomains
    let r_wild = client
        .get(format!("{gw_url}/v1/info"))
        .header("Host", "docs.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_wild.status(), 200);
    let body: serde_json::Value = r_wild.json().await.unwrap();
    assert_eq!(body["service"], "wildcard");

    // 5. Apex domain example.com does NOT match *.example.com -> falls back to default
    let r_apex = client
        .get(format!("{gw_url}/v1/info"))
        .header("Host", "example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_apex.status(), 200);
    let body: serde_json::Value = r_apex.json().await.unwrap();
    assert_eq!(body["service"], "default");

    // 6. Scoped-only path returns 404 on unmatched host, 200 on matching host
    let r_404 = client
        .get(format!("{gw_url}/v1/scoped-only"))
        .header("Host", "other.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_404.status(), 404);

    let r_scoped = client
        .get(format!("{gw_url}/v1/scoped-only"))
        .header("Host", "only.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_scoped.status(), 200);

    // 7. 405 Method Not Allowed isolation: POST is only on admin.example.com, NOT api.example.com
    let r_405 = client
        .post(format!("{gw_url}/v1/info"))
        .header("Host", "api.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_405.status(), 405);
    assert_eq!(
        r_405.headers().get("allow").and_then(|v| v.to_str().ok()),
        Some("GET, HEAD")
    );

    let r_admin_post = client
        .post(format!("{gw_url}/v1/info"))
        .header("Host", "admin.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_admin_post.status(), 200);
    let body: serde_json::Value = r_admin_post.json().await.unwrap();
    assert_eq!(body["service"], "admin");

    // 8. CORS preflight resolves per-host endpoint policy
    let preflight_api = client
        .request(reqwest::Method::OPTIONS, format!("{gw_url}/v1/info"))
        .header("Host", "api.example.com")
        .header("Origin", "https://api-ui.example.com")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight_api.status(), 204);
    assert_eq!(
        preflight_api
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://api-ui.example.com")
    );

    let preflight_admin = client
        .request(reqwest::Method::OPTIONS, format!("{gw_url}/v1/info"))
        .header("Host", "admin.example.com")
        .header("Origin", "https://admin-ui.example.com")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight_admin.status(), 204);
    assert_eq!(
        preflight_admin
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://admin-ui.example.com")
    );

    // 9. Per-host metrics have distinct endpoint labels
    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains(r#"endpoint="GET api-alt.example.com,api.example.com/v1/info""#),
        "expected host-scoped endpoint metric label:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains(r#"endpoint="POST admin.example.com/v1/info""#),
        "expected admin endpoint metric label:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains(r#"endpoint="GET *.tenant.example.com/v1/info""#),
        "expected wildcard endpoint metric label:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains(r#"endpoint="GET /v1/info""#),
        "expected default endpoint metric label:\n{metrics_text}"
    );

    let _ = tx.send(());
}

#[tokio::test]
async fn test_host_routing_cache_isolation_and_reload_carryover() {
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_a_srv = Arc::clone(&hits_a);
    let up_a = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_a_srv);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(format!(r#"{{"v":"a","n":{n}}}"#))))
                .unwrap()
        }
    })
    .await;

    let hits_b = Arc::new(AtomicUsize::new(0));
    let hits_b_srv = Arc::clone(&hits_b);
    let up_b = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_b_srv);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(format!(r#"{{"v":"b","n":{n}}}"#))))
                .unwrap()
        }
    })
    .await;

    let hits_wild = Arc::new(AtomicUsize::new(0));
    let hits_wild_srv = Arc::clone(&hits_wild);
    let up_wild = spawn_mock_server(move |req| {
        let hits = Arc::clone(&hits_wild_srv);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            let tenant = req
                .headers()
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"tenant":"{tenant}","n":{n}}}"#
                ))))
                .unwrap()
        }
    })
    .await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let yaml1 = format!(
        r#"
version: 1
name: "host-cache-reload"
server:
  listen: "{addr}"
  metrics_enabled: true
endpoints:
  - hosts: ["v1.example.com"]
    path: "/items"
    method: "GET"
    cache_ttl: "60s"
    backends:
      - hosts: ["{up_a}"]
        url_pattern: "/items"
  - hosts: ["v2.example.com"]
    path: "/items"
    method: "GET"
    cache_ttl: "60s"
    backends:
      - hosts: ["{up_b}"]
        url_pattern: "/items"
  - hosts: ["*.tenant.example.com"]
    path: "/profile"
    method: "GET"
    cache_ttl: "60s"
    backends:
      - hosts: ["{up_wild}"]
        url_pattern: "/profile"
"#
    );

    let cfg1 = GatewayConfig::from_yaml_str(&yaml1).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg1).unwrap(),
    ));
    let (tx, rx) = oneshot::channel::<()>();
    let h_srv = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, h_srv, None, async {
            let _ = rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();
    let gw_url = format!("http://{addr}");

    // Same path on v1 vs v2 have isolated caches
    let r1: serde_json::Value = client
        .get(format!("{gw_url}/items"))
        .header("Host", "v1.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r2: serde_json::Value = client
        .get(format!("{gw_url}/items"))
        .header("Host", "v2.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["v"], "a");
    assert_eq!(r2["v"], "b");

    // Wildcard subdomain cache isolates tenant-a from tenant-b (no cross-tenant cache bleed)
    let ta1: serde_json::Value = client
        .get(format!("{gw_url}/profile"))
        .header("Host", "alpha.tenant.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tb1: serde_json::Value = client
        .get(format!("{gw_url}/profile"))
        .header("Host", "beta.tenant.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ta2: serde_json::Value = client
        .get(format!("{gw_url}/profile"))
        .header("Host", "ALPHA.tenant.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ta1["tenant"], "alpha.tenant.example.com");
    assert_eq!(tb1["tenant"], "beta.tenant.example.com");
    assert_eq!(ta2["tenant"], "alpha.tenant.example.com");
    assert_eq!(ta2["n"], ta1["n"], "second alpha request must hit cache");
    assert_eq!(hits_wild.load(Ordering::SeqCst), 2);

    // Reload removing v2.example.com while keeping v1.example.com unchanged:
    // v1's cache must be carried over, and v2's metrics must be pruned.
    let yaml2 = format!(
        r#"
version: 1
name: "host-cache-reload"
server:
  listen: "{addr}"
  metrics_enabled: true
endpoints:
  - hosts: ["v1.example.com"]
    path: "/items"
    method: "GET"
    cache_ttl: "60s"
    backends:
      - hosts: ["{up_a}"]
        url_pattern: "/items"
"#
    );
    let cfg2 = GatewayConfig::from_yaml_str(&yaml2).unwrap();
    axle::server::reload_state_from_config_with_tls(&holder, None, &cfg2).unwrap();

    let r1_after: serde_json::Value = client
        .get(format!("{gw_url}/items"))
        .header("Host", "v1.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1_after["n"], r1["n"], "v1 cache must survive reload");
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);

    let r2_after = client
        .get(format!("{gw_url}/items"))
        .header("Host", "v2.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r2_after.status(), 404);

    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains(r#"endpoint="GET v1.example.com/items""#));
    assert!(
        !metrics_text.contains(r#"endpoint="GET v2.example.com/items""#),
        "removed host-scoped endpoint metrics must be pruned on reload"
    );

    let _ = tx.send(());
}

#[tokio::test]
async fn test_host_routing_security_operational_metrics_cache_normalization_and_h2() {
    let hits_wild = Arc::new(AtomicUsize::new(0));
    let hits_wild_srv = Arc::clone(&hits_wild);
    let up_a = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_wild_srv);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(format!(r#"{{"up":"a","n":{n}}}"#))))
                .unwrap()
        }
    })
    .await;

    let up_b = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"up":"b"}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
name: "host-security-and-ops-metrics"
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - hosts: ["v1.example.com"]
    path: "/items"
    method: "GET"
    cache_ttl: "60s"
    backends:
      - hosts: ["{up_a}"]
        url_pattern: "/items"
        circuit_breaker:
          max_errors: 5
          timeout: "30s"
        outlier_detection:
          consecutive_failures: 3
          base_ejection_time: "10s"
          max_ejection_time: "60s"
  - hosts: ["v2.example.com"]
    path: "/items"
    method: "GET"
    cache_ttl: "60s"
    backends:
      - hosts: ["{up_b}"]
        url_pattern: "/items"
        circuit_breaker:
          max_errors: 5
          timeout: "30s"
        outlier_detection:
          consecutive_failures: 3
          base_ejection_time: "10s"
          max_ejection_time: "60s"
  - hosts: ["*.tenant.example.com"]
    path: "/cached"
    method: "GET"
    cache_ttl: "60s"
    backends:
      - hosts: ["{up_a}"]
        url_pattern: "/cached"
  - path: "/items"
    method: "GET"
    backends:
      - hosts: ["{up_b}"]
        url_pattern: "/items"
"#
    );

    let (gw_url, tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Trigger both v1 and v2 host-scoped endpoints with cache + CB + outlier detection
    let r_v1 = client
        .get(format!("{gw_url}/items"))
        .header("Host", "v1.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_v1.status(), 200);
    let r_v2 = client
        .get(format!("{gw_url}/items"))
        .header("Host", "v2.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_v2.status(), 200);

    // 2. Scrape /__metrics and verify NO duplicate metric series (cache, CB, host health)
    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    let mut seen_series = std::collections::HashSet::new();
    for line in metrics_text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let series_key = line
            .rsplit_once(' ')
            .map(|(k, _)| k)
            .unwrap_or(line)
            .to_string();
        assert!(
            seen_series.insert(series_key.clone()),
            "duplicate Prometheus series emitted: {series_key}\n{metrics_text}"
        );
    }
    assert!(metrics_text.contains(r#"axle_cache_bytes{endpoint="GET v1.example.com/items"}"#));
    assert!(metrics_text.contains(r#"axle_cache_bytes{endpoint="GET v2.example.com/items"}"#));
    assert!(metrics_text.contains(
        r#"axle_circuit_breaker_state{endpoint="GET v1.example.com/items",backend="0"}"#
    ));
    assert!(metrics_text.contains(
        r#"axle_circuit_breaker_state{endpoint="GET v2.example.com/items",backend="0"}"#
    ));
    assert!(
        metrics_text.contains(r#"axle_backend_host_healthy{endpoint="GET v1.example.com/items""#)
    );
    assert!(
        metrics_text.contains(r#"axle_backend_host_healthy{endpoint="GET v2.example.com/items""#)
    );

    // 3. Adversarial / malformed Host headers must be rejected with 400 (never match wildcard or fall through to default)
    let gw_addr = gw_url.strip_prefix("http://").unwrap();
    for bad_host in [
        ".tenant.example.com",
        "..tenant.example.com",
        "foo..tenant.example.com",
        "user@sub.tenant.example.com",
        "evil.com/x.tenant.example.com",
        "v1.example.com:badport",
        "v1.example.com:0",
    ] {
        let mut stream = tokio::net::TcpStream::connect(gw_addr).await.unwrap();
        let req_bytes =
            format!("GET /items HTTP/1.1\r\nHost: {bad_host}\r\nConnection: close\r\n\r\n");
        tokio::io::AsyncWriteExt::write_all(&mut stream, req_bytes.as_bytes())
            .await
            .unwrap();
        let mut resp_buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp_buf)
            .await
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 400"),
            "malformed Host '{bad_host}' must return 400 Bad Request, got: {resp_str}"
        );
    }

    // 4. Mismatched absolute-form authority vs Host header must return 400 Bad Request
    {
        let mut stream = tokio::net::TcpStream::connect(gw_addr).await.unwrap();
        let req_bytes =
            "GET http://v1.example.com/items HTTP/1.1\r\nHost: v2.example.com\r\nConnection: close\r\n\r\n";
        tokio::io::AsyncWriteExt::write_all(&mut stream, req_bytes.as_bytes())
            .await
            .unwrap();
        let mut resp_buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp_buf)
            .await
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 400"),
            "mismatched authority/Host must return 400, got: {resp_str}"
        );
    }

    // 5. Wildcard cache key normalization: port / trailing-dot / case variants share one cache entry
    let base_hits = hits_wild.load(Ordering::SeqCst);
    let c1: serde_json::Value = client
        .get(format!("{gw_url}/cached"))
        .header("Host", "alpha.tenant.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c2: serde_json::Value = client
        .get(format!("{gw_url}/cached"))
        .header("Host", "ALPHA.tenant.example.com:8443")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c3: serde_json::Value = client
        .get(format!("{gw_url}/cached"))
        .header("Host", "alpha.tenant.example.com.")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        c1["n"], c2["n"],
        "port/case variants must share cache entry"
    );
    assert_eq!(
        c1["n"], c3["n"],
        "FQDN trailing dot variant must share cache entry"
    );
    assert_eq!(
        hits_wild.load(Ordering::SeqCst),
        base_hits + 1,
        "port/case/FQDN variants must not bust cache"
    );

    // 6. Real HTTP/2 (h2c prior-knowledge) :authority routing and :authority/Host mismatch rejection
    {
        use http_body_util::BodyExt as _;
        let stream = tokio::net::TcpStream::connect(gw_addr).await.unwrap();
        let io = TokioIo::new(stream);
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let h2_req_v1 = Request::builder()
            .method("GET")
            .uri("http://v1.example.com/items")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let h2_resp_v1 = sender.send_request(h2_req_v1).await.unwrap();
        assert_eq!(h2_resp_v1.status(), StatusCode::OK);
        let h2_body_v1 = h2_resp_v1.into_body().collect().await.unwrap().to_bytes();
        let v1_json: serde_json::Value = serde_json::from_slice(&h2_body_v1).unwrap();
        assert_eq!(v1_json["up"], "a");

        let h2_req_v2 = Request::builder()
            .method("GET")
            .uri("http://v2.example.com/items")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let h2_resp_v2 = sender.send_request(h2_req_v2).await.unwrap();
        assert_eq!(h2_resp_v2.status(), StatusCode::OK);
        let h2_body_v2 = h2_resp_v2.into_body().collect().await.unwrap().to_bytes();
        let v2_json: serde_json::Value = serde_json::from_slice(&h2_body_v2).unwrap();
        assert_eq!(v2_json["up"], "b");

        let h2_mismatch = Request::builder()
            .method("GET")
            .uri("http://v1.example.com/items")
            .header("host", "v2.example.com")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let h2_resp_bad = sender.send_request(h2_mismatch).await.unwrap();
        assert_eq!(
            h2_resp_bad.status(),
            StatusCode::BAD_REQUEST,
            "mismatched HTTP/2 :authority and host must return 400"
        );
    }

    let _ = tx.send(());
}

#[tokio::test]
async fn test_host_routing_per_host_rl_cb_reload_reorder_and_xfh_cache_isolation() {
    let fail_v1 = Arc::new(AtomicUsize::new(1));
    let fail_v1_srv = Arc::clone(&fail_v1);
    let up_v1 = spawn_mock_server(move |_req| {
        let f = Arc::clone(&fail_v1_srv);
        async move {
            if f.load(Ordering::SeqCst) == 1 {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"err")))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"v":"v1"}"#)))
                    .unwrap()
            }
        }
    })
    .await;

    let cache_hits = Arc::new(AtomicUsize::new(0));
    let cache_hits_srv = Arc::clone(&cache_hits);
    let up_v2 = spawn_mock_server(move |req| {
        let hits = Arc::clone(&cache_hits_srv);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            let xfh = req
                .headers()
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"v":"v2","xfh":"{xfh}","n":{n}}}"#
                ))))
                .unwrap()
        }
    })
    .await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let yaml1 = format!(
        r#"
version: 1
name: "host-rl-cb-reload-xfh"
server:
  listen: "{addr}"
endpoints:
  - hosts: ["v1.example.com"]
    path: "/cb"
    method: "GET"
    backends:
      - hosts: ["{up_v1}"]
        url_pattern: "/cb"
        circuit_breaker:
          max_errors: 2
          timeout: "30s"
  - hosts: ["v2.example.com"]
    path: "/cb"
    method: "GET"
    backends:
      - hosts: ["{up_v2}"]
        url_pattern: "/cb"
        circuit_breaker:
          max_errors: 2
          timeout: "30s"
  - hosts: ["rl1.example.com"]
    path: "/rl"
    method: "GET"
    rate_limit:
      per_second: 0.1
      burst: 1
      strategy: "global"
    backends:
      - hosts: ["{up_v2}"]
        url_pattern: "/rl"
  - hosts: ["rl2.example.com"]
    path: "/rl"
    method: "GET"
    rate_limit:
      per_second: 0.1
      burst: 1
      strategy: "global"
    backends:
      - hosts: ["{up_v2}"]
        url_pattern: "/rl"
  - hosts: ["b.example.com", "a.example.com"]
    path: "/cached"
    method: "GET"
    cache_ttl: "60s"
    backends:
      - hosts: ["{up_v2}"]
        url_pattern: "/cached"
"#
    );

    let cfg1 = GatewayConfig::from_yaml_str(&yaml1).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg1).unwrap(),
    ));
    let (tx, rx) = oneshot::channel::<()>();
    let h_srv = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, h_srv, None, async {
            let _ = rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();
    let gw_url = format!("http://{addr}");

    // 1. Per-host circuit breaker isolation: trip v1.example.com/cb (2 x 500 -> 3rd returns 503)
    for _ in 0..2 {
        let r = client
            .get(format!("{gw_url}/cb"))
            .header("Host", "v1.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 502);
    }
    let r_open = client
        .get(format!("{gw_url}/cb"))
        .header("Host", "v1.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_open.status(), 503, "v1 circuit breaker must be open");

    let r_v2 = client
        .get(format!("{gw_url}/cb"))
        .header("Host", "v2.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_v2.status(), 200);

    // 2. Per-host rate limiter isolation: exhaust rl1.example.com/rl (burst=1)
    assert_eq!(
        client
            .get(format!("{gw_url}/rl"))
            .header("Host", "rl1.example.com")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/rl"))
            .header("Host", "rl1.example.com")
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/rl"))
            .header("Host", "rl2.example.com")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 3. Untrusted Host port on cached host-scoped route must forward normalized X-Forwarded-Host
    let cached_1: serde_json::Value = client
        .get(format!("{gw_url}/cached"))
        .header("Host", "A.Example.COM:9999")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        cached_1["xfh"], "a.example.com",
        "untrusted port must not leak into X-Forwarded-Host on cached host-scoped route"
    );

    // 4. Reload with reordered & uppercased hosts must preserve cache
    let yaml2 = yaml1.replace(
        r#"hosts: ["b.example.com", "a.example.com"]"#,
        r#"hosts: ["A.EXAMPLE.COM", "B.EXAMPLE.COM"]"#,
    );
    let cfg2 = GatewayConfig::from_yaml_str(&yaml2).unwrap();
    axle::server::reload_state_from_config_with_tls(&holder, None, &cfg2).unwrap();

    let cached_after_reload: serde_json::Value = client
        .get(format!("{gw_url}/cached"))
        .header("Host", "a.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        cached_after_reload["n"], cached_1["n"],
        "cache must survive reload when hosts order/casing changes"
    );

    // 5. Trusted proxy X-Forwarded-Host isolates cache entries across distinct forwarded hosts
    let yaml_trusted = format!(
        r#"
version: 1
name: "host-trusted-xfh-cache"
server:
  listen: "{addr}"
  trusted_proxies: ["127.0.0.1/32"]
endpoints:
  - hosts: ["internal.gateway.local"]
    path: "/cached"
    method: "GET"
    cache_ttl: "60s"
    backends:
      - hosts: ["{up_v2}"]
        url_pattern: "/cached"
"#
    );
    let cfg3 = GatewayConfig::from_yaml_str(&yaml_trusted).unwrap();
    axle::server::reload_state_from_config_with_tls(&holder, None, &cfg3).unwrap();

    let t1: serde_json::Value = client
        .get(format!("{gw_url}/cached"))
        .header("Host", "internal.gateway.local")
        .header("X-Forwarded-Host", "tenant1.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let t2: serde_json::Value = client
        .get(format!("{gw_url}/cached"))
        .header("Host", "internal.gateway.local")
        .header("X-Forwarded-Host", "tenant2.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(t1["xfh"], "tenant1.example.com");
    assert_eq!(t2["xfh"], "tenant2.example.com");
    assert_ne!(
        t1["n"], t2["n"],
        "distinct trusted X-Forwarded-Host must not share cache"
    );

    let _ = tx.send(());
}

#[allow(deprecated)]
#[tokio::test]
async fn multi_cert_sni_tls_and_sighup_rotation() {
    use rustls::pki_types::ServerName;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let up_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(r#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let gen_cert = |name: &str, san: &str| {
        let mut params = rcgen::CertificateParams::new(vec![san.to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem(), cert.der().to_vec())
    };

    let tmp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let (a_pem, a_key, a_der) = gen_cert("cert-a", "a.local");
    let (b_pem, b_key, b_der) = gen_cert("cert-wild-b", "*.b.local");
    let (d_pem, d_key, d_der) = gen_cert("cert-default", "fallback.local");
    let (a2_pem, a2_key, a2_der) = gen_cert("cert-a-rotated", "a.local");

    let a_cert_path = tmp_dir.join(format!("axle_sni_a_cert_{pid}.pem"));
    let a_key_path = tmp_dir.join(format!("axle_sni_a_key_{pid}.pem"));
    let b_cert_path = tmp_dir.join(format!("axle_sni_b_cert_{pid}.pem"));
    let b_key_path = tmp_dir.join(format!("axle_sni_b_key_{pid}.pem"));
    let d_cert_path = tmp_dir.join(format!("axle_sni_d_cert_{pid}.pem"));
    let d_key_path = tmp_dir.join(format!("axle_sni_d_key_{pid}.pem"));

    std::fs::write(&a_cert_path, &a_pem).unwrap();
    std::fs::write(&a_key_path, &a_key).unwrap();
    std::fs::write(&b_cert_path, &b_pem).unwrap();
    std::fs::write(&b_key_path, &b_key).unwrap();
    std::fs::write(&d_cert_path, &d_pem).unwrap();
    std::fs::write(&d_key_path, &d_key).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let yaml = format!(
        r#"
version: 1
server:
  listen: "{addr}"
  tls:
    certificates:
      - hosts: ["a.local"]
        cert_path: "{}"
        key_path: "{}"
      - hosts: ["*.b.local"]
        cert_path: "{}"
        key_path: "{}"
      - default: true
        cert_path: "{}"
        key_path: "{}"
endpoints:
  - path: "/ping"
    backends:
      - hosts: ["{up_url}"]
"#,
        a_cert_path.display(),
        a_key_path.display(),
        b_cert_path.display(),
        b_key_path.display(),
        d_cert_path.display(),
        d_key_path.display(),
    );

    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let tls_acceptor = build_tls_acceptor(cfg.server.tls.as_ref().unwrap()).unwrap();
    let tls_holder = Arc::new(ArcSwap::from_pointee(Some(tls_acceptor)));

    let (tx, rx) = oneshot::channel::<()>();
    let h = Arc::clone(&holder);
    let th = Arc::clone(&tls_holder);
    tokio::spawn(async move {
        let _ = axle::server::serve_with_listener_and_tls_holder(listener, h, th, async move {
            let _ = rx.await;
        })
        .await;
    });

    let connector = build_insecure_tls_connector();

    let fetch_leaf_der = |sni: &'static str| {
        let connector = connector.clone();
        async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = connector
                .connect(ServerName::try_from(sni).unwrap(), tcp)
                .await
                .unwrap();
            tls.get_ref().1.peer_certificates().unwrap()[0].to_vec()
        }
    };

    assert_eq!(fetch_leaf_der("a.local").await, a_der);
    assert_eq!(fetch_leaf_der("sub.b.local").await, b_der);
    assert_eq!(fetch_leaf_der("unknown.local").await, d_der);

    // Rotate a.local cert on disk and reload via SIGHUP helper
    std::fs::write(&a_cert_path, &a2_pem).unwrap();
    std::fs::write(&a_key_path, &a2_key).unwrap();
    axle::server::reload_state_from_config_with_tls(&holder, Some(&tls_holder), &cfg).unwrap();

    assert_eq!(
        fetch_leaf_der("a.local").await,
        a2_der,
        "SNI cert must rotate atomically on reload"
    );
    assert_eq!(fetch_leaf_der("sub.b.local").await, b_der);

    let _ = tx.send(());
    let _ = std::fs::remove_file(&a_cert_path);
    let _ = std::fs::remove_file(&a_key_path);
    let _ = std::fs::remove_file(&b_cert_path);
    let _ = std::fs::remove_file(&b_key_path);
    let _ = std::fs::remove_file(&d_cert_path);
    let _ = std::fs::remove_file(&d_key_path);
}

#[tokio::test]
async fn dual_http_https_listeners_with_https_redirect_and_acme_exclusion() {
    let up_url = spawn_mock_server(|req| async move {
        let path = req.uri().path().to_string();
        Response::builder()
            .status(200)
            .header("content-type", "text/plain")
            .body(Full::new(Bytes::from(format!("upstream:{path}"))))
            .unwrap()
    })
    .await;

    let https_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let http_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "app.local".into()]).unwrap();
    let tmp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let cert_path = tmp_dir.join(format!("axle_dual_cert_{pid}.pem"));
    let key_path = tmp_dir.join(format!("axle_dual_key_{pid}.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:{https_port}"
  http_listen: "127.0.0.1:{http_port}"
  tls:
    cert_path: "{}"
    key_path: "{}"
  https_redirect:
    enabled: true
    status_code: 308
    port: {https_port}
endpoints:
  - path: "/.well-known/acme-challenge"
    path_type: "prefix"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{up_url}"]
  - path: "/hello"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{up_url}"]
"#,
        cert_path.display(),
        key_path.display(),
    );

    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let tls_acceptor = build_tls_acceptor(cfg.server.tls.as_ref().unwrap()).unwrap();
    let tls_holder = Arc::new(ArcSwap::from_pointee(Some(tls_acceptor)));

    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        axle::server::run_server_with_tls_holder(holder, tls_holder, async move {
            let _ = rx.await;
        })
        .await
    });

    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", http_port)).await.is_ok()
            && TcpStream::connect(("127.0.0.1", https_port)).await.is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let no_redir_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();

    // 1. Plain HTTP normal route -> 308 redirect to https://<host>:<https_port><path>?<query>
    let r1 = no_redir_client
        .get(format!("http://127.0.0.1:{http_port}/hello?foo=bar"))
        .header("Host", "app.local:80")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 308);
    assert_eq!(
        r1.headers().get("location").unwrap().to_str().unwrap(),
        format!("https://app.local:{https_port}/hello?foo=bar")
    );

    // 2. ACME challenge path is excluded from HTTP->HTTPS redirect and proxied normally
    let r_acme = no_redir_client
        .get(format!(
            "http://127.0.0.1:{http_port}/.well-known/acme-challenge/tok-123"
        ))
        .header("Host", "app.local")
        .send()
        .await
        .unwrap();
    assert_eq!(r_acme.status(), 200);
    assert_eq!(
        r_acme.text().await.unwrap(),
        "upstream:/.well-known/acme-challenge/tok-123"
    );

    // 3. Built-in /__health works on HTTP without redirect
    let r_health = no_redir_client
        .get(format!("http://127.0.0.1:{http_port}/__health"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_health.status(), 200);

    // 4. Malformed Host header on HTTP redirect returns 400 (no Host header injection)
    let mut raw = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
    raw.write_all(b"GET /hello HTTP/1.1\r\nHost: evil.com/inject\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    raw.read_to_end(&mut buf).await.unwrap();
    let raw_resp = String::from_utf8_lossy(&buf);
    assert!(
        raw_resp.starts_with("HTTP/1.1 400"),
        "expected 400 on malformed Host, got: {raw_resp}"
    );

    // 4b. Path traversal under ACME exclude path is rejected with 400 (cannot bypass HTTPS redirect)
    let mut raw_trav = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
    raw_trav
        .write_all(
            b"GET /.well-known/acme-challenge/../../hello HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf_trav = Vec::new();
    raw_trav.read_to_end(&mut buf_trav).await.unwrap();
    let raw_trav_resp = String::from_utf8_lossy(&buf_trav);
    assert!(
        raw_trav_resp.starts_with("HTTP/1.1 400"),
        "expected 400 on ACME path traversal, got: {raw_trav_resp}"
    );

    // 5. HTTPS listener serves the route directly
    let r_https = no_redir_client
        .get(format!("https://127.0.0.1:{https_port}/hello"))
        .header("Host", "app.local")
        .send()
        .await
        .unwrap();
    assert_eq!(r_https.status(), 200);
    assert_eq!(r_https.text().await.unwrap(), "upstream:/hello");

    let _ = tx.send(());
    let _ = srv.await;
    let _ = std::fs::remove_file(&cert_path);
    let _ = std::fs::remove_file(&key_path);
}

#[tokio::test]
async fn k8s_path_type_exact_prefix_redirects_and_default_backend() {
    let up_exact = spawn_mock_server(|req| async move {
        let body = format!("exact:{}", req.uri().path());
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;
    let up_prefix = spawn_mock_server(|req| async move {
        let body = format!("prefix:{}", req.uri().path());
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;
    let up_v1 = spawn_mock_server(|req| async move {
        let body = format!("v1:{}", req.uri().path());
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;
    let up_default = spawn_mock_server(|req| async move {
        let body = format!("default:{}", req.uri().path());
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
default_backend:
  hosts: ["{up_default}"]
endpoints:
  - path: "/api"
    path_type: "exact"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{up_exact}"]
  - path: "/api"
    path_type: "prefix"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{up_prefix}"]
  - path: "/api/v1"
    path_type: "prefix"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{up_v1}"]
  - path: "/old"
    path_type: "prefix"
    method: "GET"
    response_headers:
      X-Redirect-Source: "axle"
    redirect:
      status_code: 301
      scheme: "https"
      hostname: "new.example.com"
      port: 8443
      replace_prefix: "/v2"
  - path: "/legacy"
    path_type: "exact"
    method: "GET"
    redirect:
      status_code: 302
      path: "/modern"
"#
    );

    let (gw_url, _gw_tx) = start_gateway(&yaml).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Exact beats Prefix
    let r = client.get(format!("{gw_url}/api")).send().await.unwrap();
    assert_eq!(r.text().await.unwrap(), "exact:/api");

    // Prefix /api matches /api/ and /api/v2
    let r = client.get(format!("{gw_url}/api/v2")).send().await.unwrap();
    assert_eq!(r.text().await.unwrap(), "prefix:/api/v2");

    // Longest prefix /api/v1 beats /api
    let r = client
        .get(format!("{gw_url}/api/v1/orders"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "v1:/api/v1/orders");

    // Segment boundary: /apiv2 does NOT match /api, hits default_backend
    let r = client.get(format!("{gw_url}/apiv2")).send().await.unwrap();
    assert_eq!(r.text().await.unwrap(), "default:/apiv2");

    // Wrong method on explicit route returns 405 Method Not Allowed (NOT swallowed by default_backend)
    let r_405 = client.post(format!("{gw_url}/api")).send().await.unwrap();
    assert_eq!(r_405.status(), 405);
    assert!(r_405
        .headers()
        .get("allow")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("GET"));

    // Path traversal / double slashes on Prefix & default_backend are rejected with 400
    for bad_path in [
        "/api/../secret",
        "/api/%2e%2e/secret",
        "/api/..;/x",
        "//api",
    ] {
        let mut s = TcpStream::connect(gw_url.strip_prefix("http://").unwrap())
            .await
            .unwrap();
        let req =
            format!("GET {bad_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 400"),
            "expected 400 for {bad_path}, got: {text}"
        );
    }

    // Prefix replace_prefix redirect with scheme + hostname + port + query + response_headers
    let r = client
        .get(format!("{gw_url}/old/items/42?a=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 301);
    assert_eq!(
        r.headers().get("location").unwrap().to_str().unwrap(),
        "https://new.example.com:8443/v2/items/42?a=1"
    );
    assert_eq!(
        r.headers()
            .get("x-redirect-source")
            .unwrap()
            .to_str()
            .unwrap(),
        "axle"
    );

    // Exact path redirect preserves incoming Host + port when scheme & hostname omitted
    let r = client
        .get(format!("{gw_url}/legacy?q=ok"))
        .header("Host", "shop.local:8080")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(
        r.headers().get("location").unwrap().to_str().unwrap(),
        "http://shop.local:8080/modern?q=ok"
    );

    // Metrics expose DEFAULT endpoint label for default_backend
    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains("endpoint=\"DEFAULT\""),
        "expected DEFAULT endpoint metric, got:\n{metrics_text}"
    );
}

#[allow(deprecated)]
#[tokio::test]
async fn proxy_protocol_v1_v2_plain_and_tls_fail_closed() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let echo_url = spawn_mock_server(|req| async move {
        let real_ip = req
            .headers()
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let xff = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let xfp = req
            .headers()
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = format!("{{\"real_ip\":\"{real_ip}\",\"xff\":\"{xff}\",\"xfp\":\"{xfp}\"}}");
        Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;

    // 1. Plain HTTP + PROXY protocol with trusted 127.0.0.1/32
    let yaml_plain = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  proxy_protocol: true
  trusted_proxies: ["127.0.0.1/32"]
endpoints:
  - path: "/echo"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{echo_url}"]
"#
    );
    let cfg = GatewayConfig::from_yaml_str(&yaml_plain).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg).unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx1, rx1) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, holder, None, async move {
            let _ = rx1.await;
        })
        .await;
    });

    // (a) PROXY v1 TCP4 + spoofed client XFF must be ignored because resolved client IP is untrusted
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"PROXY TCP4 198.51.100.42 10.0.0.1 54321 80\r\nGET /echo HTTP/1.1\r\nHost: app.local\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.contains("\"real_ip\":\"198.51.100.42\""),
            "got: {text}"
        );
        assert!(text.contains("\"xff\":\"198.51.100.42\""), "got: {text}");
    }

    // (b) PROXY v2 binary IPv4 + 4-byte TLV
    {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
        hdr.push(0x21); // v2 + PROXY
        hdr.push(0x11); // AF_INET + STREAM
        hdr.extend_from_slice(&16u16.to_be_bytes()); // 12 addr + 4 TLV
        hdr.extend_from_slice(&[203, 0, 113, 7]); // src
        hdr.extend_from_slice(&[10, 0, 0, 1]); // dst
        hdr.extend_from_slice(&44444u16.to_be_bytes());
        hdr.extend_from_slice(&80u16.to_be_bytes());
        hdr.extend_from_slice(&[0x04, 0x00, 0x01, 0x00]); // 4-byte NOOP TLV
        hdr.extend_from_slice(
            b"GET /echo HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n",
        );

        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&hdr).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("\"real_ip\":\"203.0.113.7\""), "got: {text}");
        assert!(text.contains("\"xfp\":\"http\""), "got: {text}");
    }

    // (c) PROXY v2 LOCAL preserves TCP peer IP (127.0.0.1) AND ignores spoofed X-Forwarded-For
    {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
        hdr.push(0x20); // v2 + LOCAL
        hdr.push(0x00);
        hdr.extend_from_slice(&0u16.to_be_bytes());
        hdr.extend_from_slice(
            b"GET /echo HTTP/1.1\r\nHost: app.local\r\nX-Forwarded-For: 9.9.9.9\r\nConnection: close\r\n\r\n",
        );

        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&hdr).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("\"real_ip\":\"127.0.0.1\""), "got: {text}");
        assert!(text.contains("\"xff\":\"127.0.0.1\""), "got: {text}");
    }

    // (d) Raw HTTP without PROXY header is rejected (connection closed with 0 bytes)
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /echo HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(
            resp.is_empty(),
            "raw HTTP without PROXY header must be closed"
        );
    }
    let _ = tx1.send(());

    // 2. Fail-closed when peer IP is NOT in trusted_proxies
    let yaml_untrusted = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  proxy_protocol: true
  trusted_proxies: ["10.99.0.0/16"]
endpoints:
  - path: "/echo"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{echo_url}"]
"#
    );
    let cfg_u = GatewayConfig::from_yaml_str(&yaml_untrusted).unwrap();
    let holder_u = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg_u).unwrap(),
    ));
    let l_u = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_u = l_u.local_addr().unwrap();
    let (tx_u, rx_u) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_listener(l_u, holder_u, None, async move {
            let _ = rx_u.await;
        })
        .await;
    });
    {
        let mut s = TcpStream::connect(addr_u).await.unwrap();
        let _ = s
            .write_all(
                b"PROXY TCP4 198.51.100.42 10.0.0.1 54321 80\r\nGET /echo HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n",
            )
            .await;
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp).await;
        assert!(
            resp.is_empty(),
            "untrusted peer sending PROXY header must be rejected fail-closed"
        );
    }
    let _ = tx_u.send(());

    // 3. PROXY v2 + TLS (PROXY header parsed BEFORE TLS handshake)
    let cert = rcgen::generate_simple_self_signed(vec!["app.local".into()]).unwrap();
    let tmp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let cert_path = tmp_dir.join(format!("axle_pp_tls_cert_{pid}.pem"));
    let key_path = tmp_dir.join(format!("axle_pp_tls_key_{pid}.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let yaml_tls = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  proxy_protocol: true
  trusted_proxies: ["127.0.0.1/32"]
  tls:
    cert_path: "{}"
    key_path: "{}"
endpoints:
  - path: "/echo"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{echo_url}"]
"#,
        cert_path.display(),
        key_path.display(),
    );
    let cfg_t = GatewayConfig::from_yaml_str(&yaml_tls).unwrap();
    let acceptor = build_tls_acceptor(cfg_t.server.tls.as_ref().unwrap()).unwrap();
    let holder_t = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg_t).unwrap(),
    ));
    let l_t = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_t = l_t.local_addr().unwrap();
    let (tx_t, rx_t) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_listener(l_t, holder_t, Some(acceptor), async move {
            let _ = rx_t.await;
        })
        .await;
    });

    {
        let mut tcp = TcpStream::connect(addr_t).await.unwrap();
        let mut v2 = Vec::new();
        v2.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
        v2.push(0x21);
        v2.push(0x11);
        v2.extend_from_slice(&12u16.to_be_bytes());
        v2.extend_from_slice(&[203, 0, 113, 99]);
        v2.extend_from_slice(&[10, 0, 0, 1]);
        v2.extend_from_slice(&55555u16.to_be_bytes());
        v2.extend_from_slice(&443u16.to_be_bytes());
        tcp.write_all(&v2).await.unwrap();

        let mut tls = build_insecure_tls_connector()
            .connect(
                rustls::pki_types::ServerName::try_from("app.local").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls.write_all(b"GET /echo HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("\"real_ip\":\"203.0.113.99\""), "got: {text}");
        assert!(text.contains("\"xfp\":\"https\""), "got: {text}");
    }

    let _ = tx_t.send(());
    let _ = std::fs::remove_file(&cert_path);
    let _ = std::fs::remove_file(&key_path);
}

#[tokio::test]
async fn test_http2_extended_connect_websocket_rfc8441_h1_and_h2_upstreams() {
    use base64::Engine as _;
    use hyper::body::Incoming;
    use hyper_util::rt::TokioExecutor;

    // Helper: compute RFC 6455 Sec-WebSocket-Accept from incoming Sec-WebSocket-Key
    fn ws_accept(key: &str) -> String {
        // Use simple inline SHA-1 via a known test helper? Even simpler: let's compute SHA-1 cleanly.
        let mut data = Vec::with_capacity(key.len() + 36);
        data.extend_from_slice(key.as_bytes());
        data.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let bit_len = (data.len() as u64) * 8;
        data.push(0x80);
        while data.len() % 64 != 56 {
            data.push(0);
        }
        data.extend_from_slice(&bit_len.to_be_bytes());
        let mut w = [0u32; 80];
        for chunk in data.as_chunks::<64>().0 {
            for (i, b) in chunk.as_chunks::<4>().0.iter().enumerate() {
                w[i] = u32::from_be_bytes(*b);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                    _ => (b ^ c ^ d, 0xCA62C1D6u32),
                };
                let t = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = t;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    // 1. HTTP/1.1 WebSocket echo upstream (also supports `/bad-accept` returning invalid Sec-WebSocket-Accept)
    let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h1_addr = h1_listener.local_addr().unwrap();
    let h1_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = h1_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    if req.uri().path() == "/plain-200" {
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(br#"{"plain":true}"#)))
                                .unwrap(),
                        );
                    }
                    assert_eq!(req.method(), http::Method::GET);
                    assert_eq!(
                        req.headers()
                            .get(http::header::UPGRADE)
                            .and_then(|v| v.to_str().ok()),
                        Some("websocket")
                    );
                    let key = req
                        .headers()
                        .get("sec-websocket-key")
                        .and_then(|v| v.to_str().ok())
                        .unwrap()
                        .to_string();
                    let accept = if req.uri().path() == "/bad-accept" {
                        "INVALID-ACCEPT-VALUE".to_string()
                    } else {
                        ws_accept(&key)
                    };
                    let subproto = req.headers().get("sec-websocket-protocol").cloned();
                    tokio::spawn(async move {
                        if let Ok(upgraded) = hyper::upgrade::on(&mut req).await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 64];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    let mut resp = Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header(http::header::CONNECTION, "Upgrade")
                        .header(http::header::UPGRADE, "websocket")
                        .header("sec-websocket-accept", accept);
                    if let Some(sp) = subproto {
                        resp = resp.header("sec-websocket-protocol", sp);
                    }
                    Ok::<_, std::convert::Infallible>(resp.body(Full::new(Bytes::new())).unwrap())
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    // 2. HTTP/2 (h2c) RFC 8441 Extended CONNECT WebSocket echo upstream
    let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    let h2_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = h2_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    assert_eq!(req.method(), http::Method::CONNECT);
                    let proto = req
                        .extensions()
                        .get::<hyper::ext::Protocol>()
                        .map(|p| p.as_str().to_string());
                    assert_eq!(proto.as_deref(), Some("websocket"));
                    // Verify Pass-5 Finding #1: Sec-WebSocket-Version & Sec-WebSocket-Protocol
                    // are forwarded on H2->H2 even with default input_headers, while Sec-WebSocket-Key
                    // and HTTP/1.1 Connection/Upgrade are omitted.
                    assert_eq!(
                        req.headers()
                            .get("sec-websocket-version")
                            .and_then(|v| v.to_str().ok()),
                        Some("13")
                    );
                    assert_eq!(
                        req.headers()
                            .get("sec-websocket-protocol")
                            .and_then(|v| v.to_str().ok()),
                        Some("h2.subproto")
                    );
                    assert!(req.headers().get("sec-websocket-key").is_none());
                    assert!(req.headers().get(http::header::CONNECTION).is_none());
                    assert!(req.headers().get(http::header::UPGRADE).is_none());
                    tokio::spawn(async move {
                        if let Ok(upgraded) = hyper::upgrade::on(&mut req).await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 64];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("x-ws-mode", "h2-native")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .enable_connect_protocol()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // 3. Start Axle gateway with `/ws` (HTTP/1.1 upstream), `/bad-accept` (HTTP/1.1 upstream),
    //    and `/ws-h2` (`http2_only: true` H2 RFC 8441 upstream)
    let gw_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:{gw_port}"
  idle_timeout: "350ms"
  write_timeout: "100ms"
endpoints:
  - path: "/ws"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{h1_addr}"]
  - path: "/bad-accept"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{h1_addr}"]
  - path: "/plain-200"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{h1_addr}"]
  - path: "/json-ep"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://{h1_addr}"]
        url_pattern: "/plain-200"
  - path: "/ws-h2"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{h2_addr}"]
        http2_only: true
"#
    );
    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let gw_srv = tokio::spawn(async move {
        axle::server::run_server(holder, async move {
            let _ = stop_rx.await;
        })
        .await
    });
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", gw_port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    // Connect a single HTTP/2 client to Axle (all cases multiplexed over ONE H2 connection!)
    let tcp = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
    let (mut sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    let h2_driver = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Wait briefly for server's initial SETTINGS (SETTINGS_ENABLE_CONNECT_PROTOCOL=1) to arrive
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Case 1: TWO concurrent RFC 8441 H2 WebSocket streams -> HTTP/1.1 upstream on ONE H2 connection!
    let mut req1 = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gw_port}/ws"))
        .header("sec-websocket-version", "13")
        .header("sec-websocket-protocol", "chat.v1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    req1.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));

    let mut req2 = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gw_port}/ws"))
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    req2.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));

    let mut resp1 = sender.send_request(req1).await.unwrap();
    let mut resp2 = sender.send_request(req2).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(resp2.status(), StatusCode::OK);
    assert!(resp1.headers().get(http::header::CONNECTION).is_none());
    assert!(resp1.headers().get(http::header::UPGRADE).is_none());
    assert!(resp1.headers().get("sec-websocket-accept").is_none());
    assert_eq!(
        resp1
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("chat.v1")
    );

    let mut io1 = TokioIo::new(hyper::upgrade::on(&mut resp1).await.unwrap());
    let mut io2 = TokioIo::new(hyper::upgrade::on(&mut resp2).await.unwrap());
    io1.write_all(b"stream-1-ping").await.unwrap();
    io2.write_all(b"stream-2-pong").await.unwrap();
    let mut b1 = [0u8; 13];
    let mut b2 = [0u8; 13];
    io1.read_exact(&mut b1).await.unwrap();
    io2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b1, b"stream-1-ping");
    assert_eq!(&b2, b"stream-2-pong");
    drop(io1);
    drop(io2);

    // Case 2: RFC 8441 H2 WebSocket -> `http2_only: true` RFC 8441 H2 upstream!
    // Also tests Pass-5 Finding #1 (forwarding Sec-WebSocket-Version/Protocol, stripping Key)
    // and Finding #4 (holding WS open > idle_timeout=350ms refreshes H2 connection idle timer).
    let mut req_h2 = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gw_port}/ws-h2"))
        .header("sec-websocket-version", "13")
        .header("sec-websocket-protocol", "h2.subproto")
        .header("sec-websocket-key", "should-be-stripped-on-h2")
        .body(Full::new(Bytes::new()))
        .unwrap();
    req_h2
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    let mut resp_h2 = sender.send_request(req_h2).await.unwrap();
    assert_eq!(resp_h2.status(), StatusCode::OK);
    assert_eq!(
        resp_h2
            .headers()
            .get("x-ws-mode")
            .and_then(|v| v.to_str().ok()),
        Some("h2-native")
    );
    let mut io_h2 = TokioIo::new(hyper::upgrade::on(&mut resp_h2).await.unwrap());
    // Keep tunnel active past server `idle_timeout` (350ms) with periodic messages.
    for _ in 0..4 {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        io_h2.write_all(b"h2-to-h2-echo!").await.unwrap();
        let mut bh2 = [0u8; 14];
        io_h2.read_exact(&mut bh2).await.unwrap();
        assert_eq!(&bh2, b"h2-to-h2-echo!");
    }
    drop(io_h2);
    // Wait 80ms after tunnel close: H2 connection MUST stay alive for a fresh idle_timeout window!
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let req_after_ws = Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://127.0.0.1:{gw_port}/plain-200"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp_after_ws = sender.send_request(req_after_ws).await.unwrap();
    assert_eq!(
        resp_after_ws.status(),
        StatusCode::OK,
        "H2 keep-alive connection must remain usable after a long-lived RFC 8441 WS tunnel closes"
    );

    // Case 3: Plain CONNECT (no :protocol) and wrong :protocol MUST NOT be treated as WebSocket
    let mut req_wrong_proto = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gw_port}/ws"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    req_wrong_proto
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("not-websocket"));
    let resp_wrong = sender.send_request(req_wrong_proto).await.unwrap();
    assert_eq!(resp_wrong.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Case 4: Invalid Sec-WebSocket-Accept from HTTP/1.1 upstream -> 502 Bad Gateway
    let mut req_bad = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gw_port}/bad-accept"))
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    req_bad
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    let resp_bad = sender.send_request(req_bad).await.unwrap();
    assert_eq!(resp_bad.status(), StatusCode::BAD_GATEWAY);

    // Case 5 (Pass-5 Finding #2): H2 Extended CONNECT to a non-WS 200 OK HTTP/1.1 endpoint -> 502,
    // and to an `output_encoding: json` endpoint -> 405 (never falsely 200 or RST_STREAM).
    let mut req_plain = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gw_port}/plain-200"))
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    req_plain
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    let resp_plain = sender.send_request(req_plain).await.unwrap();
    assert_eq!(resp_plain.status(), StatusCode::BAD_GATEWAY);

    let mut req_json = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://127.0.0.1:{gw_port}/json-ep"))
        .header("sec-websocket-version", "13")
        .body(Full::new(Bytes::new()))
        .unwrap();
    req_json
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    let resp_json = sender.send_request(req_json).await.unwrap();
    assert_eq!(resp_json.status(), StatusCode::METHOD_NOT_ALLOWED);

    drop(sender);
    let _ = stop_tx.send(());
    let _ = gw_srv.await;
    h2_driver.abort();
    h1_srv.abort();
    h2_srv.abort();
}

#[tokio::test]
async fn static_files_spa_server_end_to_end() {
    let tmp = std::env::temp_dir().join(format!(
        "axle-static-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let root = tmp.join("www");
    let assets = root.join("assets");
    let docs = tmp.join("docs");
    let outside = tmp.join("outside.txt");
    std::fs::create_dir_all(&assets).unwrap();
    std::fs::create_dir_all(&docs).unwrap();

    // SPA files + SVG + dotfiles + outside symlink target + precompressed sidecar + >4 MiB file
    let index_html = "<!doctype html><html><body><h1>Axle SPA</h1></body></html>".repeat(12);
    let app_js = "console.log('axle-immutable-bundle');\n".repeat(40);
    let icon_svg =
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"100\" height=\"100\"/></svg>"
            .repeat(16);
    let pre_txt = "precompressed-payload-hello-world".repeat(20);
    std::fs::write(root.join("index.html"), &index_html).unwrap();
    std::fs::write(assets.join("app.1234.js"), &app_js).unwrap();
    std::fs::write(root.join("icon.svg"), &icon_svg).unwrap();
    std::fs::write(root.join(".env"), "SECRET=1").unwrap();
    std::fs::write(root.join("pre.txt"), &pre_txt).unwrap();
    std::fs::write(&outside, "TOP_SECRET_OUTSIDE").unwrap();
    std::fs::write(docs.join("index.html"), "<h1>Docs Home</h1>").unwrap();
    std::fs::write(docs.join("guide.txt"), "guide-content").unwrap();

    // Create a valid gzip sidecar for pre.txt
    {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write as _;
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(pre_txt.as_bytes()).unwrap();
        std::fs::write(root.join("pre.txt.gz"), enc.finish().unwrap()).unwrap();
    }

    // Create >4 MiB file to exercise StaticFileStream
    let large_len = 4 * 1024 * 1024 + 131_072;
    let large_bytes: Vec<u8> = (0..large_len).map(|i| (i % 251) as u8).collect();
    std::fs::write(root.join("large.bin"), &large_bytes).unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("escape.txt")).unwrap();
        std::os::unix::fs::symlink(root.join(".env"), root.join("leak_env.txt")).unwrap();
    }

    let gw_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let yaml = format!(
        r#"
version: 1
name: static-spa-test
server:
  listen: "127.0.0.1:{gw_port}"
  access_log: false
  compression:
    enabled: true
    min_bytes: 256
    gzip: true
    brotli: true
set_response_headers:
  X-Content-Type-Options: "nosniff"
  X-Frame-Options: "SAMEORIGIN"
endpoints:
  - path: "/docs"
    path_type: "prefix"
    method: "GET"
    static_files:
      root: "{docs_root}"
      index: "index.html"
      cache_control: "no-cache"
  - path: "/"
    path_type: "prefix"
    method: "ANY"
    static_files:
      root: "{www_root}"
      index: "index.html"
      spa_fallback: "index.html"
      cache_control: "no-cache"
      immutable_cache_control: "public, max-age=31536000, immutable"
      immutable_prefixes: ["/assets/"]
      immutable_extensions: ["woff2", "svg"]
      precompressed: true
      allow_hidden: false
"#,
        docs_root = docs.display(),
        www_root = root.display(),
    );

    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        axle::server::run_server(holder, async move {
            let _ = stop_rx.await;
        })
        .await
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(("127.0.0.1", gw_port))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let client = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .build()
        .unwrap();
    let base = format!("http://127.0.0.1:{gw_port}");

    // 1. Directory index (`/`) -> 200 HTML with `no-cache`, ETag, Last-Modified, security headers
    let r = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-cache");
    assert_eq!(r.headers().get("x-frame-options").unwrap(), "SAMEORIGIN");
    assert_eq!(
        r.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let etag = r
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let last_mod = r
        .headers()
        .get("last-modified")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(r.text().await.unwrap(), index_html);

    // 2. Conditional GET with If-None-Match & If-Modified-Since -> 304 Not Modified
    let r304 = client
        .get(format!("{base}/"))
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(r304.status(), 304);
    assert_eq!(r304.headers().get("x-frame-options").unwrap(), "SAMEORIGIN");
    assert!(r304.bytes().await.unwrap().is_empty());

    let r304_ims = client
        .get(format!("{base}/"))
        .header("if-modified-since", &last_mod)
        .send()
        .await
        .unwrap();
    assert_eq!(r304_ims.status(), 304);

    // 3. SPA fallback (`/dashboard/settings`) -> 200 index.html with `no-cache`
    let r_spa = client
        .get(format!("{base}/dashboard/settings"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_spa.status(), 200);
    assert_eq!(r_spa.headers().get("cache-control").unwrap(), "no-cache");
    assert_eq!(r_spa.text().await.unwrap(), index_html);

    // 4. Immutable asset (`/assets/app.1234.js`) -> immutable Cache-Control + gzip + Vary + weak ETag
    let r_js = client
        .get(format!("{base}/assets/app.1234.js"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_js.status(), 200);
    assert_eq!(
        r_js.headers().get("cache-control").unwrap(),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(
        r_js.headers().get("content-type").unwrap(),
        "application/javascript; charset=utf-8"
    );
    assert_eq!(r_js.headers().get("content-encoding").unwrap(), "gzip");
    assert!(r_js
        .headers()
        .get("vary")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Accept-Encoding"));
    let weak_etag = r_js
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(weak_etag.starts_with("W/\""));
    let gz_body = r_js.bytes().await.unwrap();
    assert!(gz_body.len() < app_js.len());

    // 4b. Weak ETag If-None-Match -> 304
    let r_js_304 = client
        .get(format!("{base}/assets/app.1234.js"))
        .header("accept-encoding", "gzip")
        .header("if-none-match", &weak_etag)
        .send()
        .await
        .unwrap();
    assert_eq!(r_js_304.status(), 304);

    // 5. Missing file under `immutable_prefixes` (`/assets/missing.js`) -> 404 (NOT SPA fallback!)
    let r_miss_asset = client
        .get(format!("{base}/assets/missing.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_miss_asset.status(), 404);

    // 6. SVG compression & immutable_extensions
    let r_svg = client
        .get(format!("{base}/icon.svg"))
        .header("accept-encoding", "br, gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_svg.status(), 200);
    assert_eq!(r_svg.headers().get("content-encoding").unwrap(), "br");
    assert_eq!(
        r_svg.headers().get("cache-control").unwrap(),
        "public, max-age=31536000, immutable"
    );

    // 7. Pre-compressed `.gz` sidecar served even when client prefers `br` (`gzip, deflate, br`)
    let r_pre = client
        .get(format!("{base}/pre.txt"))
        .header("accept-encoding", "gzip, deflate, br")
        .send()
        .await
        .unwrap();
    assert_eq!(r_pre.status(), 200);
    assert_eq!(r_pre.headers().get("content-encoding").unwrap(), "gzip");
    assert!(r_pre
        .headers()
        .get("vary")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Accept-Encoding"));

    // 8. HEAD returns exact Content-Length and empty body; POST returns 405 with Allow: GET, HEAD
    let r_head = client.head(format!("{base}/")).send().await.unwrap();
    assert_eq!(r_head.status(), 200);
    assert_eq!(
        r_head.headers().get("content-length").unwrap(),
        &index_html.len().to_string()
    );
    assert!(r_head.bytes().await.unwrap().is_empty());

    let r_post = client.post(format!("{base}/")).send().await.unwrap();
    assert_eq!(r_post.status(), 405);
    assert_eq!(r_post.headers().get("allow").unwrap(), "GET, HEAD");

    // 9. Security: hidden dotfiles (/.env), traversal (%2e%2e), and symlink escape -> 404/400 (never 200!)
    let r_env = client.get(format!("{base}/.env")).send().await.unwrap();
    assert_eq!(r_env.status(), 404);

    // Use raw TCP so reqwest/url does not client-normalize `/%2e%2e/` before sending on the wire.
    {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", gw_port))
            .await
            .unwrap();
        s.write_all(
            format!(
                "GET /%2e%2e/outside.txt HTTP/1.1\r\nHost: 127.0.0.1:{gw_port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = String::new();
        s.read_to_string(&mut buf).await.unwrap();
        assert!(
            buf.starts_with("HTTP/1.1 400 "),
            "expected 400 Bad Request for raw /%2e%2e/ traversal, got: {buf}"
        );
    }

    #[cfg(unix)]
    {
        let r_sym = client
            .get(format!("{base}/escape.txt"))
            .send()
            .await
            .unwrap();
        // Symlink outside root must NEVER leak outside.txt (either 404 or SPA fallback, never outside content)
        let body = r_sym.text().await.unwrap();
        assert!(!body.contains("TOP_SECRET_OUTSIDE"));

        // Intra-root symlink to hidden `.env` must NEVER leak SECRET=1 when allow_hidden=false
        let r_hidden_sym = client
            .get(format!("{base}/leak_env.txt"))
            .send()
            .await
            .unwrap();
        let hbody = r_hidden_sym.text().await.unwrap();
        assert!(!hbody.contains("SECRET=1"));
    }

    // 10. Sub-path mount (`/docs`, `/docs/guide.txt`) strips mount prefix cleanly
    let r_docs = client.get(format!("{base}/docs")).send().await.unwrap();
    assert_eq!(r_docs.status(), 200);
    assert_eq!(r_docs.text().await.unwrap(), "<h1>Docs Home</h1>");
    let r_guide = client
        .get(format!("{base}/docs/guide.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_guide.status(), 200);
    assert_eq!(r_guide.text().await.unwrap(), "guide-content");

    // 11. Large file (> 4 MiB) streamed via StaticFileStream with exact byte match
    let r_large = client
        .get(format!("{base}/large.bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_large.status(), 200);
    assert_eq!(
        r_large.headers().get("content-length").unwrap(),
        &large_len.to_string()
    );
    let got_large = r_large.bytes().await.unwrap();
    assert_eq!(got_large.len(), large_len);
    assert_eq!(got_large.as_ref(), large_bytes.as_slice());

    // 12. Config validation rejects invalid static_files configs
    let bad_yaml = format!(
        r#"
version: 1
name: bad-static
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/"
    path_type: "prefix"
    method: "POST"
    static_files:
      root: "{}"
      spa_fallback: "../escape.html"
      immutable_extensions: [".js"]
"#,
        root.display()
    );
    assert!(GatewayConfig::from_yaml_str(&bad_yaml).is_err());

    let _ = stop_tx.send(());
    let _ = srv.await;
    let _ = std::fs::remove_dir_all(&tmp);
}
