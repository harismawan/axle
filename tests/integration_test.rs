use arc_swap::ArcSwap;
use axle::config::{interpolate_env, GatewayConfig, TlsConfig};
use axle::proxy::GatewayState;
use axle::server::{build_tls_acceptor, reload_state_from_config, serve_with_listener};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use http::header::{HeaderValue, CONTENT_ENCODING, CONTENT_TYPE};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde::Serialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Spawn a lightweight mock HTTP/1.1 upstream server and return its base URL (e.g. `http://127.0.0.1:xxxxx`).
async fn spawn_mock_server<F, Fut>(handler: F) -> String
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    format!("http://{addr}")
}

/// Start an Axle gateway on an ephemeral local port and return `(base_url, holder, shutdown_tx)`.
async fn start_gateway_with_holder(
    yaml: &str,
) -> (String, Arc<ArcSwap<GatewayState>>, oneshot::Sender<()>) {
    let cfg = GatewayConfig::from_yaml_str(yaml).expect("valid test config");
    let state = GatewayState::from_config(&cfg).expect("gateway state");
    let holder = Arc::new(ArcSwap::from_pointee(state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();

    let holder_clone = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, holder_clone, None, async move {
            let _ = rx.await;
        })
        .await;
    });

    (format!("http://{addr}"), holder, tx)
}

/// Start an Axle gateway on an ephemeral local port and return `(base_url, shutdown_tx)`.
async fn start_gateway(yaml: &str) -> (String, oneshot::Sender<()>) {
    let (url, _holder, tx) = start_gateway_with_holder(yaml).await;
    (url, tx)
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

    let secret = "test-jwt-super-secret";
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
    let res = client.get(format!("{gw_url}/jwt-protected")).send().await.unwrap();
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
        &EncodingKey::from_secret(secret.as_bytes()),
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
    assert_eq!(client.get(format!("{gw_url}/limited")).send().await.unwrap().status(), 200);
    assert_eq!(client.get(format!("{gw_url}/limited")).send().await.unwrap().status(), 200);
    assert_eq!(client.get(format!("{gw_url}/limited")).send().await.unwrap().status(), 429);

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
    assert_eq!(client.get(format!("{gw_url}/cb")).send().await.unwrap().status(), 502);
    assert_eq!(client.get(format!("{gw_url}/cb")).send().await.unwrap().status(), 502);
    // Now circuit is OPEN: returns 503 without touching upstream
    assert_eq!(client.get(format!("{gw_url}/cb")).send().await.unwrap().status(), 503);
    assert_eq!(backend_hits.load(Ordering::Relaxed), hits_before_cb + 2);

    // Recover upstream and wait for breaker timeout
    fail_mode.store(0, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(client.get(format!("{gw_url}/cb")).send().await.unwrap().status(), 200);

    // 4. CORS preflight
    let preflight = client
        .request(reqwest::Method::OPTIONS, format!("{gw_url}/cached"))
        .header("Origin", "https://app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), 204);
    assert_eq!(
        preflight.headers().get("access-control-allow-origin").unwrap(),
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
    std::env::set_var("AXLE_TEST_HOST", "http://127.0.0.1:9999");
    let rendered = interpolate_env("host: ${AXLE_TEST_HOST} fallback: ${AXLE_MISSING:-default_val}");
    assert_eq!(rendered, "host: http://127.0.0.1:9999 fallback: default_val");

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
    assert!(metrics.contains("axle_endpoint_requests_total{endpoint=\"GET /resilient\",class=\"2xx\"} 3"));
    assert!(metrics.contains("axle_endpoint_requests_total{endpoint=\"GET /resilient\",class=\"4xx\"} 1"));
    assert!(metrics.contains("axle_backend_retries_total"));

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_jwks_rs256_auth() {
    // Generate a real 2048-bit RSA keypair for JWKS testing
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let priv_pem = priv_key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();

    let n_b64 = URL_SAFE_NO_PAD.encode(priv_key.n().to_bytes_be());
    let e_b64 = URL_SAFE_NO_PAD.encode(priv_key.e().to_bytes_be());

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
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
        .unwrap();
    let tmp_dir = std::env::temp_dir();
    let cert_path = tmp_dir.join(format!("axle_test_cert_{}.pem", std::process::id()));
    let key_path = tmp_dir.join(format!("axle_test_key_{}.pem", std::process::id()));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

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
        assert_eq!(resp.status(), 200, "iteration {i} should bypass global burst=1");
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
        .request(reqwest::Method::OPTIONS, format!("{gw_url}/public-override"))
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
    assert_eq!(too_big.headers().get("access-control-allow-origin").unwrap(), "*");

    let _ = shutdown.send(());
}
