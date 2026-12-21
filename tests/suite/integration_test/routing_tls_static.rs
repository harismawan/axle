use super::*;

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
                    // Verify Sec-WebSocket-Version & Sec-WebSocket-Protocol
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
    // Also verifies forwarding Sec-WebSocket-Version/Protocol, stripping Sec-WebSocket-Key,
    // and refreshing the H2 connection idle timer while a WebSocket stream stays active past
    // `idle_timeout` (350ms).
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

    // Case 5: H2 Extended CONNECT to a non-WS 200 OK HTTP/1.1 endpoint -> 502,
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
