use super::*;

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
