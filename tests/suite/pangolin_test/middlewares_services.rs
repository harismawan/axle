use super::*;

#[tokio::test]
async fn test_pangolin_auth_and_ip_middlewares_basic_digest_forward_ip_allow() {
    use base64::Engine as _;

    let (echo_addr, _stop_echo) = spawn_echo_backend("protected-echo").await;
    let (body_echo_addr, _stop_body_echo) = spawn_http_mock(|req| async move {
        let method = req.method().as_str().to_string();
        let headers: serde_json::Map<String, serde_json::Value> = req
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    serde_json::Value::String(v.to_str().unwrap_or("").to_string()),
                )
            })
            .collect();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let payload = serde_json::json!({
            "method": method,
            "body": String::from_utf8_lossy(&body),
            "headers": headers,
        });
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&payload).unwrap(),
            )))
            .unwrap()
    })
    .await;

    // Mock forwardAuth server
    let (fa_addr, _stop_fa) = spawn_http_mock(|req| async move {
        let auth_hdr = req
            .headers()
            .get("x-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let xf_method = req
            .headers()
            .get("x-forwarded-method")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let xf_host = req
            .headers()
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let xf_for = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let req_method = req.method().as_str().to_string();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body).to_string();

        if auth_hdr == "allow-me" {
            Response::builder()
                .status(StatusCode::OK)
                .header("X-Auth-User", "alice")
                .header("X-Custom-Role", "admin")
                .header("X-Ignored-Auth-Hdr", "should-not-copy")
                .header(
                    "X-Seen-Xf",
                    format!("{req_method}|{xf_method}|{xf_host}|{xf_for}|{body_str}"),
                )
                .header(SET_COOKIE, "auth_session=tok123; Path=/; HttpOnly")
                .header(SET_COOKIE, "other_cookie=ignored; Path=/")
                .body(Full::new(Bytes::new()))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::PAYMENT_REQUIRED)
                .header("X-Auth-Denied", "missing-token")
                .body(Full::new(Bytes::from_static(b"paywall required")))
                .unwrap()
        }
    })
    .await;

    // Create local usersFile for @file basicAuth
    let users_file =
        std::env::temp_dir().join(format!("axle_basic_users_{}.htpasswd", std::process::id()));
    let sha1_b64 = base64::engine::general_purpose::STANDARD.encode(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, b"filepass")
            .as_ref(),
    );
    std::fs::write(
        &users_file,
        format!(
            "# comment\nfileuser:{{SHA}}{sha1_b64}\napruser:$apr1$abcd1234$G6QdTfBRDUh1G/ll/vAGn0\nbcryptuser:$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i\n"
        ),
    )
    .unwrap();

    // Precompute SHA-256 HA1 for digestAuth (`duser:drealm:dpass`)
    let d_ha1 = {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"duser:drealm:dpass");
        d.as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };

    let file_yaml = format!(
        r#"
http:
  middlewares:
    ip-allow-local:
      ipAllowList:
        sourceRange: ["127.0.0.1/32"]
    ip-deny-custom:
      ipWhiteList:
        sourceRange: ["10.99.0.0/16"]
        rejectStatusCode: 451
    ip-depth:
      ipAllowList:
        sourceRange: ["198.51.100.0/24"]
        ipStrategy:
          depth: 2
    ip-bad-empty:
      ipAllowList:
        sourceRange: []
    ba-file:
      basicAuth:
        usersFile: "{users_file}"
        realm: "AxleRealm"
        removeHeader: true
        headerField: "X-WebAuth-User"
    da-sha256:
      digestAuth:
        users:
          - "duser:drealm:{d_ha1}"
        realm: "drealm"
        removeHeader: true
        headerField: "X-Digest-User"
    fa-basic:
      forwardAuth:
        address: "http://{fa_addr}/check"
        trustForwardHeader: false
        authResponseHeaders: ["X-Auth-User", "X-Seen-Xf"]
        authResponseHeadersRegex: "^X-Custom-"
        addAuthCookiesToResponse: ["auth_session"]
    fa-body:
      forwardAuth:
        address: "http://{fa_addr}/check-body"
        forwardBody: true
        maxBodySize: 1024
        authResponseHeaders: ["X-Auth-User", "X-Seen-Xf"]
  routers:
    r-ip-ok:
      rule: "Host(`ip-ok.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [ip-allow-local]
    r-ip-deny:
      rule: "Host(`ip-deny.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [ip-deny-custom]
    r-ip-depth:
      rule: "Host(`ip-depth.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [ip-depth]
    r-ip-bad:
      rule: "Host(`ip-bad.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [ip-bad-empty]
    r-ba:
      rule: "Host(`ba.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [ba-file]
    r-da:
      rule: "Host(`da.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [da-sha256]
    r-fa:
      rule: "Host(`fa.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [fa-basic]
    r-fa-body:
      rule: "Host(`fa-body.example.com`)"
      service: body-svc
      entryPoints: [web]
      middlewares: [fa-body]
  services:
    echo-svc:
      loadBalancer:
        servers:
          - url: "http://{echo_addr}"
    body-svc:
      loadBalancer:
        servers:
          - url: "http://{body_echo_addr}"
"#,
        users_file = users_file.display()
    );
    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&file_yaml).unwrap();

    // Remote @http config attempting to read local usersFile MUST fail closed with 500!
    let http_json = serde_json::json!({
        "http": {
            "middlewares": {
                "remote-ba-file": {
                    "basicAuth": { "usersFile": users_file.to_string_lossy() }
                }
            },
            "routers": {
                "r-remote-ba": {
                    "rule": "Host(`remote-ba.example.com`)",
                    "service": "echo-svc@file",
                    "entryPoints": ["web"],
                    "middlewares": ["remote-ba-file"]
                }
            }
        }
    });
    let http_cfg: TraefikDynamicConfig = serde_json::from_value(http_json).unwrap();

    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001/api/v1".into(),
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };

    let translated = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);
    let state = GatewayState::from_pangolin(
        &translated.gateway_config,
        translated.pangolin_extras,
        translated.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_with_listener(gw_listener, holder, None, async move {
            let _ = stop_rx.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // 1. ipAllowList / ipWhiteList
    let r = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "ip-ok.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let r = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "ip-deny.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 451);

    // Direct untrusted peer CANNOT bypass ipAllowList depth=2 via forged X-Forwarded-For
    let r = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "ip-depth.example.com")
        .header("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        403,
        "untrusted direct peer must not bypass ipAllowList depth via forged XFF"
    );

    // Empty sourceRange fails closed with 500
    let r = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "ip-bad.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 500);

    // 2. basicAuth ({SHA}, $apr1$, $2a$ bcrypt, removeHeader, headerField anti-spoofing, remote usersFile 500)
    let r_unauth = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "ba.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status(), 401);
    assert_eq!(
        r_unauth.headers().get(WWW_AUTHENTICATE).unwrap(),
        "Basic realm=\"AxleRealm\""
    );

    for (user, pass) in [
        ("fileuser", "filepass"),
        ("apruser", "secret123"),
        ("bcryptuser", "abc"),
    ] {
        let cred = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        let r = client
            .get(format!("http://{gw_addr}/"))
            .header(HOST, "ba.example.com")
            .header("Authorization", format!("Basic {cred}"))
            .header("X-WebAuth-User", "spoofed-admin")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "basicAuth failed for {user}");
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["headers"]["x-webauth-user"], user);
        assert!(
            body["headers"].get("authorization").is_none(),
            "removeHeader: true must strip Authorization"
        );
    }

    // Remote @http usersFile MUST fail closed with 500
    let r_remote_ba = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "remote-ba.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_remote_ba.status(), 500);

    // 3. digestAuth (SHA-256 challenge + response roundtrip)
    let r_da1 = client
        .get(format!("http://{gw_addr}/vault"))
        .header(HOST, "da.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_da1.status(), 401);
    let challenge = r_da1
        .headers()
        .get(WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(challenge.starts_with("Digest "));
    let nonce = challenge
        .split("nonce=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let ha2 = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"GET:/vault")
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let resp_hex = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        format!("{d_ha1}:{nonce}:00000001:mycnonce:auth:{ha2}").as_bytes(),
    )
    .as_ref()
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect::<String>();
    let r_da2 = client
        .get(format!("http://{gw_addr}/vault"))
        .header(HOST, "da.example.com")
        .header("X-Digest-User", "spoof")
        .header(
            "Authorization",
            format!(
                "Digest username=\"duser\", realm=\"drealm\", nonce=\"{nonce}\", uri=\"/vault\", qop=auth, nc=00000001, cnonce=\"mycnonce\", response=\"{resp_hex}\", algorithm=SHA-256"
            ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r_da2.status(), 200);
    let da_body: serde_json::Value = r_da2.json().await.unwrap();
    assert_eq!(da_body["headers"]["x-digest-user"], "duser");
    assert!(da_body["headers"].get("authorization").is_none());

    // Query-string tampering replay: Digest computed for `/vault` MUST be rejected on `/vault?tampered=1`
    let r_da_tampered = client
        .get(format!("http://{gw_addr}/vault?tampered=1"))
        .header(HOST, "da.example.com")
        .header(
            "Authorization",
            format!(
                "Digest username=\"duser\", realm=\"drealm\", nonce=\"{nonce}\", uri=\"/vault\", qop=auth, nc=00000001, cnonce=\"mycnonce\", response=\"{resp_hex}\", algorithm=SHA-256"
            ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_da_tampered.status(),
        401,
        "Digest computed for /vault must be rejected on /vault?tampered=1"
    );

    // 4. forwardAuth (2xx header copy + spoof stripping + cookies + non-2xx passthrough + forwardBody)
    let r_fa_deny = client
        .get(format!("http://{gw_addr}/private"))
        .header(HOST, "fa.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_fa_deny.status(), 402);
    assert_eq!(
        r_fa_deny.headers().get("x-auth-denied").unwrap(),
        "missing-token"
    );
    assert_eq!(r_fa_deny.text().await.unwrap(), "paywall required");

    let r_fa_ok = client
        .get(format!("http://{gw_addr}/private"))
        .header(HOST, "fa.example.com")
        .header("X-Token", "allow-me")
        .header("X-Auth-User", "spoofed-user")
        .header("X-Custom-Spoof", "evil")
        .header("X-Forwarded-For", "9.9.9.9")
        .send()
        .await
        .unwrap();
    assert_eq!(r_fa_ok.status(), 200);
    let set_cookies: Vec<&str> = r_fa_ok
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(set_cookies, vec!["auth_session=tok123; Path=/; HttpOnly"]);
    let fa_body: serde_json::Value = r_fa_ok.json().await.unwrap();
    assert_eq!(fa_body["headers"]["x-auth-user"], "alice");
    assert_eq!(fa_body["headers"]["x-custom-role"], "admin");
    assert!(
        fa_body["headers"].get("x-custom-spoof").is_none(),
        "spoofed regex-matched header must be stripped"
    );
    assert!(
        fa_body["headers"].get("x-ignored-auth-hdr").is_none(),
        "unlisted auth response header must not be copied"
    );
    assert_eq!(
        fa_body["headers"]["x-seen-xf"],
        "GET|GET|fa.example.com|127.0.0.1|"
    );

    // forwardBody: true sends original method & body to auth server AND delivers body to upstream
    let r_fa_body = client
        .post(format!("http://{gw_addr}/submit"))
        .header(HOST, "fa-body.example.com")
        .header("X-Token", "allow-me")
        .body("payload-123")
        .send()
        .await
        .unwrap();
    assert_eq!(r_fa_body.status(), 200);
    let fb_json: serde_json::Value = r_fa_body.json().await.unwrap();
    assert_eq!(fb_json["method"], "POST");
    assert_eq!(fb_json["body"], "payload-123");
    assert_eq!(
        fb_json["headers"]["x-seen-xf"],
        "POST|POST|fa-body.example.com|127.0.0.1|payload-123"
    );

    // 5. Trusted proxy honors ipAllowList depth & excludedIPs, while untrusted direct peer is denied
    let ip_strat_yaml = format!(
        r#"
http:
  middlewares:
    ip-depth:
      ipAllowList:
        sourceRange: ["198.51.100.0/24"]
        ipStrategy:
          depth: 2
    ip-excl:
      ipAllowList:
        sourceRange: ["198.51.100.0/24"]
        ipStrategy:
          excludedIPs: ["10.0.0.0/8"]
  routers:
    r-depth:
      rule: "Host(`strat-depth.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [ip-depth]
    r-excl:
      rule: "Host(`strat-excl.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [ip-excl]
  services:
    echo-svc:
      loadBalancer:
        servers:
          - url: "http://{echo_addr}"
"#
    );
    let strat_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&ip_strat_yaml).unwrap();

    // 5a. Untrusted direct peer (not in trusted_proxies and not in excludedIPs) cannot spoof XFF
    let ut_tr = translate_pangolin_configs(&strat_cfg, &TraefikDynamicConfig::default(), &opts);
    let ut_state = GatewayState::from_pangolin(
        &ut_tr.gateway_config,
        ut_tr.pangolin_extras,
        ut_tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let ut_holder = Arc::new(ArcSwap::from_pointee(ut_state));
    let ut_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ut_addr = ut_listener.local_addr().unwrap();
    let (ut_stop_tx, mut ut_stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_with_listener(ut_listener, ut_holder, None, async move {
            let _ = ut_stop_rx.changed().await;
        })
        .await;
    });

    let r_spoof_excl = client
        .get(format!("http://{ut_addr}/"))
        .header(HOST, "strat-excl.example.com")
        .header("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_spoof_excl.status(),
        403,
        "untrusted direct peer not in excludedIPs must not bypass ipAllowList via forged XFF"
    );
    let _ = ut_stop_tx.send(true);

    // 5b. L7-trusted proxy (127.0.0.1/32 in server.trusted_proxies) honors depth & excludedIPs
    let trusted_opts = TranslatorOptions {
        server: ServerConfig {
            trusted_proxies: vec!["127.0.0.1/32".into()],
            ..Default::default()
        },
        ..opts
    };
    let tp_tr =
        translate_pangolin_configs(&strat_cfg, &TraefikDynamicConfig::default(), &trusted_opts);
    let tp_state = GatewayState::from_pangolin(
        &tp_tr.gateway_config,
        tp_tr.pangolin_extras,
        tp_tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let tp_holder = Arc::new(ArcSwap::from_pointee(tp_state));
    let tp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tp_addr = tp_listener.local_addr().unwrap();
    let (tp_stop_tx, mut tp_stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_with_listener(tp_listener, tp_holder, None, async move {
            let _ = tp_stop_rx.changed().await;
        })
        .await;
    });

    let r_tp_depth_ok = client
        .get(format!("http://{tp_addr}/"))
        .header(HOST, "strat-depth.example.com")
        .header("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(r_tp_depth_ok.status(), 200);

    let r_tp_depth_deny = client
        .get(format!("http://{tp_addr}/"))
        .header(HOST, "strat-depth.example.com")
        .header("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(r_tp_depth_deny.status(), 403);

    let r_tp_excl_ok = client
        .get(format!("http://{tp_addr}/"))
        .header(HOST, "strat-excl.example.com")
        .header("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(r_tp_excl_ok.status(), 200);

    let _ = tp_stop_tx.send(true);
    let _ = stop_tx.send(true);
    let _ = std::fs::remove_file(&users_file);
}

#[tokio::test]
async fn test_pangolin_core_middlewares_compress_cors_paths_ratelimit_inflight_buffering_errors_cb_retry(
) {
    use std::io::Read as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (echo_addr, _stop_echo) = spawn_echo_backend("echo").await;

    // Large JSON payload backend for compression & buffering tests
    let big_payload = "{\"msg\":\"hello-compressible-world-0123456789\"}".repeat(20);
    let big_clone = big_payload.clone();
    let (comp_addr, _stop_comp) = spawn_http_mock(move |req| {
        let p = big_clone.clone();
        async move {
            let ct = match req.uri().path() {
                "/csv" => "text/csv",
                "/no-ct" => "",
                _ => "application/json",
            };
            let mut b = Response::builder().status(StatusCode::OK);
            if !ct.is_empty() {
                b = b.header("content-type", ct);
            }
            b.body(Full::new(Bytes::from(p))).unwrap()
        }
    })
    .await;

    // Slow backend for inFlightReq concurrency test
    let (slow_addr, _stop_slow) = spawn_http_mock(|_req| async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"slow-ok")))
            .unwrap()
    })
    .await;

    // Error-returning upstream + custom error page service
    let (err_origin_addr, _stop_err_orig) = spawn_http_mock(|req| async move {
        let st = if req.uri().path() == "/missing" {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::OK
        };
        Response::builder()
            .status(st)
            .body(Full::new(Bytes::from_static(b"raw-upstream")))
            .unwrap()
    })
    .await;
    let (err_pages_addr, _stop_err_pages) = spawn_http_mock(|req| async move {
        let p = req.uri().path().to_string();
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html")
            .header("x-error-page", "custom")
            .body(Full::new(Bytes::from(format!(
                "<h1>Error page for {p}</h1>"
            ))))
            .unwrap()
    })
    .await;

    // Flaky backend for retry (fails twice with 503, then 200)
    let retry_hits = Arc::new(AtomicUsize::new(0));
    let rh = Arc::clone(&retry_hits);
    let (retry_addr, _stop_retry) = spawn_http_mock(move |_req| {
        let rh = Arc::clone(&rh);
        async move {
            let n = rh.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(Full::new(Bytes::from_static(b"temp-fail")))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"recovered")))
                    .unwrap()
            }
        }
    })
    .await;

    // Raw TCP chunked HTTP/1.1 upstream without Content-Type for contentType.autoDetect chunked test
    let chunked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chunked_addr = chunked_listener.local_addr().unwrap();
    let (chunked_stop_tx, mut chunked_stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = chunked_stop_rx.changed() => break,
                res = chunked_listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10\r\n{\"chunked\":true}\r\n0\r\n\r\n";
                let _ = stream.write_all(resp).await;
            });
        }
    });

    // Failing backend for circuitBreaker (fails first 2 calls with 500, then succeeds)
    let cb_hits = Arc::new(AtomicUsize::new(0));
    let ch = Arc::clone(&cb_hits);
    let (cb_addr, _stop_cb) = spawn_http_mock(move |_req| {
        let ch = Arc::clone(&ch);
        async move {
            let n = ch.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"boom")))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"cb-healed")))
                    .unwrap()
            }
        }
    })
    .await;

    let yaml = format!(
        r#"
http:
  middlewares:
    mw-compress:
      compress:
        excludedContentTypes: ["text/csv"]
        minResponseBodyBytes: 64
        defaultEncoding: "gzip"
    mw-cors:
      headers:
        accessControlAllowOriginListRegex: ["^https://[a-z]+\\.allowed\\.test$"]
        accessControlAllowMethods: ["GET", "POST"]
        accessControlAllowHeaders: ["X-Custom"]
        accessControlExposeHeaders: ["X-Out"]
        accessControlAllowCredentials: true
        accessControlMaxAge: 600
        addVaryHeader: true
    mw-strip-re:
      stripPrefixRegex:
        regex: ["/v[0-9]+/[a-z]+"]
    mw-replace-path:
      replacePath:
        path: "/fixed/endpoint"
    mw-rl:
      rateLimit:
        average: 60
        period: "1m"
        burst: 1
        sourceCriterion:
          requestHeaderName: "X-Tenant"
    mw-rl-host:
      rateLimit:
        average: 60
        period: "1m"
        burst: 1
        sourceCriterion:
          requestHost: true
    mw-bad-ip:
      ipAllowList:
        sourceRange: []
    mw-inflight:
      inFlightReq:
        amount: 1
    mw-buf:
      buffering:
        maxRequestBodyBytes: 32
        maxResponseBodyBytes: 64
    mw-errors:
      errors:
        status: ["404", "500-503"]
        service: err-pages
        query: "/{{status}}.html"
    mw-retry:
      retry:
        attempts: 3
        initialInterval: "10ms"
    mw-cb:
      circuitBreaker:
        expression: "NetworkErrorRatio() > 0.20"
        fallbackDuration: "150ms"
        responseCode: 429
    mw-ct-auto:
      contentType:
        autoDetect: true
    mw-ct-off:
      contentType:
        autoDetect: false
  routers:
    r-comp:
      rule: "Host(`comp.example.com`)"
      service: comp-svc
      entryPoints: [web]
      middlewares: [mw-compress]
    r-cors:
      rule: "Host(`cors.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [mw-cors]
    r-strip-re:
      rule: "Host(`strip.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [mw-strip-re]
    r-replace:
      rule: "Host(`replace.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [mw-replace-path]
    r-rl:
      rule: "Host(`rl.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [mw-rl]
    r-inflight:
      rule: "Host(`inflight.example.com`)"
      service: slow-svc
      entryPoints: [web]
      middlewares: [mw-inflight]
    r-buf:
      rule: "Host(`buf.example.com`)"
      service: comp-svc
      entryPoints: [web]
      middlewares: [mw-buf]
    r-errors:
      rule: "Host(`err.example.com`)"
      service: err-orig
      entryPoints: [web]
      middlewares: [mw-errors]
    r-retry:
      rule: "Host(`retry.example.com`)"
      service: retry-svc
      entryPoints: [web]
      middlewares: [mw-retry]
    r-cb:
      rule: "Host(`cb.example.com`)"
      service: cb-svc
      entryPoints: [web]
      middlewares: [mw-cb]
    r-ct-auto:
      rule: "Host(`ct-auto.example.com`)"
      service: comp-svc
      entryPoints: [web]
      middlewares: [mw-ct-auto]
    r-ct-off:
      rule: "Host(`ct-off.example.com`)"
      service: comp-svc
      entryPoints: [web]
      middlewares: [mw-ct-off]
    r-ct-chunked:
      rule: "Host(`ct-chunked.example.com`)"
      service: chunked-svc
      entryPoints: [web]
      middlewares: [mw-ct-auto]
    r-rl-host:
      rule: "Host(`hostrl.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [mw-rl-host]
    r-broken-cors:
      rule: "Host(`broken-cors.example.com`)"
      service: echo-svc
      entryPoints: [web]
      middlewares: [mw-cors, mw-bad-ip]
  services:
    echo-svc:
      loadBalancer:
        servers:
          - url: "http://{echo_addr}"
    comp-svc:
      loadBalancer:
        servers:
          - url: "http://{comp_addr}"
    slow-svc:
      loadBalancer:
        servers:
          - url: "http://{slow_addr}"
    err-orig:
      loadBalancer:
        servers:
          - url: "http://{err_origin_addr}"
    err-pages:
      loadBalancer:
        servers:
          - url: "http://{err_pages_addr}"
    retry-svc:
      loadBalancer:
        servers:
          - url: "http://{retry_addr}"
    cb-svc:
      loadBalancer:
        servers:
          - url: "http://{cb_addr}"
    chunked-svc:
      loadBalancer:
        servers:
          - url: "http://{chunked_addr}"
"#
    );

    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&yaml).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001/api/v1".into(),
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let translated = translate_pangolin_configs(&file_cfg, &TraefikDynamicConfig::default(), &opts);
    let state = GatewayState::from_pangolin(
        &translated.gateway_config,
        translated.pangolin_extras,
        translated.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_with_listener(gw_listener, holder, None, async move {
            let _ = stop_rx.changed().await;
        })
        .await;
    });

    // Disable automatic decompression in reqwest so we can inspect raw Content-Encoding!
    let client = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .build()
        .unwrap();

    // 1. compress (gzip defaultEncoding + excludedContentTypes text/csv)
    let r_gz = client
        .get(format!("http://{gw_addr}/json"))
        .header(HOST, "comp.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_gz.status(), 200);
    assert_eq!(r_gz.headers().get("content-encoding").unwrap(), "gzip");
    let raw_gz = r_gz.bytes().await.unwrap();
    let mut dec = flate2::read::GzDecoder::new(raw_gz.as_ref());
    let mut plain = String::new();
    dec.read_to_string(&mut plain).unwrap();
    assert_eq!(plain, big_payload);

    let r_csv = client
        .get(format!("http://{gw_addr}/csv"))
        .header(HOST, "comp.example.com")
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_csv.status(), 200);
    assert!(
        r_csv.headers().get("content-encoding").is_none(),
        "text/csv must be excluded from compression"
    );

    // 2. headers CORS (preflight OPTIONS 204 + actual GET)
    let r_pre = client
        .request(http::Method::OPTIONS, format!("http://{gw_addr}/api"))
        .header(HOST, "cors.example.com")
        .header("Origin", "https://app.allowed.test")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(r_pre.status(), 204);
    assert_eq!(
        r_pre.headers().get("access-control-allow-origin").unwrap(),
        "https://app.allowed.test"
    );
    assert_eq!(
        r_pre
            .headers()
            .get("access-control-allow-credentials")
            .unwrap(),
        "true"
    );
    assert_eq!(
        r_pre.headers().get("access-control-allow-methods").unwrap(),
        "GET, POST"
    );
    assert_eq!(
        r_pre.headers().get("access-control-max-age").unwrap(),
        "600"
    );

    let r_cors_bad = client
        .get(format!("http://{gw_addr}/api"))
        .header(HOST, "cors.example.com")
        .header("Origin", "https://evil.example.org")
        .send()
        .await
        .unwrap();
    assert_eq!(r_cors_bad.status(), 200);
    assert!(r_cors_bad
        .headers()
        .get("access-control-allow-origin")
        .is_none());

    // 3. stripPrefixRegex & replacePath
    let r_sp = client
        .get(format!("http://{gw_addr}/v2/billing/invoices"))
        .header(HOST, "strip.example.com")
        .send()
        .await
        .unwrap();
    let sp_json: serde_json::Value = r_sp.json().await.unwrap();
    assert_eq!(sp_json["path"], "/invoices");

    let r_rp = client
        .get(format!("http://{gw_addr}/old/any/path"))
        .header(HOST, "replace.example.com")
        .send()
        .await
        .unwrap();
    let rp_json: serde_json::Value = r_rp.json().await.unwrap();
    assert_eq!(rp_json["path"], "/fixed/endpoint");

    // 4. rateLimit with period: 1m & sourceCriterion.requestHeaderName
    let r_rl1 = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "rl.example.com")
        .header("X-Tenant", "t1")
        .send()
        .await
        .unwrap();
    assert_eq!(r_rl1.status(), 200);
    let r_rl2 = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "rl.example.com")
        .header("X-Tenant", "t1")
        .send()
        .await
        .unwrap();
    assert_eq!(r_rl2.status(), 429);
    let r_rl_other = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "rl.example.com")
        .header("X-Tenant", "t2")
        .send()
        .await
        .unwrap();
    assert_eq!(r_rl_other.status(), 200);

    // 5. inFlightReq (amount: 1 -> 2nd concurrent gets 429, then slot reclaimed on completion)
    let c1 = client.clone();
    let fut1 = tokio::spawn(async move {
        c1.get(format!("http://{gw_addr}/"))
            .header(HOST, "inflight.example.com")
            .send()
            .await
            .unwrap()
            .status()
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    let r_if2 = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "inflight.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_if2.status(), 429);
    assert_eq!(fut1.await.unwrap(), 200);
    // Slot must be reclaimed after first request completed
    let r_if3 = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "inflight.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_if3.status(), 200);

    // 6. buffering (maxRequestBodyBytes -> 413, maxResponseBodyBytes -> 502)
    let r_req_big = client
        .post(format!("http://{gw_addr}/"))
        .header(HOST, "buf.example.com")
        .body("x".repeat(64))
        .send()
        .await
        .unwrap();
    assert_eq!(r_req_big.status(), 413);

    let r_resp_big = client
        .get(format!("http://{gw_addr}/json"))
        .header(HOST, "buf.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_resp_big.status(), 502);

    // 7. errors middleware (intercepts 404, fetches /404.html, returns original status 404)
    let r_err = client
        .get(format!("http://{gw_addr}/missing"))
        .header(HOST, "err.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_err.status(), 404);
    assert_eq!(r_err.headers().get("x-error-page").unwrap(), "custom");
    assert_eq!(
        r_err.text().await.unwrap(),
        "<h1>Error page for /404.html</h1>"
    );

    // 8. contentType (autoDetect: false vs true, including chunked HTTP/1.1 without Content-Type)
    let r_ct_off = client
        .get(format!("http://{gw_addr}/no-ct"))
        .header(HOST, "ct-off.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ct_off.status(), 200);
    assert!(r_ct_off.headers().get("content-type").is_none());

    let r_ct_on = client
        .get(format!("http://{gw_addr}/no-ct"))
        .header(HOST, "ct-auto.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ct_on.status(), 200);
    assert_eq!(
        r_ct_on.headers().get("content-type").unwrap(),
        "application/json"
    );

    let r_ct_chunked = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "ct-chunked.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ct_chunked.status(), 200);
    assert_eq!(
        r_ct_chunked.headers().get("content-type").unwrap(),
        "application/json",
        "chunked HTTP/1.1 response without Content-Type must be auto-detected when autoDetect: true"
    );
    assert_eq!(r_ct_chunked.text().await.unwrap(), "{\"chunked\":true}");

    // 8b. HEAD through errors middleware preserves Content-Length with empty body
    let r_err_head = client
        .head(format!("http://{gw_addr}/missing"))
        .header(HOST, "err.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_err_head.status(), 404);
    assert!(
        r_err_head
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0)
            > 0
    );
    assert!(r_err_head.bytes().await.unwrap().is_empty());

    // 8c. rateLimit sourceCriterion.requestHost: true is case-insensitive on HTTP/1.1
    let r_hrl1 = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "hostrl.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_hrl1.status(), 200);
    let r_hrl2 = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "HOSTRL.EXAMPLE.COM")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_hrl2.status(),
        429,
        "uppercase Host must share the same requestHost rate-limit bucket"
    );

    // 8d. Fail-closed router (static_status: 500) with CORS must NOT answer OPTIONS preflight with 204
    let r_broken_pre = client
        .request(http::Method::OPTIONS, format!("http://{gw_addr}/api"))
        .header(HOST, "broken-cors.example.com")
        .header("Origin", "https://app.allowed.test")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_broken_pre.status(),
        500,
        "fail-closed router must return 500 on OPTIONS preflight, not 204"
    );

    // 9. retry (3 attempts -> recovers transparently after 2x 503)
    let r_retry = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "retry.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_retry.status(), 200);
    assert_eq!(r_retry.text().await.unwrap(), "recovered");
    assert_eq!(retry_hits.load(Ordering::SeqCst), 3);

    // 10. circuitBreaker (trips open after 2x 500 -> returns custom 429 -> recovers after 150ms)
    for _ in 0..2 {
        let r = client
            .get(format!("http://{gw_addr}/"))
            .header(HOST, "cb.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 500);
    }
    let r_open = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "cb.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_open.status(),
        429,
        "open circuitBreaker must return custom responseCode 429"
    );
    assert_eq!(
        cb_hits.load(Ordering::SeqCst),
        2,
        "open breaker must not hit upstream"
    );

    tokio::time::sleep(Duration::from_millis(180)).await;
    let r_healed = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "cb.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_healed.status(), 200);
    assert_eq!(r_healed.text().await.unwrap(), "cb-healed");

    let _ = chunked_stop_tx.send(true);
    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn test_pangolin_pass_tls_client_cert_pem_and_info_filtering() {
    use base64::Engine as _;

    let (echo_addr, _stop_echo) = spawn_echo_backend("mtls-echo").await;

    // Generate CA, server cert, and client cert with CN, O, OU, SANs
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test CA");
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let mut srv_params =
        rcgen::CertificateParams::new(vec!["pem.mtls.test".into(), "pem-only.mtls.test".into()])
            .unwrap();
    srv_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "pem.mtls.test");
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let mut cli_params = rcgen::CertificateParams::new(vec!["alice.client.test".into()]).unwrap();
    cli_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "alice-cn");
    cli_params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "SecretOrg");
    let cli_key = rcgen::KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

    let expected_pem_b64 =
        base64::engine::general_purpose::STANDARD.encode(cli_cert.der().as_ref());
    let expected_pem_encoded: String = expected_pem_b64
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect();

    let tmp_dir = std::env::temp_dir().join(format!(
        "axle_pg_ptc_pem_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cert_path = tmp_dir.join("server.crt");
    let key_path = tmp_dir.join("server.key");
    let dyn_path = tmp_dir.join("dynamic.yml");
    std::fs::write(&cert_path, srv_cert.pem()).unwrap();
    std::fs::write(&key_path, srv_key.serialize_pem()).unwrap();

    let yaml = format!(
        r#"
tls:
  options:
    mtls-opt:
      clientAuth:
        caFiles:
          - |
{ca_pem}
        clientAuthType: RequireAndVerifyClientCert
http:
  middlewares:
    ptc-both:
      passTLSClientCert:
        pem: true
        info:
          serialNumber: true
          sans: true
          subject:
            commonName: true
    ptc-pem-only:
      passTLSClientCert:
        pem: true
  routers:
    r-both:
      rule: "Host(`pem.mtls.test`)"
      service: echo
      entryPoints: [websecure]
      middlewares: [ptc-both]
      tls:
        options: mtls-opt
    r-pem-only:
      rule: "Host(`pem-only.mtls.test`)"
      service: echo
      entryPoints: [websecure]
      middlewares: [ptc-pem-only]
      tls:
        options: mtls-opt
  services:
    echo:
      loadBalancer:
        servers:
          - url: "http://{echo_addr}"
"#,
        ca_pem = ca_cert
            .pem()
            .lines()
            .map(|l| format!("            {l}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    std::fs::write(&dyn_path, &yaml).unwrap();

    let (pangolin_addr, _stop_pg) = spawn_http_mock(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap()
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: Some(dyn_path),
        dashboard_domain: None,
        dashboard_next_url: String::new(),
        dashboard_api_url: String::new(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig::default(),
        tls_enabled: true,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: true,
            email: String::new(),
            directory_url: String::new(),
            storage_dir: tmp_dir.clone(),
            dns_provider: None,
            static_cert_path: Some(cert_path),
            static_key_path: Some(key_path),
            import_traefik_acme: None,
            ..Default::default()
        },
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };
    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("mtls pem reconcile");

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let holder = Arc::clone(&handles.state_holder);
    let tls_holder = Arc::clone(&handles.tls_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener_and_tls_holder(gw_listener, holder, tls_holder, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    // Build rustls client presenting cli_cert
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(ca_cert.der().clone()).unwrap();
    let client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(root_store)
    .with_client_auth_cert(
        vec![cli_cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::try_from(cli_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls));

    let send_mtls_req = |host: &'static str| {
        let conn = connector.clone();
        async move {
            let tcp = TcpStream::connect(gw_addr).await.unwrap();
            let sn = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
            let tls_stream = conn.connect(sn, tcp).await.unwrap();
            let (mut sender, h1_conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = h1_conn.await;
            });
            let req = Request::builder()
                .method("GET")
                .uri("/check")
                .header(HOST, host)
                .header("X-Forwarded-Tls-Client-Cert", "SPOOFED-PEM")
                .header("X-Forwarded-Tls-Client-Cert-Info", "SPOOFED-INFO")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), 200);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        }
    };

    // Route 1: pem=true + filtered info (ONLY CN, SN, SAN — no O=, NB, NA, Issuer)
    let j1 = send_mtls_req("pem.mtls.test").await;
    assert_eq!(
        j1["headers"]["x-forwarded-tls-client-cert"],
        expected_pem_encoded
    );
    let info1 = j1["headers"]["x-forwarded-tls-client-cert-info"]
        .as_str()
        .unwrap();
    assert!(info1.contains("CN%3Dalice-cn"), "must include CN: {info1}");
    assert!(info1.contains("SN%3D"), "must include SN: {info1}");
    assert!(
        info1.contains("SAN%3D%22alice.client.test%22"),
        "must include SAN: {info1}"
    );
    assert!(
        !info1.contains("SecretOrg"),
        "filtered info must exclude Organization: {info1}"
    );
    assert!(
        !info1.contains("NB%3D"),
        "filtered info must exclude NB: {info1}"
    );
    assert!(
        !info1.contains("NA%3D"),
        "filtered info must exclude NA: {info1}"
    );
    assert!(
        !info1.contains("Issuer%3D"),
        "filtered info must exclude Issuer: {info1}"
    );

    // Route 2: pem=true only -> sets X-Forwarded-Tls-Client-Cert and strips spoofed Info!
    let j2 = send_mtls_req("pem-only.mtls.test").await;
    assert_eq!(
        j2["headers"]["x-forwarded-tls-client-cert"],
        expected_pem_encoded
    );
    assert!(
        j2["headers"]
            .get("x-forwarded-tls-client-cert-info")
            .is_none(),
        "pem-only route must strip spoofed X-Forwarded-Tls-Client-Cert-Info and not emit info"
    );

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_pangolin_inbound_proxy_protocol_v1_v2_preserves_client_ip_through_badger_and_rules() {
    use axle::proxy::l4::proxy_protocol::{encode_proxy_header, ProxyProtocolOutVersion};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 0. Fail-closed check: spawn_pangolin_reconciler rejects proxy_protocol without trusted proxies
    {
        let (_tx, rx) = watch::channel(false);
        let bad_cfg = PangolinControllerConfig {
            endpoint: "http://127.0.0.1:1/api/v1/traefik-config".into(),
            poll_interval: Duration::from_secs(5),
            config_token: None,
            api_base_url: "http://127.0.0.1:1/api/v1".into(),
            dynamic_config_path: None,
            dashboard_domain: None,
            dashboard_next_url: "http://127.0.0.1:3002".into(),
            dashboard_api_url: "http://127.0.0.1:3000".into(),
            http_entrypoint: "web".into(),
            https_entrypoint: "websecure".into(),
            web_middlewares: vec![],
            websecure_middlewares: vec![],
            allow_encoded_slash: false,
            access_log_file: None,
            insecure_skip_verify: true,
            trust_ips: vec![],
            disable_default_cf_ips: true,
            allow_raw_resources: false,
            l4_bind_ip: "127.0.0.1".parse().unwrap(),
            server: ServerConfig {
                proxy_protocol: true,
                ..Default::default()
            },
            tls_enabled: false,
            tracing: Default::default(),
            acme: AcmeManagerConfig {
                enabled: false,
                tls_enabled: false,
                email: String::new(),
                directory_url: String::new(),
                storage_dir: std::env::temp_dir(),
                dns_provider: None,
                static_cert_path: None,
                static_key_path: None,
                import_traefik_acme: None,
                ..Default::default()
            },
            ping_on_web: false,
            traefik_api: false,
            traefik_api_listen: None,
            traefik_metrics: false,
            tcp_entrypoints: Default::default(),
            udp_entrypoints: Default::default(),
            default_rule_syntax: Default::default(),
            access_log_options: Default::default(),
            metrics_export: Default::default(),
        };
        assert!(
            spawn_pangolin_reconciler(bad_cfg, rx).is_err(),
            "proxy_protocol without trusted proxies must fail closed"
        );
    }

    let (backend_addr, _stop_backend) = spawn_echo_backend("pp-backend").await;
    let badger_seen_ips = Arc::new(RwLock::new(Vec::<String>::new()));
    let badger_hits = Arc::new(AtomicUsize::new(0));
    let seen_ips_clone = Arc::clone(&badger_seen_ips);
    let hits_clone = Arc::clone(&badger_hits);

    let (pangolin_addr, _stop_pangolin) = spawn_http_mock(move |req| {
        let seen_ips = Arc::clone(&seen_ips_clone);
        let hits = Arc::clone(&hits_clone);
        async move {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let val: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            if let Some(ip) = val.get("requestIp").and_then(|v| v.as_str()) {
                seen_ips.write().push(ip.to_string());
            }
            hits.fetch_add(1, Ordering::Relaxed);
            let resp_json = serde_json::json!({
                "data": {
                    "valid": true,
                    "username": "alice",
                    "responseHeaders": { "X-Badger-Checked": "yes" }
                }
            });
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(&resp_json).unwrap(),
                )))
                .unwrap()
        }
    })
    .await;

    let http_cfg: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "http": {
            "routers": {
                "pp-router": {
                    "entryPoints": ["web"],
                    "middlewares": ["badger"],
                    "service": "pp-svc",
                    "rule": "Host(`pp.example.com`) && ClientIP(`198.51.100.0/24`)"
                }
            },
            "services": {
                "pp-svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{backend_addr}") }]
                    }
                }
            }
        }
    }))
    .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();

    let opts = TranslatorOptions {
        server: ServerConfig {
            listen: gw_addr.to_string(),
            proxy_protocol: true,
            proxy_protocol_trusted_proxies: vec!["127.0.0.1/32".into()],
            ..Default::default()
        },
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    let state = GatewayState::from_pangolin(
        &tr.gateway_config,
        tr.pangolin_extras,
        tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = serve_with_listener(gw_listener, holder, None, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    // Helper: send raw PROXY header + HTTP/1.1 GET and return raw response string
    let send_raw = |prefix: Vec<u8>| async move {
        let mut sock = TcpStream::connect(gw_addr).await.unwrap();
        sock.write_all(&prefix).await.unwrap();
        sock.write_all(b"GET /hello HTTP/1.1\r\nHost: pp.example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    };

    // 1. PROXY v1 with real client IP 198.51.100.42 -> matches ClientIP, passes Badger, reaches backend
    let v1_hdr = encode_proxy_header(
        ProxyProtocolOutVersion::V1,
        "198.51.100.42:54321".parse().unwrap(),
        gw_addr,
    );
    let r_v1 = send_raw(v1_hdr).await;
    assert!(r_v1.starts_with("HTTP/1.1 200"), "PROXY v1 failed: {r_v1}");
    assert!(
        r_v1.contains("\"x-real-ip\":\"198.51.100.42\""),
        "expected backend x-real-ip=198.51.100.42, got: {r_v1}"
    );
    assert!(r_v1.contains("x-badger-checked: yes") || r_v1.contains("X-Badger-Checked: yes"));

    // 2. PROXY v2 with real client IP 198.51.100.77 -> matches ClientIP, passes Badger, reaches backend
    let v2_hdr = encode_proxy_header(
        ProxyProtocolOutVersion::V2,
        "198.51.100.77:51111".parse().unwrap(),
        gw_addr,
    );
    let r_v2 = send_raw(v2_hdr).await;
    assert!(r_v2.starts_with("HTTP/1.1 200"), "PROXY v2 failed: {r_v2}");
    assert!(
        r_v2.contains("\"x-real-ip\":\"198.51.100.77\""),
        "expected backend x-real-ip=198.51.100.77, got: {r_v2}"
    );

    // Verify Badger received the real PROXY-protocol client IPs (never 127.0.0.1)
    assert_eq!(badger_hits.load(Ordering::Relaxed), 2);
    assert_eq!(
        *badger_seen_ips.read(),
        vec!["198.51.100.42".to_string(), "198.51.100.77".to_string()]
    );

    // 3. PROXY v1 with IP outside 198.51.100.0/24 -> ClientIP rule rejects with 404
    let v1_other = encode_proxy_header(
        ProxyProtocolOutVersion::V1,
        "203.0.113.9:40000".parse().unwrap(),
        gw_addr,
    );
    let r_other = send_raw(v1_other).await;
    assert!(
        r_other.starts_with("HTTP/1.1 404"),
        "non-matching ClientIP must return 404, got: {r_other}"
    );

    let _ = stop_tx.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn test_pangolin_h2c_grpc_cleartext_http2_with_trailers() {
    use hyper::body::{Body, Frame};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct TrailerBody {
        data: Option<Bytes>,
        trailers: Option<http::HeaderMap>,
    }

    impl Body for TrailerBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if let Some(d) = self.data.take() {
                return Poll::Ready(Some(Ok(Frame::data(d))));
            }
            if let Some(t) = self.trailers.take() {
                return Poll::Ready(Some(Ok(Frame::trailers(t))));
            }
            Poll::Ready(None)
        }
    }

    // Spawn a cleartext HTTP/2 (h2c) gRPC-style upstream returning data + HTTP/2 trailers
    let h2c_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2c_addr = h2c_listener.local_addr().unwrap();
    let h2c_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = h2c_listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(
                            io,
                            service_fn(|req: Request<Incoming>| async move {
                                assert_eq!(req.version(), http::Version::HTTP_2);
                                let ct = req
                                    .headers()
                                    .get("content-type")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let te = req
                                    .headers()
                                    .get("te")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let mut trailers = http::HeaderMap::new();
                                trailers.insert("grpc-status", "0".parse().unwrap());
                                trailers.insert("grpc-message", "ok-from-h2c".parse().unwrap());
                                let payload = format!("v=h2 ct={ct} te={te} len={}", body.len());
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/grpc")
                                        .body(TrailerBody {
                                            data: Some(Bytes::from(payload)),
                                            trailers: Some(trailers),
                                        })
                                        .unwrap(),
                                )
                            }),
                        )
                        .await;
            });
        }
    });

    let http_cfg: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "http": {
            "routers": {
                "grpc-router": {
                    "entryPoints": ["web"],
                    "service": "grpc-svc",
                    "rule": "Host(`grpc.example.com`)"
                }
            },
            "services": {
                "grpc-svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("h2c://{h2c_addr}") }]
                    }
                }
            }
        }
    }))
    .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig {
            listen: gw_addr.to_string(),
            ..Default::default()
        },
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: "http://127.0.0.1:1/api/v1".into(),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    let state = GatewayState::from_pangolin(
        &tr.gateway_config,
        tr.pangolin_extras,
        tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let gw_srv = tokio::spawn(async move {
        let _ = serve_with_listener(gw_listener, holder, None, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    // Send a cleartext HTTP/2 (h2c) gRPC request to the Pangolin gateway
    let stream = TcpStream::connect(gw_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("POST")
        .uri("http://grpc.example.com/pkg.Svc/Echo")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(b"\x00\x00\x00\x00\x05hello")))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected.trailers().cloned();
    let body_str = String::from_utf8(collected.to_bytes().to_vec()).unwrap();
    assert_eq!(body_str, "v=h2 ct=application/grpc te=trailers len=10");
    let trailers = trailers.expect("HTTP/2 gRPC trailers must flow intact through Pangolin");
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    assert_eq!(trailers.get("grpc-message").unwrap(), "ok-from-h2c");

    let _ = stop_tx.send(());
    let _ = gw_srv.await;
    h2c_srv.abort();
}

#[tokio::test]
async fn test_pangolin_servers_transport_root_cas_mtls_disable_http2_and_timeouts() {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Generate CA, server cert (SAN: upstream.internal + 127.0.0.1), client cert, and an unrelated CA
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let mut srv_params =
        rcgen::CertificateParams::new(vec!["upstream.internal".into(), "127.0.0.1".into()])
            .unwrap();
    srv_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "upstream.internal");
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let mut cli_params = rcgen::CertificateParams::new(vec!["axle-client".into()]).unwrap();
    cli_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "axle-client");
    let cli_key = rcgen::KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

    let mut other_ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    other_ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let other_ca_key = rcgen::KeyPair::generate().unwrap();
    let other_ca_pem = other_ca_params.self_signed(&other_ca_key).unwrap().pem();

    let tmp_dir = std::env::temp_dir().join(format!("axle-p2-transport-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ca_path = tmp_dir.join("ca.pem");
    let cli_cert_path = tmp_dir.join("client.crt");
    let cli_key_path = tmp_dir.join("client.key");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
    std::fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();

    // 1. HTTPS upstream advertising BOTH h2 and http/1.1 ALPN
    let mut tls_auto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(srv_cert.der().to_vec())],
            PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    tls_auto.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let auto_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_auto));
    let auto_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auto_addr = auto_listener.local_addr().unwrap();
    let auto_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = auto_listener.accept().await {
            let acc = auto_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let alpn = tls
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .unwrap_or_else(|| "none".into());
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let alpn = alpn.clone();
                    async move {
                        let ver = format!("{:?}", req.version());
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(format!("alpn={alpn} ver={ver}"))))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(io, svc)
                .await;
            });
        }
    });

    // 2. HTTPS upstream REQUIRING client mTLS certificate signed by ca_cert
    let mut root_store = rustls::RootCertStore::empty();
    root_store
        .add(CertificateDer::from(ca_cert.der().to_vec()))
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(root_store))
        .build()
        .unwrap();
    let mut tls_mtls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(srv_cert.der().to_vec())],
            PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    tls_mtls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mtls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_mtls));
    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = mtls_listener.local_addr().unwrap();
    let mtls_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = mtls_listener.accept().await {
            let acc = mtls_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let has_peer_cert = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .is_some_and(|c| !c.is_empty());
                let io = TokioIo::new(tls);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |_req| async move {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(format!("mtls={has_peer_cert}"))))
                                    .unwrap(),
                            )
                        }),
                    )
                    .await;
            });
        }
    });

    // 3. Slow HTTP upstream (sleeps 500ms) for responseHeaderTimeout test
    let (slow_addr, _stop_slow) = spawn_http_mock(|_req| async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"slow-ok")))
            .unwrap()
    })
    .await;

    let file_yaml = format!(
        r#"
http:
  serversTransports:
    file-mtls:
      serverName: "upstream.internal"
      rootCAs:
        - "{ca}"
      certificates:
        - certFile: "{cc}"
          keyFile: "{ck}"
  routers:
    mtls-router:
      entryPoints: [web]
      rule: "Host(`mtls.example.com`)"
      service: mtls-svc
  services:
    mtls-svc:
      loadBalancer:
        serversTransport: file-mtls
        servers:
          - url: "https://{mtls_addr}"
"#,
        ca = ca_path.display(),
        cc = cli_cert_path.display(),
        ck = cli_key_path.display(),
    );
    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&file_yaml).unwrap();

    let http_cfg: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "http": {
            "serversTransports": {
                "inline-ca-ok": {
                    "serverName": "upstream.internal",
                    "rootCAs": [ca_pem]
                },
                "inline-ca-wrong": {
                    "serverName": "upstream.internal",
                    "rootCAs": [other_ca_pem]
                },
                "h1-only": {
                    "insecureSkipVerify": true,
                    "disableHTTP2": true,
                    "maxIdleConnsPerHost": 16
                },
                "fast-timeout": {
                    "forwardingTimeouts": {
                        "dialTimeout": "2s",
                        "responseHeaderTimeout": "120ms",
                        "idleConnTimeout": "30s"
                    }
                },
                "remote-file-ca-blocked": {
                    "rootCAs": [ca_path.display().to_string()]
                },
                "remote-mtls-blocked": {
                    "certificates": [{
                        "certFile": cli_cert_path.display().to_string(),
                        "keyFile": cli_key_path.display().to_string()
                    }]
                }
            },
            "routers": {
                "ca-ok": { "entryPoints": ["web"], "rule": "Host(`ca-ok.example.com`)", "service": "s-ca-ok" },
                "ca-bad": { "entryPoints": ["web"], "rule": "Host(`ca-bad.example.com`)", "service": "s-ca-bad" },
                "h1-only": { "entryPoints": ["web"], "rule": "Host(`h1.example.com`)", "service": "s-h1" },
                "timeout": { "entryPoints": ["web"], "rule": "Host(`to.example.com`)", "service": "s-to" },
                "remote-ca": { "entryPoints": ["web"], "rule": "Host(`rca.example.com`)", "service": "s-rca" },
                "remote-mtls": { "entryPoints": ["web"], "rule": "Host(`rmtls.example.com`)", "service": "s-rmtls" }
            },
            "services": {
                "s-ca-ok": { "loadBalancer": { "serversTransport": "inline-ca-ok", "servers": [{ "url": format!("https://{auto_addr}") }] } },
                "s-ca-bad": { "loadBalancer": { "serversTransport": "inline-ca-wrong", "servers": [{ "url": format!("https://{auto_addr}") }] } },
                "s-h1": { "loadBalancer": { "serversTransport": "h1-only", "servers": [{ "url": format!("https://{auto_addr}") }] } },
                "s-to": { "loadBalancer": { "serversTransport": "fast-timeout", "servers": [{ "url": format!("http://{slow_addr}") }] } },
                "s-rca": { "loadBalancer": { "serversTransport": "remote-file-ca-blocked", "servers": [{ "url": format!("https://{auto_addr}") }] } },
                "s-rmtls": { "loadBalancer": { "serversTransport": "remote-mtls-blocked", "servers": [{ "url": format!("https://{mtls_addr}") }] } }
            }
        }
    }))
    .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig {
            listen: gw_addr.to_string(),
            ..Default::default()
        },
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: "http://127.0.0.1:1/api/v1".into(),
        insecure_skip_verify: true, // Default pangolin flag; inline rootCAs must still verify!
        trust_ips: vec![],
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);
    let state = GatewayState::from_pangolin(
        &tr.gateway_config,
        tr.pangolin_extras,
        tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let gw_srv = tokio::spawn(async move {
        let _ = serve_with_listener(gw_listener, holder, None, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // 1. Inline rootCAs matching CA -> succeeds over h2!
    let r_ok = client
        .get(format!("http://{gw_addr}/test"))
        .header(HOST, "ca-ok.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    let ok_body = r_ok.text().await.unwrap();
    assert!(
        ok_body.contains("alpn=h2") && ok_body.contains("ver=HTTP/2.0"),
        "expected HTTP/2 over ALPN h2, got: {ok_body}"
    );

    // 2. Inline rootCAs with mismatched CA -> fails verification (502 Bad Gateway)!
    let r_bad = client
        .get(format!("http://{gw_addr}/test"))
        .header(HOST, "ca-bad.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 502);

    // 3. @file mTLS certificates + rootCAs file -> succeeds and presents client cert!
    let r_mtls = client
        .get(format!("http://{gw_addr}/test"))
        .header(HOST, "mtls.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_mtls.status(), 200);
    assert_eq!(r_mtls.text().await.unwrap(), "mtls=true");

    // 4. disableHTTP2: true -> forces HTTP/1.1 instead of h2!
    let r_h1 = client
        .get(format!("http://{gw_addr}/test"))
        .header(HOST, "h1.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_h1.status(), 200);
    let h1_body = r_h1.text().await.unwrap();
    assert!(
        h1_body.contains("ver=HTTP/1.1") && !h1_body.contains("h2"),
        "disableHTTP2=true must force HTTP/1.1 (no h2 ALPN), got: {h1_body}"
    );

    // 5. forwardingTimeouts.responseHeaderTimeout: 120ms -> 504 on 500ms upstream!
    let r_to = client
        .get(format!("http://{gw_addr}/test"))
        .header(HOST, "to.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_to.status(), 504);

    // 6. @http local file rootCAs and @http certificates -> fail closed 503!
    let r_rca = client
        .get(format!("http://{gw_addr}/test"))
        .header(HOST, "rca.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_rca.status(), 503);

    let r_rmtls = client
        .get(format!("http://{gw_addr}/test"))
        .header(HOST, "rmtls.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_rmtls.status(), 503);

    let _ = stop_tx.send(());
    let _ = gw_srv.await;
    auto_srv.abort();
    mtls_srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_pangolin_load_balancer_health_check_sticky_attrs_and_preserve_path() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let b1_healthy = Arc::new(AtomicBool::new(true));
    let b1_flag = Arc::clone(&b1_healthy);
    let b1_saw_probe_hdr = Arc::new(AtomicBool::new(false));
    let b1_hdr_flag = Arc::clone(&b1_saw_probe_hdr);

    let (b1_addr, _stop_b1) = spawn_http_mock(move |req| {
        let healthy = Arc::clone(&b1_flag);
        let saw_hdr = Arc::clone(&b1_hdr_flag);
        async move {
            let path = req.uri().path().to_string();
            if path == "/healthz" {
                let host_ok =
                    req.headers().get(HOST).and_then(|v| v.to_str().ok()) == Some("probe.internal");
                let tok_ok = req
                    .headers()
                    .get("x-probe-key")
                    .and_then(|v| v.to_str().ok())
                    == Some("secret-probe");
                if host_ok && tok_ok {
                    saw_hdr.store(true, Ordering::Relaxed);
                }
                let st = if healthy.load(Ordering::Relaxed) {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                return Response::builder()
                    .status(st)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(format!("b1:{path}"))))
                .unwrap()
        }
    })
    .await;

    let (b2_addr, _stop_b2) = spawn_http_mock(|req| async move {
        let path = req.uri().path().to_string();
        if path == "/healthz" {
            return Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(format!("b2:{path}"))))
            .unwrap()
    })
    .await;

    let http_cfg: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "http": {
            "routers": {
                "hc-router": { "entryPoints": ["web"], "rule": "Host(`hc.example.com`)", "service": "hc-svc" },
                "sticky-router": { "entryPoints": ["web"], "rule": "Host(`sticky.example.com`)", "service": "sticky-svc" },
                "preserve-router": { "entryPoints": ["web"], "rule": "Host(`keep.example.com`)", "service": "preserve-svc" },
                "strip-router": { "entryPoints": ["web"], "rule": "Host(`strip.example.com`)", "service": "strip-svc" }
            },
            "services": {
                "hc-svc": {
                    "loadBalancer": {
                        "servers": [
                            { "url": format!("http://{b1_addr}") },
                            { "url": format!("http://{b2_addr}") }
                        ],
                        "healthCheck": {
                            "path": "/healthz",
                            "hostname": "probe.internal",
                            "headers": { "X-Probe-Key": "secret-probe" },
                            "interval": "40ms",
                            "timeout": "500ms",
                            "status": 204,
                            "followRedirects": false
                        },
                        "responseForwarding": {
                            "flushInterval": "50ms"
                        }
                    }
                },
                "sticky-svc": {
                    "loadBalancer": {
                        "servers": [
                            { "url": format!("http://{b1_addr}") },
                            { "url": format!("http://{b2_addr}") }
                        ],
                        "sticky": {
                            "cookie": {
                                "name": "lb_pin",
                                "httpOnly": true,
                                "secure": false,
                                "sameSite": "none",
                                "maxAge": 1800,
                                "path": "/api",
                                "domain": "sticky.example.com"
                            }
                        }
                    }
                },
                "preserve-svc": {
                    "loadBalancer": {
                        "servers": [{
                            "url": format!("http://{b1_addr}/base/v2"),
                            "preservePath": true
                        }]
                    }
                },
                "strip-svc": {
                    "loadBalancer": {
                        "servers": [{
                            "url": format!("http://{b1_addr}/base/v2"),
                            "preservePath": false
                        }]
                    }
                }
            }
        }
    }))
    .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig {
            listen: gw_addr.to_string(),
            ..Default::default()
        },
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: "http://127.0.0.1:1/api/v1".into(),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    let state = GatewayState::from_pangolin(
        &tr.gateway_config,
        tr.pangolin_extras,
        tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let gw_srv = tokio::spawn(async move {
        let _ = serve_with_listener(gw_listener, holder, None, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // Wait for initial active health probe to confirm custom Host + headers were sent
    for _ in 0..30 {
        if b1_saw_probe_hdr.load(Ordering::Relaxed) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        b1_saw_probe_hdr.load(Ordering::Relaxed),
        "active health probe must send custom hostname & headers"
    );

    // Mark b1 unhealthy -> active health check ejects b1 -> 100% of requests route to b2
    b1_healthy.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(150)).await;
    for _ in 0..8 {
        let body = client
            .get(format!("http://{gw_addr}/work"))
            .header(HOST, "hc.example.com")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(
            body, "b2:/work",
            "unhealthy b1 must be ejected by healthCheck"
        );
    }

    // Sticky cookie emits full attributes and pins subsequent requests
    let r_sticky = client
        .get(format!("http://{gw_addr}/api/item"))
        .header(HOST, "sticky.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_sticky.status(), 200);
    let sc_hdr = r_sticky
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let first_body = r_sticky.text().await.unwrap();
    assert!(sc_hdr.starts_with("lb_pin="), "got: {sc_hdr}");
    assert!(sc_hdr.contains("; Path=/api"), "got: {sc_hdr}");
    assert!(
        sc_hdr.contains("; Domain=sticky.example.com"),
        "got: {sc_hdr}"
    );
    assert!(sc_hdr.contains("; Max-Age=1800"), "got: {sc_hdr}");
    assert!(sc_hdr.contains("; HttpOnly"), "got: {sc_hdr}");
    assert!(sc_hdr.contains("; Secure"), "got: {sc_hdr}");
    assert!(sc_hdr.contains("; SameSite=None"), "got: {sc_hdr}");
    let cookie_pair = sc_hdr.split(';').next().unwrap();
    for _ in 0..5 {
        let pinned = client
            .get(format!("http://{gw_addr}/api/item"))
            .header(HOST, "sticky.example.com")
            .header(COOKIE, cookie_pair)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(pinned, first_body, "sticky cookie must pin to same backend");
    }

    // preservePath: true vs false
    let r_keep = client
        .get(format!("http://{gw_addr}/items"))
        .header(HOST, "keep.example.com")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r_keep, "b1:/base/v2/items");

    let r_strip = client
        .get(format!("http://{gw_addr}/items"))
        .header(HOST, "strip.example.com")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r_strip, "b1:/items");

    let _ = stop_tx.send(());
    let _ = gw_srv.await;
}

#[tokio::test]
async fn test_pangolin_weighted_mirroring_and_failover_services() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // Weighted backends: child A = [a1, a2] (weight 3), child B = [b1] (weight 1)
    let (a1_addr, _stop_a1) = spawn_echo_backend("a1").await;
    let (a2_addr, _stop_a2) = spawn_echo_backend("a2").await;
    let (b1_addr, _stop_b1) = spawn_echo_backend("b1").await;

    // Mirroring backends: primary + 2 shadows recording received bodies
    let (m_prim_addr, _stop_mp) = spawn_echo_backend("mirror-primary").await;
    let shadow1_bodies = Arc::new(RwLock::new(Vec::<String>::new()));
    let s1_ref = Arc::clone(&shadow1_bodies);
    let (m_s1_addr, _stop_ms1) = spawn_http_mock(move |req| {
        let bodies = Arc::clone(&s1_ref);
        async move {
            let b = req.into_body().collect().await.unwrap().to_bytes();
            bodies
                .write()
                .push(String::from_utf8_lossy(&b).into_owned());
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;
    let shadow2_bodies = Arc::new(RwLock::new(Vec::<String>::new()));
    let s2_ref = Arc::clone(&shadow2_bodies);
    let (m_s2_addr, _stop_ms2) = spawn_http_mock(move |req| {
        let bodies = Arc::clone(&s2_ref);
        async move {
            let b = req.into_body().collect().await.unwrap().to_bytes();
            bodies
                .write()
                .push(String::from_utf8_lossy(&b).into_owned());
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    // Failover 1 (runtime 5xx + connect-error failover without healthCheck)
    let fo1_prim_fail = Arc::new(AtomicBool::new(false));
    let fo1_flag = Arc::clone(&fo1_prim_fail);
    let (fo1_prim_addr, stop_fo1_prim) = spawn_http_mock(move |_req| {
        let fail = Arc::clone(&fo1_flag);
        async move {
            if fail.load(Ordering::Relaxed) {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"primary-500")))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"primary-ok")))
                    .unwrap()
            }
        }
    })
    .await;
    let (fo1_fb_addr, _stop_fo1_fb) = spawn_http_mock(|_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"fallback-ok")))
            .unwrap()
    })
    .await;

    // Failover 2 (active healthCheck marks primary unhealthy -> bypasses primary completely)
    let fo2_prim_healthy = Arc::new(AtomicBool::new(true));
    let fo2_flag = Arc::clone(&fo2_prim_healthy);
    let fo2_prim_req_hits = Arc::new(AtomicUsize::new(0));
    let fo2_hits = Arc::clone(&fo2_prim_req_hits);
    let (fo2_prim_addr, _stop_fo2_prim) = spawn_http_mock(move |req| {
        let healthy = Arc::clone(&fo2_flag);
        let hits = Arc::clone(&fo2_hits);
        async move {
            if req.uri().path() == "/hc" {
                let st = if healthy.load(Ordering::Relaxed) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                return Response::builder()
                    .status(st)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            hits.fetch_add(1, Ordering::Relaxed);
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"hc-primary-ok")))
                .unwrap()
        }
    })
    .await;

    let http_cfg: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "http": {
            "routers": {
                "r-weighted": { "entryPoints": ["web"], "rule": "Host(`weighted.example.com`)", "service": "svc-weighted" },
                "r-mirror": { "entryPoints": ["web"], "rule": "Host(`mirror.example.com`)", "service": "svc-mirror" },
                "r-fo-rt": { "entryPoints": ["web"], "rule": "Host(`fo-rt.example.com`)", "service": "svc-fo-rt" },
                "r-fo-hc": { "entryPoints": ["web"], "rule": "Host(`fo-hc.example.com`)", "service": "svc-fo-hc" }
            },
            "services": {
                "svc-a": {
                    "loadBalancer": {
                        "servers": [
                            { "url": format!("http://{a1_addr}") },
                            { "url": format!("http://{a2_addr}") }
                        ]
                    }
                },
                "svc-b": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{b1_addr}") }]
                    }
                },
                "svc-weighted": {
                    "weighted": {
                        "services": [
                            { "name": "svc-a", "weight": 3 },
                            { "name": "svc-b", "weight": 1 }
                        ]
                    }
                },
                "svc-m-prim": { "loadBalancer": { "servers": [{ "url": format!("http://{m_prim_addr}") }] } },
                "svc-m-s1": { "loadBalancer": { "servers": [{ "url": format!("http://{m_s1_addr}") }] } },
                "svc-m-s2": { "loadBalancer": { "servers": [{ "url": format!("http://{m_s2_addr}") }] } },
                "svc-mirror": {
                    "mirroring": {
                        "service": "svc-m-prim",
                        "maxBodySize": 16,
                        "mirrors": [
                            { "name": "svc-m-s1", "percent": 100 },
                            { "name": "svc-m-s2", "percent": 100 }
                        ]
                    }
                },
                "svc-fo1-prim": { "loadBalancer": { "servers": [{ "url": format!("http://{fo1_prim_addr}") }] } },
                "svc-fo1-fb": { "loadBalancer": { "servers": [{ "url": format!("http://{fo1_fb_addr}") }] } },
                "svc-fo-rt": {
                    "failover": {
                        "service": "svc-fo1-prim",
                        "fallback": "svc-fo1-fb"
                    }
                },
                "svc-fo2-prim": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{fo2_prim_addr}") }],
                        "healthCheck": { "path": "/hc", "interval": "40ms", "timeout": "500ms" }
                    }
                },
                "svc-fo-hc": {
                    "failover": {
                        "service": "svc-fo2-prim",
                        "fallback": "svc-fo1-fb"
                    }
                }
            }
        }
    }))
    .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig {
            listen: gw_addr.to_string(),
            ..Default::default()
        },
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: "http://127.0.0.1:1/api/v1".into(),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    let state = GatewayState::from_pangolin(
        &tr.gateway_config,
        tr.pangolin_extras,
        tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let gw_srv = tokio::spawn(async move {
        let _ = serve_with_listener(gw_listener, holder, None, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // 1. Weighted: exact 3:1 across child-a (2 servers) and child-b (1 server)
    let (mut c_a1, mut c_a2, mut c_b1) = (0usize, 0usize, 0usize);
    for _ in 0..40 {
        let v: serde_json::Value = client
            .get(format!("http://{gw_addr}/w"))
            .header(HOST, "weighted.example.com")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        match v["tag"].as_str().unwrap() {
            "a1" => c_a1 += 1,
            "a2" => c_a2 += 1,
            "b1" => c_b1 += 1,
            other => panic!("unexpected tag {other}"),
        }
    }
    assert_eq!(c_a1, 15);
    assert_eq!(c_a2, 15);
    assert_eq!(c_b1, 10);

    // 2. Mirroring: small body mirrored to BOTH shadows; oversized body (> maxBodySize=16) skipped
    let r_m1 = client
        .post(format!("http://{gw_addr}/shadow"))
        .header(HOST, "mirror.example.com")
        .body("small-payload")
        .send()
        .await
        .unwrap();
    assert_eq!(r_m1.status(), 200);
    let r_m2 = client
        .post(format!("http://{gw_addr}/shadow"))
        .header(HOST, "mirror.example.com")
        .body("this-payload-exceeds-sixteen-bytes-limit")
        .send()
        .await
        .unwrap();
    assert_eq!(r_m2.status(), 200);

    for _ in 0..30 {
        if !shadow1_bodies.read().is_empty() && !shadow2_bodies.read().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(*shadow1_bodies.read(), vec!["small-payload".to_string()]);
    assert_eq!(*shadow2_bodies.read(), vec!["small-payload".to_string()]);

    // 3a. Failover (runtime 5xx and connection refused)
    let r_fo_ok = client
        .get(format!("http://{gw_addr}/f"))
        .header(HOST, "fo-rt.example.com")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r_fo_ok, "primary-ok");

    fo1_prim_fail.store(true, Ordering::Relaxed);
    let r_fo_500 = client
        .get(format!("http://{gw_addr}/f"))
        .header(HOST, "fo-rt.example.com")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        r_fo_500, "fallback-ok",
        "failover must switch to fallback when primary returns 500"
    );

    // Shut down primary completely (connection refused) -> still serves fallback!
    let _ = stop_fo1_prim.send(true);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let r_fo_down = client
        .get(format!("http://{gw_addr}/f"))
        .header(HOST, "fo-rt.example.com")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        r_fo_down, "fallback-ok",
        "failover must switch to fallback when primary is unreachable"
    );

    // 3b. Failover with active healthCheck: unhealthy primary is skipped directly; recovers when healthy
    let r_hc_ok = client
        .get(format!("http://{gw_addr}/f"))
        .header(HOST, "fo-hc.example.com")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r_hc_ok, "hc-primary-ok");

    fo2_prim_healthy.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let hits_before = fo2_prim_req_hits.load(Ordering::Relaxed);
    for _ in 0..4 {
        let body = client
            .get(format!("http://{gw_addr}/f"))
            .header(HOST, "fo-hc.example.com")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "fallback-ok");
    }
    assert_eq!(
        fo2_prim_req_hits.load(Ordering::Relaxed),
        hits_before,
        "unhealthy primary should be bypassed directly without sending requests to it"
    );

    // Restore primary health -> traffic automatically returns to primary
    fo2_prim_healthy.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let r_hc_recovered = client
        .get(format!("http://{gw_addr}/f"))
        .header(HOST, "fo-hc.example.com")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(r_hc_recovered, "hc-primary-ok");

    let _ = stop_tx.send(());
    let _ = gw_srv.await;
}

/// A gateway for `r.example.com` whose only router uses `middleware` `uses` times. The backend
/// answers with the path it receives and counts its requests.
async fn spawn_rewriting_gateway(
    middleware: serde_json::Value,
    uses: usize,
) -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    [watch::Sender<bool>; 2],
) {
    spawn_gateway_with_rule("Host(`r.example.com`)", middleware, uses).await
}

async fn spawn_gateway_with_rule(
    rule: &str,
    middleware: serde_json::Value,
    uses: usize,
) -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    [watch::Sender<bool>; 2],
) {
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    let (backend, stop_backend) = spawn_http_mock(move |req| {
        seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        async move { Response::new(full_body(req.uri().path().to_string())) }
    })
    .await;
    let config: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({ "http": {
        "middlewares": { "m": middleware },
        "routers": { "r": {
            "rule": rule,
            "service": "s",
            "entryPoints": ["web"],
            "middlewares": vec!["m"; uses]
        } },
        "services": { "s": { "loadBalancer": {
            "servers": [{ "url": format!("http://{backend}") }]
        } } }
    } }))
    .unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: "http://127.0.0.1:1".into(),
        insecure_skip_verify: false,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&Default::default(), &config, &opts);
    let state = GatewayState::from_pangolin(
        &tr.gateway_config,
        tr.pangolin_extras,
        tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let holder = Arc::new(ArcSwap::from_pointee(state));
        let _ = serve_with_listener(listener, holder, None, async move {
            let _ = stop_rx.changed().await;
        })
        .await;
    });
    (addr, hits, [stop_backend, stop_tx])
}

async fn get_path(addr: SocketAddr, path: &str) -> reqwest::Response {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(format!("http://{addr}{path}"))
        .header(HOST, "r.example.com")
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn test_pangolin_rewritten_path_too_long_is_rejected() {
    let rewrite = |regex: &str, replacement: &str| serde_json::json!({ "replacePathRegex": { "regex": regex, "replacement": replacement } });
    let underscores = format!("/{}", "_".repeat(8000));
    for (middleware, uses, normal, long) in [
        (rewrite("^(.*)$", "$1$1"), 1000, None, "/ab"),
        (
            rewrite("_", "/private/"),
            1,
            Some(("/a_b", "/a/private/b")),
            underscores.as_str(),
        ),
        (
            rewrite("^/_(.*)$", &"/$1".repeat(20)),
            1,
            Some(("/_", "////////////////////")),
            underscores.as_str(),
        ),
    ] {
        let (addr, hits, _stops) = spawn_rewriting_gateway(middleware, uses).await;
        let sent = || hits.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(get_path(addr, long).await.status(), 414);
        assert_eq!(sent(), 0, "the backend must not see the original path");
        if let Some((path, rewritten)) = normal {
            assert_eq!(get_path(addr, path).await.text().await.unwrap(), rewritten);
            let unchanged = get_path(addr, "/plain").await;
            assert_eq!(unchanged.text().await.unwrap(), "/plain");
            assert_eq!(sent(), 2);
        }
    }
}

#[tokio::test]
async fn test_pangolin_requests_whose_regexes_take_too_much_work_are_rejected() {
    let long = format!("/{}", "a".repeat(30_000));
    let heavy = "(?:a{1000}){4}b";
    let none = serde_json::json!({ "addPrefix": { "prefix": "" } });
    let not_heavy = format!("Host(`r.example.com`) && !PathRegexp(`{heavy}`)");
    let any = "Host(`r.example.com`)";
    for (rule, middleware) in [
        (not_heavy.as_str(), none),
        (
            any,
            serde_json::json!({ "replacePathRegex": { "regex": heavy, "replacement": "x" } }),
        ),
        (
            any,
            serde_json::json!({ "stripPrefixRegex": { "regex": ["(?:(?:[/a]?){500})*!"] } }),
        ),
        (
            any,
            serde_json::json!({ "redirectRegex": { "regex": heavy, "replacement": "/x" } }),
        ),
    ] {
        let case = format!("{rule} {middleware}");
        let (addr, hits, _stops) = spawn_gateway_with_rule(rule, middleware, 1).await;
        assert_eq!(get_path(addr, &long).await.status(), 414, "{case}");
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 0, "{case}");
        let normal = get_path(addr, "/aaa").await;
        assert_eq!(normal.text().await.unwrap(), "/aaa", "{case}");
    }
}

#[tokio::test]
async fn test_pangolin_redirect_target_too_long_is_rejected() {
    let redirect = serde_json::json!({ "redirectRegex": {
        "regex": "_", "replacement": "/private/"
    } });
    let (addr, hits, _stops) = spawn_rewriting_gateway(redirect, 1).await;
    let long = get_path(addr, &format!("/{}", "_".repeat(8000))).await;
    assert_eq!(long.status(), 414);
    assert!(!long.headers().contains_key(LOCATION));
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 0);

    let normal = get_path(addr, "/a_b").await;
    assert_eq!(normal.status(), 302);
    assert_eq!(
        normal.headers()[LOCATION],
        "http://r.example.com/a/private/b"
    );
    let unchanged = get_path(addr, "/plain").await;
    assert_eq!(unchanged.text().await.unwrap(), "/plain");
}
