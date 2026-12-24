use super::*;

#[tokio::test]
async fn test_pangolin_badger_sso_acme_http01_and_dynamic_hot_reload() {
    let (app_addr, _stop_app) = spawn_echo_backend("app-backend").await;
    let (dyn_addr, _stop_dyn) = spawn_echo_backend("dynamic-backend").await;

    let initial_cfg = serde_json::json!({
        "http": {
            "middlewares": {
                "redirect-to-https": { "redirectScheme": { "scheme": "https" } },
                "rewrite-r1": {
                    "replacePathRegex": { "regex": "^/old(.*)", "replacement": "/new$1" }
                },
                "custom-hdrs": {
                    "headers": {
                        "customRequestHeaders": { "X-Added-By-Pangolin": "yes" },
                        "customResponseHeaders": { "X-Served-By": "axle-pangolin" }
                    }
                }
            },
            "routers": {
                "1-app-router": {
                    "entryPoints": ["web"],
                    "middlewares": ["badger", "rewrite-r1", "custom-hdrs"],
                    "service": "1-app-service",
                    "rule": "Host(`app.example.com`) && PathPrefix(`/old`)",
                    "priority": 113
                },
                "2-ssl-redirect": {
                    "entryPoints": ["web"],
                    "middlewares": ["redirect-to-https"],
                    "service": "1-app-service",
                    "rule": "Host(`secure.example.com`)",
                    "priority": 100
                }
            },
            "services": {
                "1-app-service": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{app_addr}") }]
                    }
                }
            }
        }
    });

    let shared_cfg = Arc::new(RwLock::new(initial_cfg));
    let mock_cfg = Arc::clone(&shared_cfg);
    let (pangolin_addr, _stop_pangolin) = spawn_http_mock(move |req| {
        let mock_cfg = Arc::clone(&mock_cfg);
        async move {
            let path = req.uri().path().to_string();
            if path == "/api/v1/traefik-config" {
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer top-secret-token" {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(Full::new(Bytes::from_static(b"unauthorized")))
                        .unwrap();
                }
                let bytes = serde_json::to_vec(&*mock_cfg.read()).unwrap();
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(bytes)))
                    .unwrap();
            }

            let body = req.into_body().collect().await.unwrap().to_bytes();
            let val: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();

            if path == "/api/v1/badger/exchange-session" {
                let tok = val
                    .get("requestToken")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if tok == "req-123" {
                    let resp_json = serde_json::json!({
                        "data": {
                            "valid": true,
                            "cookie": "p_session_token=valid-tok; Path=/; HttpOnly",
                            "responseHeaders": { "X-Exchange-Done": "1" }
                        }
                    });
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(
                            serde_json::to_vec(&resp_json).unwrap(),
                        )))
                        .unwrap();
                }
            }

            if path == "/api/v1/badger/verify-session" {
                let session_tok = val
                    .pointer("/sessions/p_session_token")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if session_tok == "valid-tok" {
                    let resp_json = serde_json::json!({
                        "data": {
                            "valid": true,
                            "userId": "u-42",
                            "username": "alice",
                            "email": "alice@example.com",
                            "name": "Alice",
                            "role": "admin",
                            "responseHeaders": { "X-Pangolin-Auth": "ok" }
                        }
                    });
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .header(SET_COOKIE, "p_refresh=1; Path=/")
                        .body(Full::new(Bytes::from(
                            serde_json::to_vec(&resp_json).unwrap(),
                        )))
                        .unwrap();
                }
                if session_tok == "challenge" {
                    let resp_json = serde_json::json!({
                        "data": {
                            "valid": false,
                            "headerAuthChallenged": true,
                            "redirectUrl": "https://pangolin.example.com/login"
                        }
                    });
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(
                            serde_json::to_vec(&resp_json).unwrap(),
                        )))
                        .unwrap();
                }
                if session_tok == "denied" {
                    let resp_json = serde_json::json!({
                        "data": {
                            "valid": false,
                            "clientError": {
                                "statusCode": 403,
                                "contentType": "application/json",
                                "body": "{\"error\":\"blocked\"}"
                            }
                        }
                    });
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(
                            serde_json::to_vec(&resp_json).unwrap(),
                        )))
                        .unwrap();
                }
                let resp_json = serde_json::json!({
                    "data": {
                        "valid": false,
                        "redirectUrl": "https://pangolin.example.com/auth/login"
                    }
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(
                        serde_json::to_vec(&resp_json).unwrap(),
                    )))
                    .unwrap();
            }

            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: Some("top-secret-token".into()),
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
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
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    // Wait for first reconciliation
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("initial pangolin reconcile");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let state_holder = Arc::clone(&handles.state_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, state_holder, None, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Unauthenticated request -> 302 redirect to Pangolin login
    let resp = client
        .get(format!("http://{gw_addr}/old/dashboard"))
        .header(HOST, "app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get(LOCATION).unwrap().to_str().unwrap(),
        "https://pangolin.example.com/auth/login"
    );

    // 2. Session token exchange (`p_session_request=req-123`) -> 302 + Set-Cookie + cleaned URL
    let resp = client
        .get(format!(
            "http://{gw_addr}/old/dashboard?p_session_request=req-123&keep=1"
        ))
        .header(HOST, "app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get(SET_COOKIE).unwrap().to_str().unwrap(),
        "p_session_token=valid-tok; Path=/; HttpOnly"
    );
    assert_eq!(
        resp.headers()
            .get("x-exchange-done")
            .unwrap()
            .to_str()
            .unwrap(),
        "1"
    );
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(
        loc.contains("keep=1") && !loc.contains("p_session_request"),
        "got {loc}"
    );

    // 3. Authenticated request -> strips session cookie & spoofed Remote-User, injects identity,
    //    applies replacePathRegex (/old/items -> /new/items), forwards Set-Cookie & custom headers!
    let resp = client
        .get(format!("http://{gw_addr}/old/items?foo=bar"))
        .header(HOST, "app.example.com")
        .header(COOKIE, "app_cookie=stay; p_session_token=valid-tok")
        .header("Remote-User", "spoofed-hacker")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-served-by").unwrap().to_str().unwrap(),
        "axle-pangolin"
    );
    assert_eq!(
        resp.headers()
            .get("x-pangolin-auth")
            .unwrap()
            .to_str()
            .unwrap(),
        "ok"
    );
    assert!(resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap_or("").contains("p_refresh=1")));

    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["tag"], "app-backend");
    assert_eq!(body["path"], "/new/items");
    assert_eq!(body["query"], "foo=bar");
    assert_eq!(body["headers"]["remote-user"], "alice");
    assert_eq!(body["headers"]["remote-email"], "alice@example.com");
    assert_eq!(body["headers"]["remote-role"], "admin");
    assert_eq!(body["headers"]["remote-user-id"], "u-42");
    assert_eq!(body["headers"]["x-added-by-pangolin"], "yes");
    assert_eq!(body["headers"]["cookie"], "app_cookie=stay");

    // 4. Header auth challenge -> 401 + WWW-Authenticate + HTML redirect page
    let resp = client
        .get(format!("http://{gw_addr}/old/items"))
        .header(HOST, "app.example.com")
        .header(COOKIE, "p_session_token=challenge")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap(),
        "Basic realm=\"pangolin\""
    );
    let html = resp.text().await.unwrap();
    assert!(html.contains("https://pangolin.example.com/login"));

    // 5. Custom clientError -> 403 JSON
    let resp = client
        .get(format!("http://{gw_addr}/old/items"))
        .header(HOST, "app.example.com")
        .header(COOKIE, "p_session_token=denied")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.text().await.unwrap(), "{\"error\":\"blocked\"}");

    // 6. HTTP -> HTTPS redirect router works AND ACME HTTP-01 challenge bypasses it!
    handles
        .challenge_store
        .insert("tok123".into(), "tok123.thumbprint".into());
    let acme_resp = client
        .get(format!(
            "http://{gw_addr}/.well-known/acme-challenge/tok123"
        ))
        .header(HOST, "secure.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(acme_resp.status(), StatusCode::OK);
    assert_eq!(acme_resp.text().await.unwrap(), "tok123.thumbprint");

    let redir_resp = client
        .get(format!("http://{gw_addr}/hello"))
        .header(HOST, "secure.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(redir_resp.status(), StatusCode::FOUND);
    assert_eq!(
        redir_resp
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "https://secure.example.com/hello"
    );

    // 7. Dynamic hot-reload: Pangolin adds a new resource -> automatically picked up!
    {
        let mut w = shared_cfg.write();
        w["http"]["routers"]["3-dyn-router"] = serde_json::json!({
            "entryPoints": ["web"],
            "service": "3-dyn-service",
            "rule": "Host(`dynamic.example.com`)",
            "priority": 100
        });
        w["http"]["services"]["3-dyn-service"] = serde_json::json!({
            "loadBalancer": {
                "servers": [{ "url": format!("http://{dyn_addr}") }]
            }
        });
    }
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("dynamic hot-reload reconcile");

    let dyn_resp = client
        .get(format!("http://{gw_addr}/ping"))
        .header(HOST, "dynamic.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(dyn_resp.status(), StatusCode::OK);
    let dyn_body: serde_json::Value = dyn_resp.json().await.unwrap();
    assert_eq!(dyn_body["tag"], "dynamic-backend");

    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn test_pangolin_raw_tcp_with_proxy_protocol_v2_and_udp_proxy() {
    // 1. Upstream TCP echo server that reads PROXY protocol v2 header + payload and echoes it back
    let tcp_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_up_addr = tcp_up.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = tcp_up.accept().await {
            let mut buf = [0u8; 28 + 9];
            if s.read_exact(&mut buf).await.is_ok() {
                let _ = s.write_all(&buf).await;
            }
        }
    });

    // 2. Upstream UDP echo server
    let udp_up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_up_addr = udp_up.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        if let Ok((n, peer)) = udp_up.recv_from(&mut buf).await {
            let _ = udp_up.send_to(&buf[..n], peer).await;
        }
    });

    let tcp_port = find_free_tcp_port();
    let udp_port = find_free_udp_port();

    let pangolin_json = serde_json::json!({
        "tcp": {
            "routers": {
                "mc-tcp": {
                    "entryPoints": [format!("tcp-{tcp_port}")],
                    "service": "mc-svc",
                    "rule": "HostSNI(`*`)"
                }
            },
            "services": {
                "mc-svc": {
                    "loadBalancer": {
                        "servers": [{ "address": tcp_up_addr.to_string() }],
                        "serversTransport": "pp-transport-v2@file"
                    }
                }
            }
        },
        "udp": {
            "routers": {
                "voice-udp": {
                    "entryPoints": [format!("udp-{udp_port}")],
                    "service": "voice-svc"
                }
            },
            "services": {
                "voice-svc": {
                    "loadBalancer": {
                        "servers": [{ "address": udp_up_addr.to_string() }]
                    }
                }
            }
        }
    });

    let (pangolin_addr, _stop_p) = spawn_http_mock(move |_| {
        let body = serde_json::to_vec(&pangolin_json).unwrap();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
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
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("l4 reconcile");
    // Give spawned L4 bind tasks a brief moment to bind sockets
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Test TCP proxy with outbound PROXY protocol v2 header
    let mut tcp_client = TcpStream::connect(("127.0.0.1", tcp_port)).await.unwrap();
    tcp_client.write_all(b"hello-tcp").await.unwrap();
    // 28-byte PROXY v2 IPv4 header + 9-byte "hello-tcp"
    let mut echoed = [0u8; 28 + 9];
    tokio::time::timeout(Duration::from_secs(3), tcp_client.read_exact(&mut echoed))
        .await
        .expect("timed out reading PROXY v2 header + payload")
        .expect("failed reading PROXY v2 header + payload");
    assert_eq!(&echoed[..12], b"\r\n\r\n\0\r\nQUIT\n");
    assert_eq!(&echoed[28..28 + 9], b"hello-tcp");

    // Test UDP proxy round-trip
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_client
        .send_to(b"hello-udp", ("127.0.0.1", udp_port))
        .await
        .unwrap();
    let mut ubuf = [0u8; 64];
    let (un, _) = tokio::time::timeout(Duration::from_secs(3), udp_client.recv_from(&mut ubuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ubuf[..un], b"hello-udp");

    handles.l4_manager.shutdown_all();
    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn test_pangolin_per_host_mtls_and_pass_tls_client_cert() {
    let (backend_addr, _stop_b) = spawn_echo_backend("mtls-backend").await;

    // Generate server cert covering both `open.example.com` and `mtls.example.com`
    let server_ck = rcgen::generate_simple_self_signed(vec![
        "open.example.com".into(),
        "mtls.example.com".into(),
    ])
    .unwrap();
    let tmp_dir = std::env::temp_dir().join(format!("axle_pg_mtls_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let cert_path = tmp_dir.join("server.crt");
    let key_path = tmp_dir.join("server.key");
    std::fs::write(&cert_path, server_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, server_ck.signing_key.serialize_pem()).unwrap();

    // Generate client CA and signed client cert for `mtls.example.com`
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let mut client_params = rcgen::CertificateParams::new(vec!["client.local".into()]).unwrap();
    client_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "alice-device");
    let client_key = rcgen::KeyPair::generate().unwrap();
    let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

    let pangolin_json = serde_json::json!({
        "http": {
            "middlewares": {
                "resource-1-mtls-headers": {
                    "passTLSClientCert": { "pem": false }
                }
            },
            "routers": {
                "open-router": {
                    "entryPoints": ["websecure"],
                    "service": "svc",
                    "rule": "Host(`open.example.com`)",
                    "tls": {}
                },
                "mtls-router": {
                    "entryPoints": ["websecure"],
                    "middlewares": ["resource-1-mtls-headers"],
                    "service": "svc",
                    "rule": "Host(`mtls.example.com`)",
                    "tls": { "options": "resource-1-mtls" }
                }
            },
            "services": {
                "svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{backend_addr}") }]
                    }
                }
            }
        },
        "tls": {
            "options": {
                "resource-1-mtls": {
                    "clientAuth": {
                        "caFiles": [ca_pem],
                        "clientAuthType": "RequireAndVerifyClientCert"
                    }
                }
            }
        }
    });

    let (pangolin_addr, _stop_p) = spawn_http_mock(move |_| {
        let body = serde_json::to_vec(&pangolin_json).unwrap();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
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
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("mtls reconcile");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();
    let state_holder = Arc::clone(&handles.state_holder);
    let tls_holder = Arc::clone(&handles.tls_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ =
            serve_with_listener_and_tls_holder(listener, state_holder, tls_holder, async move {
                let _ = srv_stop.changed().await;
            })
            .await;
    });

    // 1. `open.example.com` succeeds WITHOUT a client cert!
    let open_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("open.example.com", tls_addr)
        .resolve("mtls.example.com", tls_addr)
        .build()
        .unwrap();

    let open_resp = open_client
        .get(format!("https://open.example.com:{}/hi", tls_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(open_resp.status(), StatusCode::OK);

    // 2. `mtls.example.com` REJECTS handshake without a client cert!
    let mtls_reject = open_client
        .get(format!(
            "https://mtls.example.com:{}/secret",
            tls_addr.port()
        ))
        .send()
        .await;
    assert!(
        mtls_reject.is_err(),
        "expected mTLS handshake failure without client cert"
    );

    // 3. `mtls.example.com` SUCCEEDS with valid client cert and forwards X-Forwarded-Tls-Client-Cert-Info!
    let mut identity_pem = client_cert.pem().into_bytes();
    identity_pem.extend_from_slice(client_key.serialize_pem().as_bytes());
    let identity = reqwest::Identity::from_pem(&identity_pem).unwrap();

    let mtls_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .identity(identity)
        .resolve("mtls.example.com", tls_addr)
        .build()
        .unwrap();

    let mtls_resp = mtls_client
        .get(format!(
            "https://mtls.example.com:{}/secret",
            tls_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(mtls_resp.status(), StatusCode::OK);
    let body: serde_json::Value = mtls_resp.json().await.unwrap();
    let cert_info = body["headers"]["x-forwarded-tls-client-cert-info"]
        .as_str()
        .expect("expected X-Forwarded-Tls-Client-Cert-Info header");
    assert!(
        cert_info.contains("alice-device") && cert_info.contains("client.local"),
        "unexpected cert info: {cert_info}"
    );

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_pangolin_sticky_cookie_and_dashboard_routing() {
    let (b1, _s1) = spawn_echo_backend("backend-1").await;
    let (b2, _s2) = spawn_echo_backend("backend-2").await;
    let (next_addr, _sn) = spawn_echo_backend("next-ui").await;
    let (api_addr, _sa) = spawn_echo_backend("api-svc").await;

    let pangolin_json = serde_json::json!({
        "http": {
            "routers": {
                "sticky-router": {
                    "entryPoints": ["web"],
                    "service": "sticky-svc",
                    "rule": "Host(`sticky.example.com`)"
                },
                "dash-next": {
                    "entryPoints": ["web"],
                    "service": "next-svc",
                    "rule": "Host(`dash.example.com`) && !PathPrefix(`/api/v1`)"
                },
                "dash-api": {
                    "entryPoints": ["web"],
                    "service": "api-svc",
                    "rule": "Host(`dash.example.com`) && PathPrefix(`/api/v1`)"
                }
            },
            "services": {
                "sticky-svc": {
                    "loadBalancer": {
                        "servers": [
                            { "url": format!("http://{b1}") },
                            { "url": format!("http://{b2}") }
                        ],
                        "sticky": { "cookie": { "name": "p_sticky", "httpOnly": true } }
                    }
                },
                "next-svc": {
                    "loadBalancer": { "servers": [{ "url": format!("http://{next_addr}") }] }
                },
                "api-svc": {
                    "loadBalancer": { "servers": [{ "url": format!("http://{api_addr}") }] }
                }
            }
        }
    });

    let (pangolin_addr, _stop_p) = spawn_http_mock(move |_| {
        let body = serde_json::to_vec(&pangolin_json).unwrap();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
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
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconcile");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let state_holder = Arc::clone(&handles.state_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, state_holder, None, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // Dashboard split routing: `/api/v1/*` -> api-svc, `/api/v10` & `/home` -> next-ui
    let r_api: serde_json::Value = client
        .get(format!("http://{gw_addr}/api/v1/auth"))
        .header(HOST, "dash.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_api["tag"], "api-svc");

    let r_v10: serde_json::Value = client
        .get(format!("http://{gw_addr}/api/v10/other"))
        .header(HOST, "dash.example.com")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_v10["tag"], "next-ui");

    // Sticky cookie: first request gets `Set-Cookie: p_sticky=...`, subsequent requests stick!
    let first = client
        .get(format!("http://{gw_addr}/"))
        .header(HOST, "sticky.example.com")
        .send()
        .await
        .unwrap();
    let set_cookie = first
        .headers()
        .get(SET_COOKIE)
        .expect("expected p_sticky Set-Cookie")
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.starts_with("p_sticky=") && set_cookie.contains("HttpOnly"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let first_tag = first.json::<serde_json::Value>().await.unwrap()["tag"]
        .as_str()
        .unwrap()
        .to_string();

    for _ in 0..6 {
        let next: serde_json::Value = client
            .get(format!("http://{gw_addr}/"))
            .header(HOST, "sticky.example.com")
            .header(COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(next["tag"], first_tag, "sticky cookie must pin backend");
    }

    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn test_pangolin_file_vs_http_badger_namespace_isolation_and_no_tls() {
    let (dash_addr, _sd) = spawn_echo_backend("dashboard-ui").await;
    let (app_addr, _sa) = spawn_echo_backend("protected-app").await;

    let tmp_dir = std::env::temp_dir().join(format!("axle_pg_ns_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let dyn_yml = tmp_dir.join("dynamic_config.yml");
    // Mirrors Pangolin's real dynamic_config.yml: `@file` defines `badger` with disableForwardAuth: true
    std::fs::write(
        &dyn_yml,
        format!(
            r#"
http:
  middlewares:
    badger:
      plugin:
        badger:
          disableForwardAuth: true
  routers:
    next-router:
      entryPoints: [web]
      rule: "Host(`dash.example.com`)"
      middlewares: [badger]
      service: next-service
  services:
    next-service:
      loadBalancer:
        servers:
          - url: "http://{dash_addr}"
"#
        ),
    )
    .unwrap();

    // Also place a static cert to verify `--no-tls` (`tls_enabled: false`) NEVER installs a TlsAcceptor
    let server_ck = rcgen::generate_simple_self_signed(vec!["dash.example.com".into()]).unwrap();
    let cert_path = tmp_dir.join("unused.crt");
    let key_path = tmp_dir.join("unused.key");
    std::fs::write(&cert_path, server_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, server_ck.signing_key.serialize_pem()).unwrap();

    let pangolin_json = serde_json::json!({
        "http": {
            "routers": {
                "app-router": {
                    "entryPoints": ["web"],
                    "rule": "Host(`app.example.com`)",
                    "middlewares": ["badger"],
                    "service": "app-svc"
                }
            },
            "services": {
                "app-svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{app_addr}") }]
                    }
                }
            }
        }
    });

    let (pangolin_addr, _sp) = spawn_http_mock(move |req| {
        let cfg_bytes = serde_json::to_vec(&pangolin_json).unwrap();
        async move {
            let path = req.uri().path();
            if path == "/api/v1/traefik-config" {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(cfg_bytes)))
                    .unwrap();
            }
            if path == "/api/v1/badger/verify-session" {
                let resp_json = serde_json::json!({
                    "data": {
                        "valid": false,
                        "redirectUrl": "https://dash.example.com/auth/login"
                    }
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(
                        serde_json::to_vec(&resp_json).unwrap(),
                    )))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: Some(dyn_yml),
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: false,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: false,
            email: String::new(),
            directory_url: String::new(),
            storage_dir: tmp_dir.clone(),
            dns_provider: None,
            static_cert_path: Some(cert_path),
            static_key_path: Some(key_path),
            import_traefik_acme: None,
            ..Default::default()
        },
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconcile");

    // Verify `--no-tls` keeps tls_holder == None!
    assert!(
        handles.tls_holder.load().is_none(),
        "tls_enabled=false must never install a TlsAcceptor"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let state_holder = Arc::clone(&handles.state_holder);
    let tls_holder = Arc::clone(&handles.tls_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ =
            serve_with_listener_and_tls_holder(listener, state_holder, tls_holder, async move {
                let _ = srv_stop.changed().await;
            })
            .await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Dashboard route (`@file` badger with disableForwardAuth: true) succeeds unauthenticated!
    let dash_resp = client
        .get(format!("http://{gw_addr}/login"))
        .header(HOST, "dash.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(dash_resp.status(), StatusCode::OK);
    let dash_body: serde_json::Value = dash_resp.json().await.unwrap();
    assert_eq!(dash_body["tag"], "dashboard-ui");

    // App route (`@http` badger with forward auth enabled) redirects to login!
    let app_resp = client
        .get(format!("http://{gw_addr}/secret"))
        .header(HOST, "app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(app_resp.status(), StatusCode::FOUND);
    assert_eq!(
        app_resp.headers().get(LOCATION).unwrap().to_str().unwrap(),
        "https://dash.example.com/auth/login"
    );

    // Corrupting dynamic_config.yml with invalid YAML must preserve live `@file` dashboard routes!
    std::fs::write(tmp_dir.join("dynamic_config.yml"), "http: [broken: yaml: :").unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;
    let dash_after_corrupt = client
        .get(format!("http://{gw_addr}/login"))
        .header(HOST, "dash.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(
        dash_after_corrupt.status(),
        StatusCode::OK,
        "invalid dynamic_config.yml must preserve live @file state instead of wiping it"
    );

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_pangolin_mtls_sni_fronting_421_spoof_strip_and_fail_closed_isolation() {
    let (backend_addr, _sb) = spawn_echo_backend("sec-backend").await;

    let server_ck = rcgen::generate_simple_self_signed(vec![
        "open.example.com".into(),
        "mtls.example.com".into(),
        "broken-mtls.example.com".into(),
    ])
    .unwrap();
    let tmp_dir = std::env::temp_dir().join(format!("axle_pg_mtls_sec_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let cert_path = tmp_dir.join("server.crt");
    let key_path = tmp_dir.join("server.key");
    std::fs::write(&cert_path, server_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, server_ck.signing_key.serialize_pem()).unwrap();

    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let mut client_params = rcgen::CertificateParams::new(vec!["bob.local".into()]).unwrap();
    client_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "bob-laptop");
    let client_key = rcgen::KeyPair::generate().unwrap();
    let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

    let pangolin_json = serde_json::json!({
        "http": {
            "middlewares": {
                "pass-cert": { "passTLSClientCert": { "pem": false } }
            },
            "routers": {
                "open-router": {
                    "entryPoints": ["websecure"],
                    "service": "svc",
                    "rule": "Host(`open.example.com`)",
                    "tls": {}
                },
                "mtls-router": {
                    "entryPoints": ["websecure"],
                    "middlewares": ["pass-cert"],
                    "service": "svc",
                    "rule": "Host(`mtls.example.com`)",
                    "tls": { "options": "good-mtls" }
                },
                "broken-mtls-router": {
                    "entryPoints": ["websecure"],
                    "service": "svc",
                    "rule": "Host(`broken-mtls.example.com`)",
                    "tls": { "options": "bad-mtls" }
                }
            },
            "services": {
                "svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{backend_addr}") }]
                    }
                }
            }
        },
        "tls": {
            "options": {
                "good-mtls": {
                    "clientAuth": {
                        "caFiles": [ca_pem],
                        "clientAuthType": "RequireAndVerifyClientCert"
                    }
                },
                "bad-mtls": {
                    "clientAuth": {
                        "caFiles": ["-----BEGIN CERTIFICATE-----\nNOT_VALID_PEM\n-----END CERTIFICATE-----"],
                        "clientAuthType": "RequireAndVerifyClientCert"
                    }
                }
            }
        }
    });

    let (pangolin_addr, _sp) = spawn_http_mock(move |_| {
        let body = serde_json::to_vec(&pangolin_json).unwrap();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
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
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("mtls sec reconcile");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();
    let state_holder = Arc::clone(&handles.state_holder);
    let tls_holder = Arc::clone(&handles.tls_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ =
            serve_with_listener_and_tls_holder(listener, state_holder, tls_holder, async move {
                let _ = srv_stop.changed().await;
            })
            .await;
    });

    let open_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("open.example.com", tls_addr)
        .resolve("broken-mtls.example.com", tls_addr)
        .build()
        .unwrap();

    // 1. Domain fronting: TLS SNI = open.example.com, HTTP Host = mtls.example.com -> 421 Misdirected Request!
    let fronted = open_client
        .get(format!(
            "https://open.example.com:{}/secret",
            tls_addr.port()
        ))
        .header(HOST, "mtls.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(
        fronted.status(),
        StatusCode::MISDIRECTED_REQUEST,
        "SNI/Host mismatch against mTLS host must return 421"
    );

    // 1b. Domain fronting on an active HTTPS ACME HTTP-01 challenge path for an mTLS host
    // MUST still be rejected with 421 Misdirected Request (never bypass mTLS enforcement)!
    let acme_token = "MtlsGuardToken0123456789abcdefgh";
    handles.challenge_store.insert_for_domain(
        "mtls.example.com",
        acme_token.into(),
        format!("{acme_token}.thumbprint"),
    );
    let fronted_acme = open_client
        .get(format!(
            "https://open.example.com:{}/.well-known/acme-challenge/{acme_token}",
            tls_addr.port()
        ))
        .header(HOST, "mtls.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(
        fronted_acme.status(),
        StatusCode::MISDIRECTED_REQUEST,
        "SNI/Host mismatch against mTLS host on /.well-known/acme-challenge/* must return 421"
    );

    // 2. Spoofed X-Forwarded-Tls-Client-Cert(-Info) headers on open host are stripped before upstream!
    let spoof_resp = open_client
        .get(format!(
            "https://open.example.com:{}/check",
            tls_addr.port()
        ))
        .header("X-Forwarded-Tls-Client-Cert-Info", "Subject=\"CN=admin\"")
        .header("X-Forwarded-Tls-Client-Cert", "MIIFakeCert")
        .send()
        .await
        .unwrap();
    assert_eq!(spoof_resp.status(), StatusCode::OK);
    let spoof_body: serde_json::Value = spoof_resp.json().await.unwrap();
    assert!(
        spoof_body["headers"]
            .get("x-forwarded-tls-client-cert-info")
            .is_none(),
        "spoofed X-Forwarded-Tls-Client-Cert-Info must be stripped"
    );
    assert!(
        spoof_body["headers"]
            .get("x-forwarded-tls-client-cert")
            .is_none(),
        "spoofed X-Forwarded-Tls-Client-Cert must be stripped"
    );

    // 3. Broken CA mTLS host fails closed (TLS handshake rejected) WITHOUT breaking healthy mTLS host!
    let broken_res = open_client
        .get(format!(
            "https://broken-mtls.example.com:{}/secret",
            tls_addr.port()
        ))
        .send()
        .await;
    assert!(
        broken_res.is_err(),
        "broken mTLS CA host must fail closed on handshake"
    );

    // 4. Healthy `mtls.example.com` still works with valid client cert and formats decimal SN!
    let mut identity_pem = client_cert.pem().into_bytes();
    identity_pem.extend_from_slice(client_key.serialize_pem().as_bytes());
    let identity = reqwest::Identity::from_pem(&identity_pem).unwrap();
    let mtls_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .identity(identity)
        .resolve("mtls.example.com", tls_addr)
        .build()
        .unwrap();
    let ok_resp = mtls_client
        .get(format!(
            "https://mtls.example.com:{}/secret",
            tls_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_body: serde_json::Value = ok_resp.json().await.unwrap();
    let cert_info = ok_body["headers"]["x-forwarded-tls-client-cert-info"]
        .as_str()
        .unwrap();
    assert!(cert_info.contains("bob-laptop"), "got {cert_info}");
    // Verify SN is percent-encoded decimal digits (not hex letters a-f)
    let sn_start = cert_info
        .find("SN%3D%22")
        .expect("expected SN%3D%22 in cert_info")
        + 8;
    let sn_end = cert_info[sn_start..].find("%22").unwrap() + sn_start;
    let sn = &cert_info[sn_start..sn_end];
    assert!(
        !sn.is_empty() && sn.bytes().all(|b| b.is_ascii_digit()),
        "expected decimal SN, got {sn}"
    );

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_pangolin_weighted_sticky_cookie_and_ordered_path_ops() {
    let (b1, _s1) = spawn_echo_backend("w-backend-1").await;
    let (b2, _s2) = spawn_echo_backend("w-backend-2").await;

    let pangolin_json = serde_json::json!({
        "http": {
            "middlewares": {
                "m-strip": { "stripPrefix": { "prefixes": ["/legacy"] } },
                "m-add": { "addPrefix": { "prefix": "/v2" } },
                "m-regex": {
                    "replacePathRegex": { "regex": "^/v2/items/([0-9]+)", "replacement": "/v2/objects/$1" }
                }
            },
            "routers": {
                "ops-router": {
                    "entryPoints": ["web"],
                    "middlewares": ["m-strip", "m-add", "m-regex"],
                    "service": "weighted-sticky-svc",
                    "rule": "Host(`ops.example.com`)"
                }
            },
            "services": {
                "weighted-sticky-svc": {
                    "loadBalancer": {
                        "servers": [
                            { "url": format!("http://{b1}"), "weight": 3 },
                            { "url": format!("http://{b2}"), "weight": 1 }
                        ],
                        "sticky": { "cookie": { "name": "p_sticky", "httpOnly": true } }
                    }
                }
            }
        }
    });

    let (pangolin_addr, _sp) = spawn_http_mock(move |_| {
        let body = serde_json::to_vec(&pangolin_json).unwrap();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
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
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconcile");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let state_holder = Arc::clone(&handles.state_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, state_holder, None, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::new();
    let first = client
        .get(format!("http://{gw_addr}/legacy/items/42"))
        .header(HOST, "ops.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let set_cookie = first
        .headers()
        .get(SET_COOKIE)
        .expect("expected p_sticky Set-Cookie")
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let first_body: serde_json::Value = first.json().await.unwrap();
    assert_eq!(first_body["path"], "/v2/objects/42");
    let pinned_tag = first_body["tag"].as_str().unwrap().to_string();

    for _ in 0..8 {
        let next = client
            .get(format!("http://{gw_addr}/legacy/items/99"))
            .header(HOST, "ops.example.com")
            .header(COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        // Already pinned -> should not emit redundant Set-Cookie
        assert!(
            next.headers().get(SET_COOKIE).is_none(),
            "pinned request should not emit redundant Set-Cookie"
        );
        let body: serde_json::Value = next.json().await.unwrap();
        assert_eq!(body["path"], "/v2/objects/99");
        assert_eq!(
            body["tag"], pinned_tag,
            "weighted sticky cookie must consistently pin host"
        );
    }

    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn test_pangolin_security_regressions_utf8_cert_traversal_fail_closed_and_ca_rotation() {
    // 1. UTF-8 multi-byte RDN in client cert (`O=Über GmbH`, `L=東京`) must NEVER panic or drop identity
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem_1 = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let mut utf8_client_params =
        rcgen::CertificateParams::new(vec!["utf8.client.local".into()]).unwrap();
    utf8_client_params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Über GmbH");
    utf8_client_params
        .distinguished_name
        .push(rcgen::DnType::LocalityName, "東京");
    utf8_client_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "alice-utf8");
    let utf8_client_key = rcgen::KeyPair::generate().unwrap();
    let utf8_client_cert = utf8_client_params
        .signed_by(&utf8_client_key, &ca_issuer)
        .unwrap();

    let parsed = axle::middleware::auth::ClientCertIdentity::from_der(utf8_client_cert.der())
        .expect("UTF-8 client cert must parse cleanly without panic or None");
    assert!(parsed.subject.contains("Über GmbH"));
    assert!(parsed.subject.contains("東京"));
    assert!(parsed.traefik_cert_info.is_some());

    // 2. SimpleRegex unanchored 8 KiB non-matching input, nested empty repeat cap, & RE2 replace_all parity
    let unanchored = axle::pangolin::regex::SimpleRegex::new("a+b+c+d+e+f+g+needle").unwrap();
    let big_haystack = "z".repeat(8192);
    let t0 = std::time::Instant::now();
    assert!(!unanchored.is_match_within(&big_haystack, &axle::regex_engine::RegexBudget::default()));
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "unanchored regex on 8 KiB input took too long: {:?}",
        t0.elapsed()
    );
    assert!(
        axle::pangolin::regex::SimpleRegex::new("((((){1000}){1000}){1000})").is_err(),
        "nested empty repeats must fail compile step cap"
    );
    let star_a = axle::pangolin::regex::RegexReplacer::new("a*", "X").unwrap();
    assert_eq!(
        star_a
            .replace_all("ab", &axle::regex_engine::RegexBudget::default())
            .unwrap()
            .as_deref(),
        Some("XbX")
    );

    // 3. Live HTTP server security & forwarding tests
    let (backend_addr, _sb) = spawn_echo_backend("reg-backend").await;
    let pangolin_json = serde_json::json!({
        "http": {
            "middlewares": {
                "bad-badger": {
                    "plugin": {
                        "badger": {
                            "trustip": ["not-a-valid-cidr"]
                        }
                    }
                },
                "xff-badger": {
                    "plugin": {
                        "badger": {
                            "disableForwardAuth": true,
                            "disableDefaultCFIPs": true,
                            "trustip": ["127.0.0.1/32", "10.0.0.0/8"],
                            "customIPHeader": "X-Forwarded-For"
                        }
                    }
                }
            },
            "routers": {
                "broken-badger-router": {
                    "entryPoints": ["web"],
                    "middlewares": ["bad-badger"],
                    "service": "svc",
                    "rule": "Host(`broken-badger.example.com`)"
                },
                "xff-router": {
                    "entryPoints": ["web"],
                    "middlewares": ["xff-badger"],
                    "service": "svc",
                    "rule": "Host(`xff.example.com`)"
                },
                "admin-router": {
                    "entryPoints": ["web"],
                    "middlewares": ["bad-badger"],
                    "service": "svc",
                    "rule": "Host(`trav.example.com`) && PathPrefix(`/admin`)",
                    "priority": 200
                },
                "public-fallback": {
                    "entryPoints": ["web"],
                    "service": "svc",
                    "rule": "Host(`trav.example.com`)",
                    "priority": 100
                }
            },
            "services": {
                "svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{backend_addr}") }]
                    }
                }
            }
        }
    });

    let (pangolin_addr, _sp) = spawn_http_mock(move |_| {
        let body = serde_json::to_vec(&pangolin_json).unwrap();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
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
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconcile");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let state_holder = Arc::clone(&handles.state_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, state_holder, None, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // Malformed Badger middleware MUST fail closed with 500 (never expose upstream!)
    let bad_resp = client
        .get(format!("http://{gw_addr}/secret"))
        .header(HOST, "broken-badger.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Raw path traversal (`/public/../admin` & `//admin`) rejected with 400 BEFORE routing!
    let mut raw_stream = TcpStream::connect(gw_addr).await.unwrap();
    raw_stream
        .write_all(
            b"GET /public/../admin HTTP/1.1\r\nHost: trav.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut raw_resp = String::new();
    raw_stream.read_to_string(&mut raw_resp).await.unwrap();
    assert!(
        raw_resp.starts_with("HTTP/1.1 400"),
        "expected 400 Bad Request for traversal path, got: {raw_resp}"
    );

    // Right-to-left XFF skipping trusted proxy + trusted X-Forwarded-Proto propagated upstream!
    let xff_resp = client
        .get(format!("http://{gw_addr}/ip"))
        .header(HOST, "xff.example.com")
        .header("X-Forwarded-For", "1.1.1.1, 203.0.113.42, 10.1.2.3")
        .header("X-Forwarded-Proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(xff_resp.status(), StatusCode::OK);
    let xff_body: serde_json::Value = xff_resp.json().await.unwrap();
    assert_eq!(
        xff_body["headers"]["x-real-ip"], "203.0.113.42",
        "must pick rightmost untrusted IP, ignoring spoofed leftmost 1.1.1.1 and trusted 10.1.2.3"
    );
    assert_eq!(
        xff_body["headers"]["x-forwarded-proto"], "https",
        "trusted-proxy X-Forwarded-Proto must propagate upstream"
    );

    let _ = stop_tx.send(true);

    // 4. Live per-host mTLS CA rotation invalidates persistent keep-alive TLS connection with 421!
    let tmp_dir = std::env::temp_dir().join(format!("axle_pg_rot_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let server_ck = rcgen::generate_simple_self_signed(vec!["rot.example.com".into()]).unwrap();
    let cert_path = tmp_dir.join("server.crt");
    let key_path = tmp_dir.join("server.key");
    std::fs::write(&cert_path, server_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, server_ck.signing_key.serialize_pem()).unwrap();

    // Second CA (CA_NEW) for rotation
    let mut ca2_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca2_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca2_key = rcgen::KeyPair::generate().unwrap();
    let ca2_pem = ca2_params.self_signed(&ca2_key).unwrap().pem();

    let rot_cfg = Arc::new(RwLock::new(serde_json::json!({
        "http": {
            "routers": {
                "rot-router": {
                    "entryPoints": ["websecure"],
                    "service": "svc",
                    "rule": "Host(`rot.example.com`)",
                    "tls": { "options": "rot-mtls" }
                }
            },
            "services": {
                "svc": { "loadBalancer": { "servers": [{ "url": format!("http://{backend_addr}") }] } }
            }
        },
        "tls": {
            "options": {
                "rot-mtls": {
                    "clientAuth": {
                        "caFiles": [ca_pem_1],
                        "clientAuthType": "RequireAndVerifyClientCert"
                    }
                }
            }
        }
    })));
    let rot_cfg_srv = Arc::clone(&rot_cfg);
    let (rot_p_addr, _srp) = spawn_http_mock(move |_| {
        let body = serde_json::to_vec(&*rot_cfg_srv.read()).unwrap();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let (rot_stop_tx, rot_stop_rx) = watch::channel(false);
    let rot_ctrl = PangolinControllerConfig {
        endpoint: format!("http://{rot_p_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{rot_p_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: None,
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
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
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };
    let rot_handles = spawn_pangolin_reconciler(rot_ctrl, rot_stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), rot_handles.reconciled.notified())
        .await
        .expect("rot initial reconcile");

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let r_state = Arc::clone(&rot_handles.state_holder);
    let r_tls = Arc::clone(&rot_handles.tls_holder);
    let mut r_stop = rot_stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener_and_tls_holder(tls_listener, r_state, r_tls, async move {
            let _ = r_stop.changed().await;
        })
        .await;
    });

    let mut id_pem = utf8_client_cert.pem().into_bytes();
    id_pem.extend_from_slice(utf8_client_key.serialize_pem().as_bytes());
    let identity = reqwest::Identity::from_pem(&id_pem).unwrap();
    let keepalive_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .identity(identity)
        .pool_max_idle_per_host(1)
        .resolve("rot.example.com", tls_addr)
        .build()
        .unwrap();

    // First request on keep-alive connection succeeds with CA1 + UTF-8 client cert!
    let r1 = keepalive_client
        .get(format!("https://rot.example.com:{}/one", tls_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let _ = r1.bytes().await.unwrap();

    // Rotate mTLS CA live from CA1 -> CA2!
    {
        let mut w = rot_cfg.write();
        w["tls"]["options"]["rot-mtls"]["clientAuth"]["caFiles"] = serde_json::json!([ca2_pem]);
    }
    tokio::time::timeout(Duration::from_secs(5), rot_handles.reconciled.notified())
        .await
        .expect("rot CA2 reconcile");

    // Second request over the SAME keep-alive TLS connection MUST be rejected with 421 Misdirected Request!
    let r2 = keepalive_client
        .get(format!("https://rot.example.com:{}/two", tls_addr.port()))
        .send()
        .await;
    match r2 {
        Ok(resp) => assert_eq!(
            resp.status(),
            StatusCode::MISDIRECTED_REQUEST,
            "stale keep-alive connection after CA rotation must return 421"
        ),
        Err(_) => {
            // Re-handshake with CA1 cert against CA2 also validly fails closed!
        }
    }

    let _ = rot_stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
