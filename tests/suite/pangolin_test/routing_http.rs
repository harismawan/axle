use super::*;
use axle::regex_engine::RegexBudget;

#[tokio::test]
async fn test_pangolin_crowdsec_lapi_appsec_access_log_security_headers_and_encoded_slash() {
    use std::sync::atomic::{AtomicU8, Ordering};

    let tmp_dir = std::env::temp_dir().join(format!(
        "axle-pangolin-crowdsec-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Generate static TLS cert for secure.example.com
    let ck = rcgen::generate_simple_self_signed(vec!["secure.example.com".to_string()]).unwrap();
    let cert_path = tmp_dir.join("server.crt");
    let key_path = tmp_dir.join("server.key");
    std::fs::write(&cert_path, ck.cert.pem()).unwrap();
    std::fs::write(&key_path, ck.signing_key.serialize_pem()).unwrap();

    let bouncer_key = "test-crowdsec-bouncer-secret-key-99";
    let key_file_path = tmp_dir.join("crowdsec_bouncer.key");
    std::fs::write(&key_file_path, format!("{bouncer_key}\n")).unwrap();
    let access_log_path = tmp_dir.join("access.log");

    // 1. Mock upstream backend returning Server & X-Powered-By (to verify stripping) + echoing path & body
    let (up_addr, _up_stop) = spawn_http_mock(|req| async move {
        let method = req.method().to_string();
        let path_q = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_default();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::json!({
            "method": method,
            "path": path_q,
            "body": String::from_utf8_lossy(&body),
        });
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .header("server", "Apache/2.4.99")
            .header("x-powered-by", "PHP/8.3")
            .body(Full::new(Bytes::from(json.to_string())))
            .unwrap()
    })
    .await;

    // 2. Mock CrowdSec LAPI server: mode 0 = allow, 1 = ban, 2 = 500 error
    let lapi_mode = Arc::new(AtomicU8::new(0));
    let lapi_mode_srv = Arc::clone(&lapi_mode);
    let (lapi_addr, _lapi_stop) = spawn_http_mock(move |req| {
        let mode = Arc::clone(&lapi_mode_srv);
        async move {
            let api_key = req
                .headers()
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if api_key != bouncer_key {
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(Full::new(Bytes::from_static(b"invalid api key")))
                    .unwrap();
            }
            match mode.load(Ordering::Relaxed) {
                0 => Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from_static(b"null")))
                    .unwrap(),
                1 => Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"[{"id":42,"type":"ban","value":"127.0.0.1","duration":"4h"}]"#,
                    )))
                    .unwrap(),
                _ => Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"lapi down")))
                    .unwrap(),
            }
        }
    })
    .await;

    // 3. Mock CrowdSec AppSec WAF server: mode 0 = active WAF, 1 = 500 error (tests fail-open!)
    let appsec_mode = Arc::new(AtomicU8::new(0));
    let appsec_mode_srv = Arc::clone(&appsec_mode);
    let last_appsec_ip = Arc::new(parking_lot::Mutex::new(String::new()));
    let last_appsec_ip_srv = Arc::clone(&last_appsec_ip);
    let (appsec_addr, _appsec_stop) = spawn_http_mock(move |req| {
        let mode = Arc::clone(&appsec_mode_srv);
        let ip_capture = Arc::clone(&last_appsec_ip_srv);
        async move {
            let key = req
                .headers()
                .get("x-crowdsec-appsec-api-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert_eq!(key, bouncer_key, "AppSec must receive bouncer API key");

            let ip = req
                .headers()
                .get("x-crowdsec-appsec-ip")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            *ip_capture.lock() = ip;

            let uri = req
                .headers()
                .get("x-crowdsec-appsec-uri")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let host = req
                .headers()
                .get("x-crowdsec-appsec-host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            assert!(!uri.is_empty(), "AppSec must receive X-Crowdsec-Appsec-Uri");
            assert!(
                host.contains("secure.example.com"),
                "AppSec must receive X-Crowdsec-Appsec-Host, got {host}"
            );

            let body = req.into_body().collect().await.unwrap().to_bytes();
            let body_str = String::from_utf8_lossy(&body);

            if mode.load(Ordering::Relaxed) == 1 {
                return Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"appsec error")))
                    .unwrap();
            }
            if body_str.contains("DROP TABLE") || uri.contains("sqli=1") {
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(Full::new(Bytes::from_static(b"waf blocked")))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    // 4. Write Traefik dynamic_config.yml matching dmz production structure (crowdsec + security-headers)
    let dyn_cfg_path = tmp_dir.join("dynamic_config.yml");
    let dyn_yaml = format!(
        r#"
http:
  middlewares:
    crowdsec:
      plugin:
        crowdsec:
          enabled: true
          crowdsecMode: live
          defaultDecisionSeconds: 1
          httpTimeoutSeconds: 3
          updateMaxFailure: 0
          crowdsecLapiScheme: http
          crowdsecLapiHost: "{lapi_addr}"
          crowdsecLapiKeyFile: "{}"
          crowdsecAppsecEnabled: true
          crowdsecAppsecHost: "{appsec_addr}"
          crowdsecAppsecFailureBlock: false
          crowdsecAppsecUnreachableBlock: false
          crowdsecAppsecBodyLimit: 1048576
          crowdsecAppsecUnreadableBodyBlock: false
          forwardedHeadersTrustedIPs: []
    security-headers:
      headers:
        customResponseHeaders:
          Server: ""
          X-Powered-By: ""
        contentTypeNosniff: true
        customFrameOptionsValue: "SAMEORIGIN"
        referrerPolicy: "strict-origin-when-cross-origin"
        stsSeconds: 31536000
"#,
        key_file_path.display()
    );
    std::fs::write(&dyn_cfg_path, dyn_yaml).unwrap();

    // 5. Mock Pangolin HTTP provider returning router using `security-headers@file` (NOT listing crowdsec directly —
    //    crowdsec@file is injected globally via `websecure_middlewares`!)
    let pangolin_json = serde_json::json!({
        "http": {
            "routers": {
                "secure-app": {
                    "rule": "Host(`secure.example.com`)",
                    "service": "secure-svc",
                    "entryPoints": ["websecure"],
                    "middlewares": ["security-headers@file"],
                    "tls": {}
                }
            },
            "services": {
                "secure-svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{up_addr}") }]
                    }
                }
            }
        }
    })
    .to_string();

    let (p_addr, _p_stop) = spawn_http_mock(move |_req| {
        let body = pangolin_json.clone();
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
        endpoint: format!("http://{p_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{p_addr}/api/v1"),
        dynamic_config_path: Some(dyn_cfg_path),
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: vec!["crowdsec@file".into()],
        allow_encoded_slash: true,
        access_log_file: Some(access_log_path.clone()),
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
        .expect("reconciled");

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let st = Arc::clone(&handles.state_holder);
    let th = Arc::clone(&handles.tls_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener_and_tls_holder(tls_listener, st, th, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("secure.example.com", tls_addr)
        .build()
        .unwrap();

    // A. Encoded slash `%2F` allowed + shorthand security-headers applied + Server/X-Powered-By stripped
    let r_ok = client
        .get(format!(
            "https://secure.example.com:{}/items/foo%2Fbar",
            tls_addr.port()
        ))
        .header("user-agent", "AxleTestAgent/1.0")
        .header("x-crowdsec-appsec-ip", "8.8.8.8") // spoof attempt MUST be stripped!
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    assert_eq!(
        r_ok.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        r_ok.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("SAMEORIGIN")
    );
    assert_eq!(
        r_ok.headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("strict-origin-when-cross-origin")
    );
    assert_eq!(
        r_ok.headers()
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok()),
        Some("max-age=31536000")
    );
    assert!(r_ok.headers().get("server").is_none());
    assert!(r_ok.headers().get("x-powered-by").is_none());
    let body_json: serde_json::Value = r_ok.json().await.unwrap();
    assert_eq!(body_json["path"], "/items/foo%2Fbar");
    assert_eq!(
        *last_appsec_ip.lock(),
        "127.0.0.1",
        "spoofed X-Crowdsec-Appsec-Ip must be replaced with real peer IP"
    );

    // B. Traversal via `%2e%2e%2F`, `..%2F`, and matrix-param `..;x` MUST STILL be rejected (400)
    //    even with allow_encoded_slash (plus direct validator check for literal `..`/`%2e%2e` which
    //    reqwest's WHATWG URL parser normalizes client-side before sending).
    assert!(
        axle::config::compiled::validate_request_path_with_options("/items/../etc", true).is_err()
    );
    assert!(
        axle::config::compiled::validate_request_path_with_options("/items/%2e%2e/etc", true)
            .is_err()
    );
    assert!(
        axle::config::compiled::validate_request_path_with_options("/items/foo%2Fbar", true)
            .is_ok()
    );
    assert!(
        axle::config::compiled::validate_request_path_with_options("/items/foo%2Fbar", false)
            .is_err()
    );
    for bad_path in [
        "/items/%2e%2e%2Fadmin",
        "/items/..%2Fsecret",
        "/items/..;x/etc",
    ] {
        let r_bad = client
            .get(format!(
                "https://secure.example.com:{}{bad_path}",
                tls_addr.port()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_bad.status(),
            StatusCode::BAD_REQUEST,
            "traversal path {bad_path} must still be rejected with 400"
        );
    }

    // C. Normal POST body passes AppSec AND arrives completely intact at upstream
    let payload = r#"{"msg":"hello world"}"#;
    let r_post = client
        .post(format!(
            "https://secure.example.com:{}/api/submit",
            tls_addr.port()
        ))
        .header("content-type", "application/json")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r_post.status(), StatusCode::OK);
    let post_json: serde_json::Value = r_post.json().await.unwrap();
    assert_eq!(post_json["body"], payload);

    // D. AppSec WAF blocks malicious POST body with 403
    let r_waf = client
        .post(format!(
            "https://secure.example.com:{}/api/submit",
            tls_addr.port()
        ))
        .body("q=1; DROP TABLE users;--")
        .send()
        .await
        .unwrap();
    assert_eq!(r_waf.status(), StatusCode::FORBIDDEN);

    // E. AppSec 500 error -> fail-open (crowdsecAppsecFailureBlock: false) -> 200 OK
    appsec_mode.store(1, Ordering::Relaxed);
    let r_failopen = client
        .get(format!(
            "https://secure.example.com:{}/after-appsec-500",
            tls_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_failopen.status(), StatusCode::OK);
    appsec_mode.store(0, Ordering::Relaxed);

    // F. Wait for 1s LAPI cache TTL to expire, then test LAPI Ban -> 403
    tokio::time::sleep(Duration::from_millis(1100)).await;
    lapi_mode.store(1, Ordering::Relaxed);
    let r_ban = client
        .get(format!(
            "https://secure.example.com:{}/banned",
            tls_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ban.status(), StatusCode::FORBIDDEN);

    // G. Wait for 1s LAPI cache TTL to expire, then test LAPI 500 -> fail-closed (updateMaxFailure: 0) -> 403
    tokio::time::sleep(Duration::from_millis(1100)).await;
    lapi_mode.store(2, Ordering::Relaxed);
    let r_lapi_down = client
        .get(format!(
            "https://secure.example.com:{}/lapi-down",
            tls_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_lapi_down.status(), StatusCode::FORBIDDEN);

    // H. Verify Traefik-format JSON Lines access log file was written and has expected CrowdSec fields
    tokio::time::sleep(Duration::from_millis(100)).await;
    let log_text = std::fs::read_to_string(&access_log_path).expect("access log readable");
    let lines: Vec<&str> = log_text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.len() >= 5,
        "expected >= 5 Traefik JSON access log lines, got {}",
        lines.len()
    );
    let first: serde_json::Value = serde_json::from_str(lines[0]).expect("valid JSON log line");
    assert_eq!(first["ClientHost"], "127.0.0.1");
    assert_eq!(first["DownstreamStatus"], 200);
    assert_eq!(first["RequestHost"], "secure.example.com");
    assert_eq!(first["RequestMethod"], "GET");
    assert_eq!(first["RequestPath"], "/items/foo%2Fbar");
    assert_eq!(first["RequestScheme"], "https");
    assert_eq!(first["RouterName"], "secure-app@http");
    assert_eq!(first["entryPointName"], "websecure");
    assert_eq!(first["request_User-Agent"], "AxleTestAgent/1.0");
    assert!(first["StartUTC"].as_str().unwrap().ends_with('Z'));
    assert!(first["StartUTC"].as_str().unwrap().contains('.'));
    assert!(first["Duration"].as_u64().is_some());
    assert!(first["OriginDuration"].as_u64().is_some());
    assert!(first["Overhead"].as_u64().is_some());
    assert!(first["DownstreamContentSize"].as_u64().is_some());
    assert!(first["RequestContentSize"].as_u64().is_some());
    assert_eq!(first["RetryAttempts"], 0);

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_crowdsec_chunked_body_mode_none_multiple_and_prefix_streaming() {
    use http_body_util::BodyExt;
    use hyper::service::service_fn;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Echo upstream returning full received request body length + content
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = up_listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|req: Request<Incoming>| async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(body))
                                .unwrap();
                            Ok::<_, std::convert::Infallible>(resp)
                        }),
                    )
                    .await;
            });
        }
    });

    // Mock LAPI counting every request so we can prove `crowdsecMode: none` queries LAPI every time
    let lapi_hits = Arc::new(AtomicUsize::new(0));
    let lapi_ban = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let lapi_hits_srv = Arc::clone(&lapi_hits);
    let lapi_ban_srv = Arc::clone(&lapi_ban);
    let lapi_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lapi_addr = lapi_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = lapi_listener.accept().await {
            let hits = Arc::clone(&lapi_hits_srv);
            let ban = Arc::clone(&lapi_ban_srv);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |_req: Request<Incoming>| {
                            let hits = Arc::clone(&hits);
                            let ban = Arc::clone(&ban);
                            async move {
                                hits.fetch_add(1, Ordering::Relaxed);
                                let payload = if ban.load(Ordering::Relaxed) {
                                    r#"[{"id":1,"type":"ban"}]"#
                                } else {
                                    "null"
                                };
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(payload.as_bytes())))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    // Mock AppSec inspecting request body (blocks when body contains "DROP TABLE")
    let appsec_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let appsec_addr = appsec_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = appsec_listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|req: Request<Incoming>| async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let text = String::from_utf8_lossy(&body);
                            let status = if text.contains("DROP TABLE") {
                                StatusCode::FORBIDDEN
                            } else {
                                StatusCode::OK
                            };
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        }),
                    )
                    .await;
            });
        }
    });

    let file_yaml = format!(
        r#"
http:
  middlewares:
    cs-ep:
      plugin:
        crowdsec:
          enabled: true
          crowdsecMode: none
          crowdsecLapiHost: "{lapi_addr}"
          crowdsecLapiKey: "key-1"
          crowdsecAppsecEnabled: true
          crowdsecAppsecHost: "{appsec_addr}"
          crowdsecAppsecBodyLimit: 64
          crowdsecAppsecUnreadableBodyBlock: false
    cs-router-lapi-only:
      plugin:
        crowdsec:
          enabled: true
          crowdsecMode: none
          crowdsecLapiHost: "{lapi_addr}"
          crowdsecLapiKey: "key-1"
          crowdsecAppsecEnabled: false
    cs-alone:
      plugin:
        crowdsec:
          enabled: true
          crowdsecMode: alone
          crowdsecLapiKey: "key-1"
"#
    );
    let http_json = serde_json::json!({
        "http": {
            "routers": {
                "app": {
                    "rule": "Host(`chunked.example.com`)",
                    "service": "app-svc",
                    "entryPoints": ["web"],
                    "middlewares": ["cs-router-lapi-only@file"]
                },
                "alone-app": {
                    "rule": "Host(`alone.example.com`)",
                    "service": "app-svc",
                    "entryPoints": ["web"],
                    "middlewares": ["cs-alone@file"]
                }
            },
            "services": {
                "app-svc": {
                    "loadBalancer": {
                        "servers": [{"url": format!("http://{up_addr}")}]
                    }
                }
            }
        }
    });

    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&file_yaml).unwrap();
    let http_cfg: TraefikDynamicConfig = serde_json::from_value(http_json).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig {
            timeout: Duration::from_secs(5),
            ..Default::default()
        },
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec!["cs-ep@file".into()],
        websecure_middlewares: vec![],
        api_base_url: "http://127.0.0.1:1".into(),
        insecure_skip_verify: false,
        trust_ips: vec![],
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
    let state_holder = Arc::new(ArcSwap::from_pointee(state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, state_holder, None, async move {
            let _ = stop_rx.changed().await;
        })
        .await;
    });

    // Helper: send raw HTTP/1.1 Transfer-Encoding: chunked POST (NO Content-Length header!)
    async fn send_chunked_post(addr: SocketAddr, host: &str, body: &[u8]) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST /submit HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(body).await.unwrap();
        s.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        let status = text
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let body_part = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        (status, body_part.to_string())
    }

    // 1. Chunked POST without Content-Length with SQLi MUST be blocked (403) by entrypoint AppSec
    //    even though router also attached `cs-router-lapi-only@file` (M9: both CrowdSecs run).
    let (st_sqli, _) =
        send_chunked_post(addr, "chunked.example.com", b"q=1; DROP TABLE users;--").await;
    assert_eq!(
        st_sqli, 403,
        "chunked SQLi body without Content-Length must be blocked"
    );

    // 2. Chunked body larger than crowdsecAppsecBodyLimit (64 B) with benign prefix MUST
    //    pass AppSec AND forward ALL 200 bytes intact via PrefixedStream!
    let big_body = format!("prefix-ok-{}", "A".repeat(190));
    assert_eq!(big_body.len(), 200);
    let (st_big, echoed) =
        send_chunked_post(addr, "chunked.example.com", big_body.as_bytes()).await;
    assert_eq!(st_big, 200);
    assert!(
        echoed.contains(&big_body),
        "upstream must receive full 200-byte chunked body intact, got len={}",
        echoed.len()
    );

    // 2b. Fixed Content-Length POST larger than crowdsecAppsecBodyLimit (64 B) MUST
    //     NOT panic in `LimitedStreamBody::size_hint()` and must forward all 200 bytes intact!
    let cl_client = reqwest::Client::new();
    let cl_resp = cl_client
        .post(format!("http://{addr}/submit"))
        .header("host", "chunked.example.com")
        .header("content-length", big_body.len())
        .body(big_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(cl_resp.status(), StatusCode::OK);
    assert_eq!(cl_resp.text().await.unwrap(), big_body);

    // 3. H2: `crowdsecMode: none` queries LAPI on every request (no caching) and bans immediately
    let hits_before = lapi_hits.load(Ordering::Relaxed);
    assert!(
        hits_before >= 2,
        "expected LAPI queries in mode=none, got {hits_before}"
    );
    lapi_ban.store(true, Ordering::Relaxed);
    let (st_banned, _) = send_chunked_post(addr, "chunked.example.com", b"clean").await;
    assert_eq!(
        st_banned, 403,
        "crowdsecMode: none must enforce LAPI ban immediately without stale cache"
    );

    // 4. H2: `crowdsecMode: alone` fails closed with 500
    let (st_alone, _) = send_chunked_post(addr, "alone.example.com", b"clean").await;
    assert_eq!(
        st_alone, 500,
        "crowdsecMode: alone must fail closed with 500"
    );

    let _ = stop_tx.send(true);
}

#[test]
fn test_encoded_slash_routing_entrypoint_fail_closed_and_hsts_shorthand() {
    use axle::config::compiled::validate_request_path_with_options;
    use axle::pangolin::rule::TraefikRule;

    // L1: Encoded empty segments & double-encoded traversal MUST be rejected even with flag on
    for bad in [
        "/%2F",
        "/%2fadmin",
        "/a%2F%2Fb",
        "/a%2F/b",
        "/api/%252e%252e%252fsecret",
        "/api/%255cadmin",
    ] {
        assert!(
            validate_request_path_with_options(bad, true).is_err(),
            "path {bad} must be rejected"
        );
    }
    assert!(validate_request_path_with_options("/items/foo%2Fbar", true).is_ok());

    // H5: Traefik rule matches `%2F`-decoded path so `/app%2Fprivate/secret` matches `/app/private`
    let public_rule = TraefikRule::parse("Host(`ex.com`) && PathPrefix(`/app`)").unwrap();
    let private_rule = TraefikRule::parse("Host(`ex.com`) && PathPrefix(`/app/private`)").unwrap();
    let hdrs = http::HeaderMap::new();
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let is_match = private_rule.try_matches(
        Some("ex.com"),
        &http::Method::GET,
        "/app%2Fprivate/secret",
        &hdrs,
        None,
        ip,
    );
    assert_eq!(is_match, Ok(true));
    assert!(private_rule.default_priority() > public_rule.default_priority());

    // H6 & L8:
    // - Router with empty entryPoints & no tls still receives websecure_middlewares
    // - Unresolved CLI-injected middleware fails closed with 500
    // - Unknown plugin key fails closed with 500 when injected
    // - HSTS shorthand omitted on plain HTTP unless forceSTSHeader: true
    let file_yaml = r#"
http:
  middlewares:
    unknown-plugin:
      plugin:
        bouncer:
          enabled: true
    sec-hdrs:
      headers:
        stsSeconds: 31536000
        contentSecurityPolicy: "default-src 'self'\r\nX-Injected: bad"
        contentTypeNosniff: true
    sec-hdrs-force:
      headers:
        stsSeconds: 31536000
        forceSTSHeader: true
"#;
    let http_json = serde_json::json!({
        "http": {
            "routers": {
                "no-ep": {
                    "rule": "Host(`noep.example.com`)",
                    "service": "svc"
                },
                "plain-http": {
                    "rule": "Host(`plain.example.com`)",
                    "entryPoints": ["web"],
                    "middlewares": ["sec-hdrs@file"],
                    "service": "svc"
                },
                "plain-http-force": {
                    "rule": "Host(`force.example.com`)",
                    "entryPoints": ["web"],
                    "middlewares": ["sec-hdrs-force@file"],
                    "service": "svc"
                },
                "https-router": {
                    "rule": "Host(`tls.example.com`)",
                    "entryPoints": ["websecure"],
                    "tls": {},
                    "middlewares": ["sec-hdrs@file"],
                    "service": "svc"
                }
            },
            "services": {
                "svc": { "loadBalancer": { "servers": [{"url": "http://127.0.0.1:9"}] } }
            }
        }
    });
    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(file_yaml).unwrap();
    let http_cfg: TraefikDynamicConfig = serde_json::from_value(http_json).unwrap();

    // Case 1: Unresolved injected websecure middleware -> fails `no-ep` and `https-router` closed with 500
    let opts_missing = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec!["nonexistent-bouncer@file".into()],
        api_base_url: "http://127.0.0.1:1".into(),
        insecure_skip_verify: false,
        trust_ips: vec![],
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr_missing = translate_pangolin_configs(&file_cfg, &http_cfg, &opts_missing);
    fn response_header<'a>(ep: &'a axle::config::EndpointConfig, name: &str) -> Option<&'a str> {
        let headers = ep.precompiled.headers.as_ref()?;
        let (_, value) = headers.set_response.iter().find(|(n, _)| n == name)?;
        value.to_str().ok()
    }
    fn find_ep<'a>(
        tr: &'a axle::pangolin::translator::TranslatedPangolin,
        name: &str,
    ) -> &'a axle::config::EndpointConfig {
        tr.gateway_config
            .endpoints
            .iter()
            .find(|e| e.path.ends_with(name))
            .unwrap()
    }
    assert_eq!(
        find_ep(&tr_missing, "no-ep@http__https").static_status,
        Some(500),
        "HTTPS split of router with empty entryPoints must receive websecure middlewares and fail closed if unresolved"
    );
    assert_eq!(
        find_ep(&tr_missing, "no-ep@http__http").static_status,
        None,
        "HTTP split of router with empty entryPoints must not inherit websecure-only middlewares"
    );
    assert_eq!(
        find_ep(&tr_missing, "https-router@http").static_status,
        Some(500)
    );
    // Plain-HTTP router is not on websecure, so check L8 HSTS rules on it!
    let plain_ep = find_ep(&tr_missing, "plain-http@http");
    assert_eq!(plain_ep.static_status, None);
    assert!(
        response_header(plain_ep, "Strict-Transport-Security").is_none(),
        "HSTS shorthand must not be emitted on plain-HTTP router without forceSTSHeader"
    );
    assert!(
        response_header(plain_ep, "Content-Security-Policy").is_none(),
        "invalid CSP header value with CRLF must be skipped without breaking router"
    );
    assert_eq!(
        response_header(plain_ep, "X-Content-Type-Options"),
        Some("nosniff")
    );
    let force_ep = find_ep(&tr_missing, "plain-http-force@http");
    assert_eq!(
        response_header(force_ep, "Strict-Transport-Security"),
        Some("max-age=31536000")
    );

    // Case 2: Unknown plugin key injected via --websecure-middlewares -> fails closed with 500
    let opts_unknown_plugin = TranslatorOptions {
        websecure_middlewares: vec!["unknown-plugin@file".into()],
        ..opts_missing
    };
    let tr_unk = translate_pangolin_configs(&file_cfg, &http_cfg, &opts_unknown_plugin);
    assert_eq!(
        find_ep(&tr_unk, "https-router@http").static_status,
        Some(500),
        "injected middleware with unrecognized plugin key must fail closed with 500"
    );

    // Case 3:
    // - `web_middlewares: [redirect-to-https@file]` + `websecure_middlewares: [sec-hdrs@file]`
    //   splits `no-ep@http` cleanly: HTTP redirects to https, HTTPS keeps backends intact (no loop!)
    // - Duplicate router ref AND empty chain injected via CLI STILL fail closed with 500
    let chain_yaml = r#"
http:
  middlewares:
    redirect-to-https:
      redirectScheme:
        scheme: https
        permanent: true
    empty-chain:
      chain:
        middlewares: []
    sec-hdrs:
      headers:
        stsSeconds: 31536000
"#;
    let chain_file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(chain_yaml).unwrap();
    let opts_dual = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec!["redirect-to-https@file".into()],
        websecure_middlewares: vec!["sec-hdrs@file".into()],
        api_base_url: "http://127.0.0.1:1".into(),
        insecure_skip_verify: false,
        trust_ips: vec![],
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr_dual = translate_pangolin_configs(&chain_file_cfg, &http_cfg, &opts_dual);
    let http_split = find_ep(&tr_dual, "no-ep@http__http");
    let https_split = find_ep(&tr_dual, "no-ep@http__https");
    assert!(
        http_split.redirect.is_some(),
        "HTTP split must have redirect-to-https"
    );
    assert!(
        https_split.redirect.is_none() && !https_split.backends.is_empty(),
        "HTTPS split must NOT inherit HTTP redirect-to-https (no infinite loop)"
    );
    assert_eq!(
        response_header(https_split, "Strict-Transport-Security"),
        Some("max-age=31536000")
    );

    let opts_empty_chain = TranslatorOptions {
        web_middlewares: vec![],
        websecure_middlewares: vec!["empty-chain@file".into()],
        ..opts_dual.clone()
    };
    let tr_empty_chain = translate_pangolin_configs(&chain_file_cfg, &http_cfg, &opts_empty_chain);
    assert_eq!(
        find_ep(&tr_empty_chain, "https-router@http").static_status,
        Some(500),
        "empty CLI-injected chain must fail closed with 500"
    );

    // Case 3b:
    // - Identical web == websecure CLI middlewares with HSTS shorthand still splits dual router
    // - Nested empty sub-chain combined with valid sibling fails closed with 500
    // - Unqualified CLI middleware (`badger` in @file) does NOT drop `@http` router's own `badger`
    // - Router-level `redirectScheme: https` on dual router splits cleanly (no HTTPS panic/loop)
    let pass3_file_yaml = r#"
http:
  middlewares:
    sec-hdrs:
      headers:
        stsSeconds: 31536000
    empty-chain:
      chain:
        middlewares: []
    mixed-broken-chain:
      chain:
        middlewares: [sec-hdrs, empty-chain]
    badger:
      plugin:
        badger:
          disableForwardAuth: true
          disableDefaultCFIPs: true
"#;
    let pass3_http_json = r#"{
  "http": {
    "middlewares": {
      "badger": {
        "plugin": {
          "badger": {
            "disableForwardAuth": false,
            "disableDefaultCFIPs": true
          }
        }
      },
      "to-https": {
        "redirectScheme": { "scheme": "https", "permanent": true }
      }
    },
    "routers": {
      "dual-hsts": {
        "rule": "Host(`hsts.example.com`)",
        "service": "app-svc"
      },
      "dual-redir": {
        "rule": "Host(`redir.example.com`)",
        "middlewares": ["to-https"],
        "service": "app-svc"
      },
      "http-badger": {
        "entryPoints": ["websecure"],
        "rule": "Host(`auth.example.com`)",
        "middlewares": ["badger"],
        "service": "app-svc"
      }
    },
    "services": {
      "app-svc": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:9" }] } }
    }
  }
}"#;
    let p3_file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(pass3_file_yaml).unwrap();
    let p3_http_cfg: TraefikDynamicConfig = serde_json::from_str(pass3_http_json).unwrap();
    let opts_same_hsts = TranslatorOptions {
        web_middlewares: vec!["sec-hdrs@file".into()],
        websecure_middlewares: vec!["sec-hdrs@file".into()],
        ..opts_dual.clone()
    };
    let tr_same_hsts = translate_pangolin_configs(&p3_file_cfg, &p3_http_cfg, &opts_same_hsts);
    assert_eq!(
        response_header(
            find_ep(&tr_same_hsts, "dual-hsts@http__https"),
            "Strict-Transport-Security"
        ),
        Some("max-age=31536000"),
        "HTTPS split must emit HSTS when web == websecure CLI middlewares contain HSTS shorthand"
    );
    assert!(
        response_header(
            find_ep(&tr_same_hsts, "dual-hsts@http__http"),
            "Strict-Transport-Security"
        )
        .is_none(),
        "HTTP split must NOT emit HTTPS-only HSTS shorthand"
    );
    assert!(find_ep(&tr_same_hsts, "dual-redir@http__http")
        .redirect
        .is_some());
    assert!(
        find_ep(&tr_same_hsts, "dual-redir@http__https")
            .redirect
            .is_none()
            && !find_ep(&tr_same_hsts, "dual-redir@http__https")
                .backends
                .is_empty(),
        "router-level redirectScheme: https on dual router must split and preserve HTTPS backends"
    );

    let opts_mixed_broken = TranslatorOptions {
        web_middlewares: vec![],
        websecure_middlewares: vec!["mixed-broken-chain@file".into()],
        ..opts_dual.clone()
    };
    let tr_mixed_broken =
        translate_pangolin_configs(&p3_file_cfg, &p3_http_cfg, &opts_mixed_broken);
    assert_eq!(
        find_ep(&tr_mixed_broken, "http-badger@http").static_status,
        Some(500),
        "nested empty sub-chain with valid sibling must fail closed with 500"
    );

    let opts_unqual_badger = TranslatorOptions {
        web_middlewares: vec![],
        websecure_middlewares: vec!["badger".into()],
        ..opts_dual
    };
    let tr_unqual_badger =
        translate_pangolin_configs(&p3_file_cfg, &p3_http_cfg, &opts_unqual_badger);
    let hb_idx = tr_unqual_badger
        .gateway_config
        .endpoints
        .iter()
        .position(|e| e.path == "/__pangolin/http-badger@http")
        .expect("http-badger@http");
    let hb_badgers = &tr_unqual_badger.pangolin_extras[hb_idx]
        .as_ref()
        .expect("pangolin extras must be present")
        .badgers;
    assert!(
        hb_badgers.iter().any(|b| !b.is_forward_auth_disabled()),
        "unqualified CLI `badger` (@file) must not drop @http router's own `badger` (forwardAuth=true)"
    );

    // Case 4: StripPrefix AND ReplacePathRegex match `%2F`-separated
    // prefix while preserving `%2F` intact in the unstripped/captured remainder.
    let pg_ep = axle::config::compiled::CompiledPangolinEndpoint {
        path_ops: vec![
            axle::config::compiled::CompiledPathOp::StripPrefix(vec!["/api/v1".into()]).into(),
        ],
        ..Default::default()
    };
    assert_eq!(
        pg_ep.apply_path_ops_with_options("/api%2Fv1/projects/a%2Fb", true),
        Ok(Some("/projects/a%2Fb".to_string()))
    );
    assert_eq!(
        pg_ep.apply_path_ops_with_options("/api%2Fv1%2Fprojects/a%2Fb", true),
        Ok(Some("/projects/a%2Fb".to_string()))
    );

    let pg_regex_ep = axle::config::compiled::CompiledPangolinEndpoint {
        path_ops: vec![axle::config::compiled::CompiledPathOp::ReplacePathRegex(
            axle::pangolin::regex::RegexReplacer::new("^/api/v1/(.*)", "/$1").unwrap(),
        )
        .into()],
        ..Default::default()
    };
    assert_eq!(
        pg_regex_ep.apply_path_ops_with_options("/api%2Fv1/projects/org%2Frepo", true),
        Ok(Some("/projects/org%2Frepo".to_string())),
        "ReplacePathRegex with allow_encoded_slash must preserve %2F inside captured remainders"
    );
}

#[tokio::test]
async fn test_self_redirect_loop_returns_508_instead_of_panicking() {
    // Regression test: a redirect-only endpoint with
    // `scheme: https` (and empty backends) hit with effective scheme `https` (e.g. behind
    // a trusted proxy sending `X-Forwarded-Proto: https`) must return 508 Loop Detected
    // rather than falling through to `endpoint.backends[0]` and panicking.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:{port}"
  trusted_proxies: ["127.0.0.1/32"]
endpoints:
  - path: "/redir"
    method: "GET"
    redirect:
      status_code: 308
      scheme: "https"
"#
    );
    let cfg = axle::config::GatewayConfig::from_yaml_str(&yaml).unwrap();
    let state = axle::proxy::l7::GatewayState::from_config(&cfg).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        axle::server::run_server(holder, async move {
            let _ = rx.await;
        })
        .await
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Plain HTTP -> normal 308 redirect to https://
    let r_http = client
        .get(format!("http://127.0.0.1:{port}/redir"))
        .header("Host", "app.local")
        .send()
        .await
        .unwrap();
    assert_eq!(r_http.status(), 308);
    assert_eq!(
        r_http.headers().get("location").unwrap().to_str().unwrap(),
        "https://app.local/redir"
    );

    // Effective scheme already https -> 508 Loop Detected (NO panic, server remains healthy!)
    let r_loop = client
        .get(format!("http://127.0.0.1:{port}/redir"))
        .header("Host", "app.local")
        .header("X-Forwarded-Proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(r_loop.status(), 508);

    let _ = tx.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn test_dmz_gaps_tls13_pq_mlkem_redirect_regex_and_https_h2_websocket_fallback() {
    use axle::pangolin::traefik_types::TraefikDynamicConfig;
    use axle::pangolin::translator::{translate_pangolin_configs, TranslatorOptions};
    use axle::tls::{build_tls_acceptor_with_resolver_and_options, PemCertEntry, SniCertResolver};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. ReplacePathRegex leading `%2F` normalization under allow_encoded_slash
    let pg_regex_ep = axle::config::compiled::CompiledPangolinEndpoint {
        path_ops: vec![axle::config::compiled::CompiledPathOp::ReplacePathRegex(
            axle::pangolin::regex::RegexReplacer::new("^/api/v1", "").unwrap(),
        )
        .into()],
        ..Default::default()
    };
    assert_eq!(
        pg_regex_ep.apply_path_ops_with_options("/api%2Fv1%2Fprojects/a%2Fb", true),
        Ok(Some("/projects/a%2Fb".to_string())),
        "ReplacePathRegex must normalize leading %2F to / just like StripPrefix"
    );

    // 1b. redirectRegex rejects unsafe/protocol-relative targets and relative self-loops
    let open_rr = axle::config::compiled::CompiledRedirectRegex {
        replacer: axle::pangolin::regex::RegexReplacer::new("^https?://[^/]+/go/(.*)", "$1")
            .unwrap(),
        status: http::StatusCode::FOUND,
    };
    assert!(open_rr
        .evaluate(
            "https://app.example.com/go///evil.com",
            "/go///evil.com",
            &RegexBudget::default()
        )
        .unwrap()
        .is_none());
    assert!(open_rr
        .evaluate(
            "https://app.example.com/go//\\evil.com",
            "/go//\\evil.com",
            &RegexBudget::default()
        )
        .unwrap()
        .is_none());
    assert!(open_rr
        .evaluate(
            "https://app.example.com/go/javascript:alert(1)",
            "/go/javascript:alert(1)",
            &RegexBudget::default()
        )
        .unwrap()
        .is_none());
    assert!(open_rr
        .evaluate(
            "https://app.example.com/go/data:text/html,hi",
            "/go/data:text/html,hi",
            &RegexBudget::default()
        )
        .unwrap()
        .is_none());
    let rel_rr = axle::config::compiled::CompiledRedirectRegex {
        replacer: axle::pangolin::regex::RegexReplacer::new("^https?://[^/]+(/.*)", "/auth/org")
            .unwrap(),
        status: http::StatusCode::FOUND,
    };
    assert_eq!(
        rel_rr
            .evaluate(
                "https://app.example.com/other",
                "/other",
                &RegexBudget::default()
            )
            .unwrap()
            .map(|(_, loc)| loc.to_str().unwrap().to_string()),
        Some("/auth/org".to_string())
    );
    assert!(
        rel_rr
            .evaluate(
                "https://app.example.com/auth/org",
                "/auth/org",
                &RegexBudget::default()
            )
            .unwrap()
            .is_none(),
        "origin-relative redirectRegex must suppress self-redirect loop"
    );

    // 2. tls.options.default + redirectRegex translation checks
    let file_yaml = r#"
http:
  middlewares:
    to-http:
      redirectScheme:
        scheme: http
    redirect-to-root:
      redirectRegex:
        regex: '^(https?)://([^/]+)(/.*)?'
        replacement: '${1}://${2}/auth/org'
        permanent: false
  routers:
    dual-http-redir:
      rule: "Host(`http-only.example.com`)"
      middlewares: [to-http]
      service: app-svc
    root-redir:
      entryPoints: [web]
      rule: "Host(`root.example.com`)"
      middlewares: [redirect-to-root]
      service: app-svc
  services:
    app-svc:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:9"
tls:
  options:
    default:
      minVersion: VersionTLS13
      curvePreferences:
        - X25519MLKEM768
        - SecP256r1MLKEM768
        - SecP384r1MLKEM1024
        - X25519
        - CurveP256
        - CurveP384
"#;
    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(file_yaml).unwrap();
    let http_cfg = TraefikDynamicConfig::default();
    let opts = TranslatorOptions {
        server: axle::config::ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: "http://127.0.0.1:1".into(),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);
    assert!(tr.default_tls_options.min_tls13);
    assert_eq!(
        tr.default_tls_options.curve_preferences[0],
        "X25519MLKEM768"
    );

    // Dual-protocol router with redirectScheme: http keeps backends on __http and redirects on __https
    let http_ep = tr
        .gateway_config
        .endpoints
        .iter()
        .find(|e| e.path == "/__pangolin/dual-http-redir@file__http")
        .expect("dual-http-redir@file__http");
    let https_ep = tr
        .gateway_config
        .endpoints
        .iter()
        .find(|e| e.path == "/__pangolin/dual-http-redir@file__https")
        .expect("dual-http-redir@file__https");
    assert!(
        http_ep.redirect.is_none() && !http_ep.backends.is_empty(),
        "HTTP split must skip no-op redirectScheme: http and keep backends"
    );
    assert!(https_ep.redirect.is_some());

    // 3. Real TLS 1.3-only + PQ X25519MLKEM768 handshake test (rejects TLS 1.2, accepts TLS 1.3 PQ!)
    let cert = rcgen::generate_simple_self_signed(vec!["pq.example.com".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let resolver = Arc::new(
        SniCertResolver::from_pem_entries(&[PemCertEntry {
            hosts: vec!["pq.example.com".into()],
            cert_pem: cert_pem.as_bytes().to_vec(),
            key_pem: key_pem.as_bytes().to_vec(),
            default: true,
        }])
        .unwrap(),
    );
    let acceptor =
        build_tls_acceptor_with_resolver_and_options(resolver, None, &tr.default_tls_options)
            .unwrap();
    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (sock, _) = tls_listener.accept().await.unwrap();
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = acc.accept(sock).await;
            });
        }
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    // 3a. TLS 1.2-only client MUST be rejected by minVersion: VersionTLS13
    let tls12_cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let c12 = tokio_rustls::TlsConnector::from(Arc::new(tls12_cfg));
    let s12 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("pq.example.com").unwrap();
    assert!(
        c12.connect(sni.clone(), s12).await.is_err(),
        "TLS 1.2 client must be rejected when tls.options.default.minVersion is VersionTLS13"
    );

    // 3b. TLS 1.3 client succeeds and negotiates post-quantum X25519MLKEM768!
    let tls13_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let c13 = tokio_rustls::TlsConnector::from(Arc::new(tls13_cfg));
    let s13 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    let stream13 = c13.connect(sni, s13).await.unwrap();
    let (_, conn13) = stream13.get_ref();
    assert_eq!(
        conn13.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        conn13.negotiated_key_exchange_group().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "must negotiate post-quantum hybrid X25519MLKEM768"
    );
    tls_srv.abort();

    // 4. End-to-end redirectRegex + HTTPS-with-h2-ALPN WebSocket upgrade fallback test
    // Start an HTTPS upstream advertising ALPN `["h2", "http/1.1"]` that handles both normal HTTP/2
    // requests AND HTTP/1.1 WebSocket `101 Switching Protocols`.
    let up_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let mut up_tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![up_cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(up_cert.signing_key.serialize_der().into()),
        )
        .unwrap();
    up_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let up_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(up_tls_cfg));
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = up_listener.accept().await else {
                break;
            };
            let acc = up_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acc.accept(sock).await else {
                    return;
                };
                let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                let io = hyper_util::rt::TokioIo::new(tls_stream);
                let svc = hyper::service::service_fn(
                    move |mut req: hyper::Request<hyper::body::Incoming>| async move {
                        if req
                            .headers()
                            .get(http::header::UPGRADE)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                        {
                            assert!(!is_h2, "WebSocket upgrade must negotiate HTTP/1.1, not h2");
                            tokio::spawn(async move {
                                if let Ok(upgraded) = hyper::upgrade::on(&mut req).await {
                                    let mut io = hyper_util::rt::TokioIo::new(upgraded);
                                    let mut buf = [0u8; 32];
                                    if let Ok(n) = io.read(&mut buf).await {
                                        let _ = io.write_all(&buf[..n]).await;
                                    }
                                }
                            });
                            return Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(http::StatusCode::SWITCHING_PROTOCOLS)
                                    .header(http::header::CONNECTION, "Upgrade")
                                    .header(http::header::UPGRADE, "websocket")
                                    .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        let proto = if is_h2 { "h2" } else { "h1" };
                        Ok(hyper::Response::builder()
                            .status(http::StatusCode::OK)
                            .body(http_body_util::Full::new(bytes::Bytes::from(format!(
                                "proto={proto} path={}",
                                req.uri().path()
                            ))))
                            .unwrap())
                    },
                );
                let builder = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                );
                let _ = builder.serve_connection_with_upgrades(io, svc).await;
            });
        }
    });

    // Spin up Axle in Pangolin mode with `redirect-to-root` + HTTPS upstream (`insecure_skip_verify: true`)
    let gw_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let e2e_yaml = format!(
        r#"
http:
  middlewares:
    redirect-to-root:
      redirectRegex:
        regex: '^(https?)://([^/]+)(/.*)?'
        replacement: '${{1}}://${{2}}/auth/org'
        permanent: false
  routers:
    root-redir:
      entryPoints: [web]
      rule: "Host(`root.example.com`)"
      middlewares: [redirect-to-root]
      service: https-up
    ws-https:
      entryPoints: [web]
      rule: "Host(`ws.example.com`)"
      service: https-up
  services:
    https-up:
      loadBalancer:
        servers:
          - url: "https://{up_addr}"
"#
    );
    let e2e_file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&e2e_yaml).unwrap();
    let e2e_srv_cfg = axle::config::ServerConfig {
        listen: format!("127.0.0.1:{gw_port}"),
        ..Default::default()
    };
    let e2e_opts = TranslatorOptions {
        server: e2e_srv_cfg,
        ..opts
    };
    let e2e_tr =
        translate_pangolin_configs(&e2e_file_cfg, &TraefikDynamicConfig::default(), &e2e_opts);
    let state = axle::proxy::l7::GatewayState::from_pangolin(
        &e2e_tr.gateway_config,
        e2e_tr.pangolin_extras,
        e2e_tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let gw_srv = tokio::spawn(async move {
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
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 4a. redirectRegex redirects /anything -> http://root.example.com/auth/org (302)
    let r_redir = client
        .get(format!("http://127.0.0.1:{gw_port}/anything"))
        .header("Host", "root.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_redir.status(), 302);
    assert_eq!(
        r_redir.headers().get("location").unwrap().to_str().unwrap(),
        "http://root.example.com/auth/org"
    );

    // 4b. Already at /auth/org -> skips self-redirect (no loop!) and hits HTTPS upstream over h2
    let r_target = client
        .get(format!("http://127.0.0.1:{gw_port}/auth/org"))
        .header("Host", "root.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_target.status(), 200);
    assert_eq!(r_target.text().await.unwrap(), "proto=h2 path=/auth/org");

    // 4c. WebSocket Upgrade to the EXACT SAME HTTPS (h2+http/1.1) upstream negotiates HTTP/1.1 & echoes!
    let mut ws_sock = tokio::net::TcpStream::connect(("127.0.0.1", gw_port))
        .await
        .unwrap();
    ws_sock
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: ws.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut hdr_buf = vec![0u8; 512];
    let n = ws_sock.read(&mut hdr_buf).await.unwrap();
    let hdr_str = std::str::from_utf8(&hdr_buf[..n]).unwrap();
    assert!(
        hdr_str.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols over HTTPS h2-capable upstream, got: {hdr_str}"
    );
    ws_sock.write_all(b"ping-h1-ws").await.unwrap();
    let mut echo_buf = [0u8; 10];
    ws_sock.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"ping-h1-ws");

    let _ = stop_tx.send(());
    let _ = gw_srv.await;
    up_srv.abort();
}

#[tokio::test]
async fn test_pangolin_acme_http01_served_over_https_for_cloudflare_full_and_redirects() {
    use axle::acme::manager::AcmeManagerConfig;
    use axle::config::ServerConfig;
    use axle::pangolin::controller::{spawn_pangolin_reconciler, PangolinControllerConfig};
    use axle::server::run_server_thread_per_core;
    use std::convert::Infallible;
    use std::net::IpAddr;

    // 1. Upstream returning 200 "from-backend"
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = up_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"from-backend")))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 2. Mock Pangolin API serving a websecure router for cf-full.example.com
    let cfg_json = serde_json::json!({
        "http": {
            "routers": {
                "cf-router": {
                    "rule": "Host(`cf-full.example.com`)",
                    "service": "cf-svc",
                    "entryPoints": ["websecure"],
                    "tls": {}
                }
            },
            "services": {
                "cf-svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{up_addr}") }]
                    }
                }
            }
        }
    });
    let pg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pg_addr = pg_listener.local_addr().unwrap();
    let cfg_bytes = serde_json::to_vec(&cfg_json).unwrap();
    let pg_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = pg_listener.accept().await else {
                break;
            };
            let body = cfg_bytes.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let b = body.clone();
                    async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(b)))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 3. Static self-signed cert for cf-full.example.com + temp storage dir
    let dir = std::env::temp_dir().join(format!(
        "axle-acme-https-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["cf-full.example.com".to_string()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, ck.cert.pem()).unwrap();
    std::fs::write(&key_path, ck.signing_key.serialize_pem()).unwrap();

    let tls_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let http_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (ctrl_stop_tx, ctrl_stop_rx) = tokio::sync::watch::channel(false);
    let handles = spawn_pangolin_reconciler(
        PangolinControllerConfig {
            endpoint: format!("http://{pg_addr}/api/v1/traefik-config"),
            poll_interval: Duration::from_millis(200),
            config_token: None,
            api_base_url: format!("http://{pg_addr}/api/v1"),
            dynamic_config_path: None,
            dashboard_domain: None,
            dashboard_next_url: "http://127.0.0.1:1".into(),
            dashboard_api_url: "http://127.0.0.1:1".into(),
            http_entrypoint: "web".into(),
            https_entrypoint: "websecure".into(),
            web_middlewares: Vec::new(),
            websecure_middlewares: Vec::new(),
            allow_encoded_slash: false,
            access_log_file: None,
            insecure_skip_verify: true,
            trust_ips: Vec::new(),
            disable_default_cf_ips: false,
            allow_raw_resources: false,
            l4_bind_ip: "127.0.0.1".parse::<IpAddr>().unwrap(),
            server: ServerConfig {
                listen: format!("127.0.0.1:{tls_port}"),
                http_listen: Some(format!("127.0.0.1:{http_port}")),
                ..Default::default()
            },
            tls_enabled: true,
            tracing: Default::default(),
            acme: AcmeManagerConfig {
                tls_enabled: true,
                enabled: false,
                email: String::new(),
                directory_url: String::new(),
                storage_dir: dir.clone(),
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
        },
        ctrl_stop_rx,
    )
    .unwrap();

    let (srv_stop_tx, srv_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let st = Arc::clone(&handles.state_holder);
    let tl = Arc::clone(&handles.tls_holder);
    let gw_srv = tokio::spawn(async move {
        let _ = run_server_thread_per_core(st, tl, async {
            let _ = srv_stop_rx.await;
        })
        .await;
    });

    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("initial Pangolin reconcile");
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(("127.0.0.1", tls_port))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Insert an active domain-bound HTTP-01 challenge token
    let token = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
    let key_auth = format!("{token}.thumbprint_https_ok");
    handles.challenge_store.insert_for_domain(
        "cf-full.example.com",
        token.into(),
        key_auth.clone(),
    );

    let https_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "cf-full.example.com",
            format!("127.0.0.1:{tls_port}").parse().unwrap(),
        )
        .resolve(
            "other.example.com",
            format!("127.0.0.1:{tls_port}").parse().unwrap(),
        )
        .build()
        .unwrap();

    // 1. Active token over HTTPS (Cloudflare SSL Full / RFC 8555 §8.3 redirect) -> 200 key_auth
    let r_https = https_client
        .get(format!(
            "https://cf-full.example.com:{tls_port}/.well-known/acme-challenge/{token}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_https.status(), StatusCode::OK);
    assert_eq!(r_https.text().await.unwrap(), key_auth);

    // 2. Wrong Host over HTTPS must NOT leak the challenge token
    let r_other_host = https_client
        .get(format!(
            "https://other.example.com:{tls_port}/.well-known/acme-challenge/{token}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_other_host.status(), StatusCode::NOT_FOUND);

    // 3. Unknown token over HTTPS falls through to normal backend routing
    let r_unknown = https_client
        .get(format!(
            "https://cf-full.example.com:{tls_port}/.well-known/acme-challenge/UnknownToken123456"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unknown.status(), StatusCode::OK);
    assert_eq!(r_unknown.text().await.unwrap(), "from-backend");

    let _ = ctrl_stop_tx.send(true);
    let _ = srv_stop_tx.send(());
    let _ = gw_srv.await;
    pg_srv.abort();
    up_srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_pangolin_file_provider_directory_merge_and_transient_error_recovery() {
    let (svc_a_addr, _stop_a) = spawn_echo_backend("svc-a").await;
    let (svc_b_addr, _stop_b) = spawn_echo_backend("svc-b").await;
    let (svc_c_addr, _stop_c) = spawn_echo_backend("svc-c").await;

    // Empty mock Pangolin HTTP endpoint
    let (pangolin_addr, _stop_pg) = spawn_http_mock(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap()
    })
    .await;

    let tmp_dir = std::env::temp_dir().join(format!(
        "axle_pg_rules_dir_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let sub_dir = tmp_dir.join("sub");
    std::fs::create_dir_all(&sub_dir).unwrap();

    // 01-base.yml defines shared-router -> svc-a and base-only -> svc-a
    std::fs::write(
        tmp_dir.join("01-base.yml"),
        format!(
            r#"
http:
  routers:
    shared-router:
      rule: "Host(`shared.example.com`)"
      service: svc-a
      entryPoints: [web]
    base-only:
      rule: "Host(`base.example.com`)"
      service: svc-a
      entryPoints: [web]
  services:
    svc-a:
      loadBalancer:
        servers:
          - url: "http://{svc_a_addr}"
"#
        ),
    )
    .unwrap();

    // 02-override.yaml lexically follows 01-base.yml and overrides shared-router -> svc-b
    std::fs::write(
        tmp_dir.join("02-override.yaml"),
        format!(
            r#"
http:
  routers:
    shared-router:
      rule: "Host(`shared.example.com`)"
      service: svc-b
      entryPoints: [web]
  services:
    svc-b:
      loadBalancer:
        servers:
          - url: "http://{svc_b_addr}"
"#
        ),
    )
    .unwrap();

    // sub/03-nested.yml adds nested-router -> svc-c
    std::fs::write(
        sub_dir.join("03-nested.yml"),
        format!(
            r#"
http:
  routers:
    nested-router:
      rule: "Host(`nested.example.com`)"
      service: svc-c
      entryPoints: [web]
  services:
    svc-c:
      loadBalancer:
        servers:
          - url: "http://{svc_c_addr}"
"#
        ),
    )
    .unwrap();

    let (stop_tx, stop_rx) = watch::channel(false);
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();

    let cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(200),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: Some(tmp_dir.clone()),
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
        tls_enabled: false,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: false,
            email: String::new(),
            directory_url: String::new(),
            storage_dir: tmp_dir.clone(),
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

    let handles = spawn_pangolin_reconciler(cfg, stop_rx).unwrap();
    let gw_state = Arc::clone(&handles.state_holder);
    let gw_stop = stop_tx.subscribe();
    tokio::spawn(async move {
        let mut rx = gw_stop;
        let _ = serve_with_listener(gw_listener, gw_state, None, async move {
            let _ = rx.changed().await;
        })
        .await;
    });

    // Wait for first reconciliation
    tokio::time::timeout(Duration::from_secs(3), handles.reconciled.notified())
        .await
        .expect("reconciler should complete initial pass");

    let client = reqwest::Client::new();
    let get_tag = |host: &'static str| {
        let c = client.clone();
        async move {
            let resp = c
                .get(format!("http://{gw_addr}/hello"))
                .header(HOST, host)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let v: serde_json::Value = resp.json().await.unwrap();
            v["tag"].as_str().unwrap().to_string()
        }
    };

    assert_eq!(get_tag("base.example.com").await, "svc-a");
    assert_eq!(
        get_tag("shared.example.com").await,
        "svc-b",
        "02-override.yaml must override 01-base.yml deterministically"
    );
    assert_eq!(get_tag("nested.example.com").await, "svc-c");

    // Corrupt a file transiently: reconciler must preserve the previous live snapshot safely!
    std::fs::write(sub_dir.join("03-nested.yml"), "http: [unclosed: yaml::").unwrap();
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(
        get_tag("nested.example.com").await,
        "svc-c",
        "corrupt YAML in directory must preserve previous live snapshot"
    );

    // Fix the file and point nested-router to svc-a -> SHA-256 digest changes and hot-reloads!
    let notified = handles.reconciled.notified();
    std::fs::write(
        sub_dir.join("03-nested.yml"),
        r#"
http:
  routers:
    nested-router:
      rule: "Host(`nested.example.com`)"
      service: svc-a
      entryPoints: [web]
"#,
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), notified)
        .await
        .expect("fixed YAML file should trigger reconciliation");
    assert_eq!(get_tag("nested.example.com").await, "svc-a");

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
