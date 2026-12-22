use super::*;

#[tokio::test]
async fn test_pangolin_crowdsec_stream_mode_deltas_whitelist_and_fail_closed() {
    use axle::config::ServerConfig;
    use axle::pangolin::traefik_types::TraefikDynamicConfig;
    use axle::pangolin::translator::{translate_pangolin_configs, TranslatorOptions};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp_dir = std::env::temp_dir().join(format!(
        "axle_cs_stream_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ban_html_path = tmp_dir.join("ban.html");
    std::fs::write(&ban_html_path, "<html><body>Custom Banned!</body></html>").unwrap();

    // Mock CrowdSec LAPI stream server:
    // phase 0: startup=true returns exact IP ban (203.0.113.10), CIDR ban (198.51.100.0/24),
    //          and whitelisted IP ban (203.0.113.99).
    // phase 1: incremental delta deletes 203.0.113.10 and bans 203.0.113.5.
    // phase 2: returns 500 to verify `updateMaxFailure: 0` fails closed.
    let stream_phase = Arc::new(AtomicUsize::new(0));
    let stream_calls = Arc::new(AtomicUsize::new(0));
    let saw_startup = Arc::new(AtomicUsize::new(0));
    let lapi_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lapi_addr = lapi_listener.local_addr().unwrap();
    let p_clone = Arc::clone(&stream_phase);
    let c_clone = Arc::clone(&stream_calls);
    let s_clone = Arc::clone(&saw_startup);
    let lapi_srv = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = lapi_listener.accept().await else {
                break;
            };
            let phase = Arc::clone(&p_clone);
            let calls = Arc::clone(&c_clone);
            let startup_hits = Arc::clone(&s_clone);
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(sock);
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let phase = Arc::clone(&phase);
                        let calls = Arc::clone(&calls);
                        let startup_hits = Arc::clone(&startup_hits);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            let path_q = req
                                .uri()
                                .path_and_query()
                                .map(|pq| pq.as_str())
                                .unwrap_or("");
                            if path_q.contains("startup=true") {
                                startup_hits.fetch_add(1, Ordering::SeqCst);
                            }
                            let cur_phase = phase.load(Ordering::SeqCst);
                            let resp = match cur_phase {
                                0 => {
                                    let body = serde_json::json!({
                                        "deleted": null,
                                        "new": [
                                            {"id": 1, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "203.0.113.10", "duration": "1h"},
                                            {"id": 2, "origin": "crowdsec", "type": "ban", "scope": "Range", "value": "198.51.100.0/24", "duration": "1h"},
                                            {"id": 3, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "203.0.113.99", "duration": "1h"}
                                        ]
                                    });
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(http_body_util::Full::new(bytes::Bytes::from(
                                            body.to_string(),
                                        )))
                                        .unwrap()
                                }
                                1 => {
                                    let body = serde_json::json!({
                                        "deleted": [
                                            {"id": 1, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "203.0.113.10", "duration": "-1s"}
                                        ],
                                        "new": [
                                            {"id": 4, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "203.0.113.5", "duration": "1h"}
                                        ]
                                    });
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(http_body_util::Full::new(bytes::Bytes::from(
                                            body.to_string(),
                                        )))
                                        .unwrap()
                                }
                                _ => hyper::Response::builder()
                                    .status(500)
                                    .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                        b"lapi down",
                                    )))
                                    .unwrap(),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // Mock upstream backend
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = up_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(sock);
                let svc = hyper::service::service_fn(
                    |_req: hyper::Request<hyper::body::Incoming>| async {
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                    b"upstream-ok",
                                )))
                                .unwrap(),
                        )
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let gw_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let file_yaml = format!(
        r#"
http:
  middlewares:
    cs-stream:
      plugin:
        bouncer:
          enabled: true
          crowdsecMode: stream
          updateIntervalSeconds: 1
          updateMaxFailure: 0
          crowdsecLapiHost: "{lapi_addr}"
          crowdsecLapiKey: "stream-secret"
          forwardedHeadersTrustedIPs:
            - "127.0.0.1/32"
          clientTrustedIPs:
            - "203.0.113.99/32"
          banHTMLFilePath: "{ban_path}"
          banStatusCode: 429
    genuinely-unknown:
      plugin:
        someRandomUnknownPlugin:
          enabled: true
  routers:
    stream-app:
      entryPoints: [web]
      rule: "Host(`stream.example.com`)"
      middlewares: [cs-stream]
      service: app-svc
    unknown-app:
      entryPoints: [web]
      rule: "Host(`unknown.example.com`)"
      middlewares: [genuinely-unknown]
      service: app-svc
  services:
    app-svc:
      loadBalancer:
        servers:
          - url: "http://{up_addr}"
"#,
        ban_path = ban_html_path.display()
    );
    // Remote `@http` attempting to read local banHTMLFilePath / captchaHTMLFilePath / CA file must fail closed (500)!
    let http_json = serde_json::json!({
        "http": {
            "middlewares": {
                "remote-ban-file": {
                    "plugin": {
                        "crowdsec": {
                            "enabled": true,
                            "crowdsecLapiHost": lapi_addr.to_string(),
                            "crowdsecLapiKey": "k",
                            "banHTMLFilePath": ban_html_path.to_string_lossy()
                        }
                    }
                },
                "remote-captcha-file": {
                    "plugin": {
                        "crowdsec": {
                            "enabled": true,
                            "crowdsecLapiHost": lapi_addr.to_string(),
                            "crowdsecLapiKey": "k",
                            "captchaHTMLFilePath": ban_html_path.to_string_lossy()
                        }
                    }
                },
                "remote-ca-file": {
                    "plugin": {
                        "crowdsec": {
                            "enabled": true,
                            "crowdsecLapiHost": lapi_addr.to_string(),
                            "crowdsecLapiKey": "k",
                            "crowdsecLapiTLSCertificateAuthorityFile": ban_html_path.to_string_lossy()
                        }
                    }
                },
                "remote-captcha-verify-url": {
                    "plugin": {
                        "crowdsec": {
                            "enabled": true,
                            "crowdsecLapiHost": lapi_addr.to_string(),
                            "crowdsecLapiKey": "k",
                            "captchaProvider": "turnstile",
                            "captchaSiteKey": "site",
                            "captchaSecretKey": "secret",
                            "captchaVerifyUrl": "http://169.254.169.254/latest/meta-data/"
                        }
                    }
                }
            },
            "routers": {
                "r-ban": {
                    "entryPoints": ["web"],
                    "rule": "Host(`rban.example.com`)",
                    "middlewares": ["remote-ban-file"],
                    "service": "app-svc@file"
                },
                "r-cap": {
                    "entryPoints": ["web"],
                    "rule": "Host(`rcap.example.com`)",
                    "middlewares": ["remote-captcha-file"],
                    "service": "app-svc@file"
                },
                "r-ca": {
                    "entryPoints": ["web"],
                    "rule": "Host(`rca.example.com`)",
                    "middlewares": ["remote-ca-file"],
                    "service": "app-svc@file"
                },
                "r-verify": {
                    "entryPoints": ["web"],
                    "rule": "Host(`rverify.example.com`)",
                    "middlewares": ["remote-captcha-verify-url"],
                    "service": "app-svc@file"
                }
            }
        }
    });

    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&file_yaml).unwrap();
    let http_cfg: TraefikDynamicConfig = serde_json::from_value(http_json).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig {
            listen: format!("127.0.0.1:{gw_port}"),
            ..Default::default()
        },
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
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
    let tr = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);
    let state = axle::proxy::l7::GatewayState::from_pangolin(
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

    let client = reqwest::Client::new();

    // 1. Exact IP ban -> 429 + custom HTML template
    let r_ip_ban = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "stream.example.com")
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ip_ban.status(), 429);
    assert!(r_ip_ban
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/html"));
    assert_eq!(
        r_ip_ban.text().await.unwrap(),
        "<html><body>Custom Banned!</body></html>"
    );
    assert!(
        saw_startup.load(Ordering::SeqCst) >= 1,
        "stream mode must issue initial startup=true poll"
    );

    // 2. CIDR range ban (198.51.100.0/24) -> 429
    let r_cidr_ban = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "stream.example.com")
        .header("X-Forwarded-For", "198.51.100.77")
        .send()
        .await
        .unwrap();
    assert_eq!(r_cidr_ban.status(), 429);

    // 3. clientTrustedIPs (203.0.113.99) bypasses ban even though LAPI listed it!
    let r_whitelist = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "stream.example.com")
        .header("X-Forwarded-For", "203.0.113.99")
        .send()
        .await
        .unwrap();
    assert_eq!(r_whitelist.status(), 200);
    assert_eq!(r_whitelist.text().await.unwrap(), "upstream-ok");

    // 4. Clean IP passes with ZERO per-request LAPI round-trips
    let calls_before = stream_calls.load(Ordering::SeqCst);
    for _ in 0..5 {
        let r_ok = client
            .get(format!("http://127.0.0.1:{gw_port}/"))
            .header("Host", "stream.example.com")
            .header("X-Forwarded-For", "203.0.113.5")
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), 200);
    }
    let calls_after = stream_calls.load(Ordering::SeqCst);
    assert!(
        calls_after <= calls_before + 1,
        "stream mode must not issue per-request LAPI calls (before={calls_before}, after={calls_after})"
    );

    // 5. Incremental delta update: delete 203.0.113.10 and ban 203.0.113.5
    stream_phase.store(1, Ordering::SeqCst);
    let mut delta_applied = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let r1 = client
            .get(format!("http://127.0.0.1:{gw_port}/"))
            .header("Host", "stream.example.com")
            .header("X-Forwarded-For", "203.0.113.10")
            .send()
            .await
            .unwrap();
        let r2 = client
            .get(format!("http://127.0.0.1:{gw_port}/"))
            .header("Host", "stream.example.com")
            .header("X-Forwarded-For", "203.0.113.5")
            .send()
            .await
            .unwrap();
        if r1.status() == 200 && r2.status() == 429 {
            delta_applied = true;
            break;
        }
    }
    assert!(
        delta_applied,
        "stream mode must apply incremental deleted/new delta updates"
    );

    // 6. Stream LAPI failure with updateMaxFailure: 0 fails closed
    stream_phase.store(2, Ordering::SeqCst);
    let mut failed_closed = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let r = client
            .get(format!("http://127.0.0.1:{gw_port}/"))
            .header("Host", "stream.example.com")
            .header("X-Forwarded-For", "203.0.113.7")
            .send()
            .await
            .unwrap();
        if r.status() == 429 {
            failed_closed = true;
            break;
        }
    }
    assert!(
        failed_closed,
        "stream mode with updateMaxFailure: 0 must fail closed when LAPI stream fails"
    );

    // 7. Unknown plugin key and remote `@http` local file paths / captchaVerifyUrl all fail closed (500)
    for host in [
        "unknown.example.com",
        "rban.example.com",
        "rcap.example.com",
        "rca.example.com",
        "rverify.example.com",
    ] {
        let r = client
            .get(format!("http://127.0.0.1:{gw_port}/"))
            .header("Host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 500, "host {host} must fail closed with 500");
    }

    let _ = stop_tx.send(());
    let _ = gw_srv.await;
    lapi_srv.abort();
    up_srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_pangolin_crowdsec_captcha_flow_custom_tls_and_fail_closed() {
    use axle::config::ServerConfig;
    use axle::pangolin::traefik_types::TraefikDynamicConfig;
    use axle::pangolin::translator::{translate_pangolin_configs, TranslatorOptions};

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let tmp_dir = std::env::temp_dir().join(format!(
        "axle_cs_captcha_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Generate a custom CA + HTTPS LAPI server cert using rcgen
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);
    let ca_path = tmp_dir.join("lapi-ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();

    let mut srv_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    srv_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let lapi_tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(srv_key.serialize_der().into()),
        )
        .unwrap();
    let lapi_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(lapi_tls_cfg));
    let lapi_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lapi_addr = lapi_listener.local_addr().unwrap();
    let lapi_srv = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = lapi_listener.accept().await else {
                break;
            };
            let acc = lapi_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acc.accept(sock).await else {
                    return;
                };
                let io = hyper_util::rt::TokioIo::new(tls_stream);
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let q = req.uri().query().unwrap_or("");
                        let body = if q.contains("198.51.100.20") || q.contains("198.51.100.22") {
                            r#"[{"id":1,"type":"captcha"}]"#
                        } else if q.contains("198.51.100.21") {
                            // Both captcha and ban -> ban MUST win!
                            r#"[{"id":2,"type":"captcha"},{"id":3,"type":"ban"}]"#
                        } else {
                            "null"
                        };
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                    body.as_bytes(),
                                )))
                                .unwrap(),
                        )
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // Mock Captcha Verify API server
    let verify_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let verify_addr = verify_listener.local_addr().unwrap();
    let verify_srv = tokio::spawn(async move {
        use http_body_util::BodyExt as _;
        loop {
            let Ok((sock, _)) = verify_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(sock);
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let s = String::from_utf8_lossy(&bytes);
                        let ok = s.contains("secret=captcha-secret-key")
                            && s.contains("response=valid-turnstile-token")
                            && s.contains("remoteip=198.51.100.20");
                        let resp_json = if ok {
                            r#"{"success":true}"#
                        } else {
                            r#"{"success":false}"#
                        };
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                    resp_json.as_bytes(),
                                )))
                                .unwrap(),
                        )
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // Mock upstream backend
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = up_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(sock);
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let body = format!(
                            "reached-upstream:{}",
                            req.uri()
                                .path_and_query()
                                .map(|p| p.as_str())
                                .unwrap_or("/")
                        );
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                                .unwrap(),
                        )
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let captcha_html_path = tmp_dir.join("captcha.html");
    std::fs::write(
        &captcha_html_path,
        "<html><body>CUSTOM_CAPTCHA provider={{ .Provider }} key={{ .SiteKey }} next={{ .Redirect }}</body></html>",
    )
    .unwrap();

    let gw_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    let file_yaml = format!(
        r#"
http:
  middlewares:
    cs-captcha:
      plugin:
        crowdsec:
          enabled: true
          crowdsecMode: live
          crowdsecLapiScheme: https
          crowdsecLapiHost: "{lapi_addr}"
          crowdsecLapiKey: "tls-lapi-key"
          crowdsecLapiTLSCertificateAuthorityFile: "{ca_path}"
          forwardedHeadersTrustedIPs:
            - "127.0.0.1/32"
          captchaProvider: turnstile
          captchaSiteKey: "site-<key>&1"
          captchaSecretKey: "captcha-secret-key"
          captchaGracePeriodSeconds: 600
          captchaHTMLFilePath: "{cap_html}"
          captchaVerifyUrl: "http://{verify_addr}/siteverify"
    cs-no-captcha:
      plugin:
        crowdsec:
          enabled: true
          crowdsecMode: live
          crowdsecLapiScheme: https
          crowdsecLapiHost: "{lapi_addr}"
          crowdsecLapiKey: "tls-lapi-key"
          crowdsecLapiTLSCertificateAuthority: |
{ca_indented}
          forwardedHeadersTrustedIPs:
            - "127.0.0.1/32"
  routers:
    captcha-app:
      entryPoints: [web]
      rule: "Host(`cap.example.com`)"
      middlewares: [cs-captcha]
      service: app-svc
    nocap-app:
      entryPoints: [web]
      rule: "Host(`nocap.example.com`)"
      middlewares: [cs-no-captcha]
      service: app-svc
  services:
    app-svc:
      loadBalancer:
        servers:
          - url: "http://{up_addr}"
"#,
        ca_path = ca_path.display(),
        cap_html = captcha_html_path.display(),
        ca_indented = ca_pem
            .lines()
            .map(|l| format!("            {l}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );

    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&file_yaml).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig {
            listen: format!("127.0.0.1:{gw_port}"),
            ..Default::default()
        },
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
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
    let tr = translate_pangolin_configs(&file_cfg, &TraefikDynamicConfig::default(), &opts);
    let state = axle::proxy::l7::GatewayState::from_pangolin(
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

    // 1. Unverified client with `captcha` decision gets 200 HTML challenge with HTML-escaped SiteKey
    let r_chal = client
        .get(format!("http://127.0.0.1:{gw_port}/protected?k=1"))
        .header("Host", "cap.example.com")
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .unwrap();
    assert_eq!(r_chal.status(), 200);
    assert_eq!(r_chal.headers().get("cache-control").unwrap(), "no-store");
    let chal_body = r_chal.text().await.unwrap();
    assert!(chal_body.contains("CUSTOM_CAPTCHA provider=turnstile"));
    assert!(
        chal_body.contains("key=site-&lt;key&gt;&amp;1"),
        "site key must be HTML escaped: {chal_body}"
    );

    // 2. Client with BOTH `captcha` and `ban` gets 403 (`ban` takes precedence over `captcha`)
    let r_ban_wins = client
        .get(format!("http://127.0.0.1:{gw_port}/protected"))
        .header("Host", "cap.example.com")
        .header("X-Forwarded-For", "198.51.100.21")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ban_wins.status(), 403);

    // 3. Invalid captcha token POST returns challenge HTML without Set-Cookie
    let r_bad_tok = client
        .post(format!("http://127.0.0.1:{gw_port}/protected?k=1"))
        .header("Host", "cap.example.com")
        .header("X-Forwarded-For", "198.51.100.20")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("cf-turnstile-response=wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_tok.status(), 200);
    assert!(r_bad_tok.headers().get("set-cookie").is_none());

    // 4. Valid captcha token POST verifies against mock API -> 302 + HttpOnly HMAC-signed cookie
    let r_ok_tok = client
        .post(format!("http://127.0.0.1:{gw_port}/protected?k=1"))
        .header("Host", "cap.example.com")
        .header("X-Forwarded-For", "198.51.100.20")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("cf-turnstile-response=valid-turnstile-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok_tok.status(), 302);
    assert_eq!(
        r_ok_tok.headers().get("location").unwrap(),
        "/protected?k=1"
    );
    let set_cookie = r_ok_tok
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("crowdsec_captcha_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // 5. Subsequent request with valid cookie from SAME IP passes straight to upstream!
    let r_pass = client
        .get(format!("http://127.0.0.1:{gw_port}/protected?k=1"))
        .header("Host", "cap.example.com")
        .header("X-Forwarded-For", "198.51.100.20")
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(r_pass.status(), 200);
    assert_eq!(
        r_pass.text().await.unwrap(),
        "reached-upstream:/protected?k=1"
    );

    // 6. Replaying cookie from a DIFFERENT IP (198.51.100.22) or tampering fails -> challenge HTML!
    let r_wrong_ip = client
        .get(format!("http://127.0.0.1:{gw_port}/protected?k=1"))
        .header("Host", "cap.example.com")
        .header("X-Forwarded-For", "198.51.100.22")
        .header("Cookie", &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(r_wrong_ip.status(), 200);
    assert!(r_wrong_ip.text().await.unwrap().contains("CUSTOM_CAPTCHA"));

    let r_tampered = client
        .get(format!("http://127.0.0.1:{gw_port}/protected?k=1"))
        .header("Host", "cap.example.com")
        .header("X-Forwarded-For", "198.51.100.20")
        .header("Cookie", format!("{cookie_pair}tamper"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_tampered.status(), 200);
    assert!(r_tampered.text().await.unwrap().contains("CUSTOM_CAPTCHA"));

    // 7. Unconfigured captcha + `captcha` decision from HTTPS LAPI (with inline CA PEM) fails closed 403!
    let r_nocap = client
        .get(format!("http://127.0.0.1:{gw_port}/protected"))
        .header("Host", "nocap.example.com")
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nocap.status(), 403);

    let _ = stop_tx.send(());
    let _ = gw_srv.await;
    lapi_srv.abort();
    verify_srv.abort();
    up_srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_pangolin_geoblock_mmdb_allowlist_blacklist_headers_and_isolation() {
    use crate::common::mmdb::build_synthetic_mmdb;
    use axle::config::ServerConfig;
    use axle::pangolin::traefik_types::TraefikDynamicConfig;
    use axle::pangolin::translator::{
        translate_pangolin_configs, translate_pangolin_configs_with_caches, TranslatorOptions,
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "axle_geoblock_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("GeoLite2-Country.mmdb");
    let mmdb_bytes = build_synthetic_mmdb(
        6,
        28,
        &[
            ("203.0.113.0/24".parse().unwrap(), "US"),
            ("198.51.100.0/24".parse().unwrap(), "DE"),
            ("192.0.2.0/24".parse().unwrap(), "CN"),
            ("2001:db8:abcd::/48".parse().unwrap(), "JP"),
        ],
    );
    std::fs::write(&db_path, &mmdb_bytes).unwrap();

    // Upstream echoing X-IPCountry & X-Geoblock-Decision headers
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = up_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(sock);
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let c = req
                            .headers()
                            .get("x-ipcountry")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("<none>");
                        let d = req
                            .headers()
                            .get("x-geoblock-decision")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("<none>");
                        let body = format!("country={c};decision={d}");
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                                .unwrap(),
                        )
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let gw_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    let file_yaml = format!(
        r#"
http:
  middlewares:
    geo-allow:
      plugin:
        geoblock:
          enabled: true
          silentStartUp: true
          allowLocalRequests: true
          countries: ["US"]
          blackListMode: false
          databaseFilePath: "{db}"
          addCountryHeader: true
          ipHeaders: ["CF-Connecting-IP"]
          forwardedHeadersTrustedIPs: ["127.0.0.1/32"]
          forceMonthlyUpdate: true
    geo-block:
      plugin:
        geoBlock:
          enabled: true
          countries: ["CN"]
          blackListMode: true
          defaultAllow: true
          disallowedStatusCode: 451
          databaseFilePath: "{db}"
          addCountryHeader: true
          forwardedHeadersTrustedIPs: ["127.0.0.1/32"]
    geo-edge:
      plugin:
        traefik-geoblock:
          enabled: true
          allowLocalRequests: false
          countries: ["US"]
          databaseFilePath: "{db}"
          ipHeaders: ["CF-Connecting-IP"]
  routers:
    allow-app:
      entryPoints: [web]
      rule: "Host(`allow.geo.example.com`)"
      middlewares: [geo-allow]
      service: echo-svc
    block-app:
      entryPoints: [web]
      rule: "Host(`block.geo.example.com`)"
      middlewares: [geo-block]
      service: echo-svc
    edge-app:
      entryPoints: [web]
      rule: "Host(`edge.geo.example.com`)"
      middlewares: [geo-edge]
      service: echo-svc
  services:
    echo-svc:
      loadBalancer:
        servers:
          - url: "http://{up_addr}"
"#,
        db = db_path.display()
    );

    // Remote `@http` attempting to pass local `databaseFilePath` MUST fail closed with 500!
    let http_json = serde_json::json!({
        "http": {
            "middlewares": {
                "remote-geo": {
                    "plugin": {
                        "geoblock": {
                            "enabled": true,
                            "countries": ["US"],
                            "databaseFilePath": db_path.to_string_lossy()
                        }
                    }
                }
            },
            "routers": {
                "remote-geo-app": {
                    "entryPoints": ["web"],
                    "rule": "Host(`remote.geo.example.com`)",
                    "middlewares": ["remote-geo"],
                    "service": "echo-svc@file"
                }
            }
        }
    });

    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&file_yaml).unwrap();
    let http_cfg: TraefikDynamicConfig = serde_json::from_value(http_json).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig {
            listen: format!("127.0.0.1:{gw_port}"),
            ..Default::default()
        },
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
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

    let tr = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);

    // Verify reload caching reuses the exact same CompiledGeoBlock Arc when DB stamp is unchanged
    let tr2 = translate_pangolin_configs_with_caches(
        &file_cfg,
        &http_cfg,
        &opts,
        Some(&tr.compiled_crowdsecs),
        Some(&tr.compiled_geoblocks),
    );
    let gb1 = tr
        .compiled_geoblocks
        .get(&("file".to_string(), "geo-allow".to_string()))
        .unwrap();
    let gb2 = tr2
        .compiled_geoblocks
        .get(&("file".to_string(), "geo-allow".to_string()))
        .unwrap();
    assert!(
        Arc::ptr_eq(gb1, gb2),
        "GeoBlock reload cache must reuse CompiledGeoBlock when .mmdb stamp is unchanged"
    );

    let state = axle::proxy::l7::GatewayState::from_pangolin(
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

    let client = reqwest::Client::new();

    // 1. Allowlist mode: US allowed, spoofed client X-IPCountry / X-Geoblock-Decision stripped & replaced!
    let r_us = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "allow.geo.example.com")
        .header("CF-Connecting-IP", "203.0.113.5")
        .header("X-IPCountry", "SPOOFED")
        .header("X-Geoblock-Decision", "block")
        .send()
        .await
        .unwrap();
    assert_eq!(r_us.status(), 200);
    assert_eq!(r_us.text().await.unwrap(), "country=US;decision=allow");

    // 2. Allowlist mode: DE blocked with 403 + X-IPCountry: DE + X-Geoblock-Decision: block
    let r_de = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "allow.geo.example.com")
        .header("CF-Connecting-IP", "198.51.100.9")
        .send()
        .await
        .unwrap();
    assert_eq!(r_de.status(), 403);
    assert_eq!(r_de.headers().get("x-ipcountry").unwrap(), "DE");
    assert_eq!(r_de.headers().get("x-geoblock-decision").unwrap(), "block");

    // 3. allowLocalRequests: private IP allowed with X-IPCountry: LOCAL
    let r_local = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "allow.geo.example.com")
        .header("CF-Connecting-IP", "10.20.30.40")
        .send()
        .await
        .unwrap();
    assert_eq!(r_local.status(), 200);
    assert_eq!(
        r_local.text().await.unwrap(),
        "country=LOCAL;decision=allow"
    );

    // 4. Blacklist mode (`geoBlock` alias): CN blocked with custom status 451; JP IPv6 allowed
    let r_cn = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "block.geo.example.com")
        .header("X-Forwarded-For", "192.0.2.88")
        .send()
        .await
        .unwrap();
    assert_eq!(r_cn.status(), 451);

    let r_jp = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "block.geo.example.com")
        .header("X-Forwarded-For", "2001:db8:abcd::42")
        .send()
        .await
        .unwrap();
    assert_eq!(r_jp.status(), 200);
    assert_eq!(r_jp.text().await.unwrap(), "country=JP;decision=allow");

    // 5. Untrusted peer spoofing CF-Connecting-IP (`traefik-geoblock` alias): header ignored -> 403!
    let r_spoof = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "edge.geo.example.com")
        .header("CF-Connecting-IP", "203.0.113.5")
        .send()
        .await
        .unwrap();
    assert_eq!(r_spoof.status(), 403);

    // 6. Remote `@http` specifying local `databaseFilePath` fails closed with 500!
    let r_remote = client
        .get(format!("http://127.0.0.1:{gw_port}/"))
        .header("Host", "remote.geo.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_remote.status(), 500);

    let _ = stop_tx.send(());
    let _ = gw_srv.await;
    up_srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_pangolin_ping_endpoint_admin_api_web_opt_in_and_draining() {
    let (app_addr, _stop_app) = spawn_echo_backend("ping-upstream").await;

    let cfg_json = serde_json::json!({
        "http": {
            "routers": {
                "app-router": {
                    "entryPoints": ["web"],
                    "service": "app-svc",
                    "rule": "Host(`ping.example.com`)"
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
    let (pangolin_addr, _stop_pangolin) = spawn_http_mock(move |_req| {
        let body = serde_json::to_vec(&cfg_json).unwrap();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    // 1. Default (`ping_on_web: false`): /ping is served on admin + traefik-api listeners,
    //    NOT intercepted on the public plain-HTTP web listener (passes through to upstream).
    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(50),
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
        traefik_api: true,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig {
            admin_listen: Some("127.0.0.1:0".into()),
            ..Default::default()
        },
        tls_enabled: false,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: false,
            email: String::new(),
            directory_url: String::new(),
            storage_dir: std::env::temp_dir()
                .join(format!("axle-ping-test-{}", std::process::id())),
            dns_provider: None,
            static_cert_path: None,
            static_key_path: None,
            import_traefik_acme: None,
            ..Default::default()
        },
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };
    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("initial reconciliation");

    let web_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr = web_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();

    let (srv_stop_tx, srv_stop_rx) = watch::channel(false);
    let mut r1 = srv_stop_rx.clone();
    let h1 = Arc::clone(&handles.state_holder);
    let web_task = tokio::spawn(async move {
        let _ = serve_with_listener(web_listener, h1, None, async move {
            let _ = r1.changed().await;
        })
        .await;
    });
    let mut r2 = srv_stop_rx.clone();
    let h2 = Arc::clone(&handles.state_holder);
    let admin_task = tokio::spawn(async move {
        let _ = axle::server::serve_admin_with_listener(admin_listener, h2, async move {
            let _ = r2.changed().await;
        })
        .await;
    });
    let mut r3 = srv_stop_rx;
    let h3 = Arc::clone(&handles.state_holder);
    let api_task = tokio::spawn(async move {
        let _ = axle::server::serve_traefik_api_with_listener(api_listener, h3, async move {
            let _ = r3.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // Admin GET & HEAD /ping -> 200 OK "OK"
    let adm_get = client
        .get(format!("http://{admin_addr}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(adm_get.status(), 200);
    assert_eq!(
        adm_get.headers().get("content-type").unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(adm_get.text().await.unwrap(), "OK");

    let adm_head = client
        .head(format!("http://{admin_addr}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(adm_head.status(), 200);
    assert_eq!(adm_head.headers().get("content-length").unwrap(), "2");
    assert!(adm_head.bytes().await.unwrap().is_empty());

    // Dedicated Traefik API listener GET & HEAD /ping -> 200 OK "OK"
    let api_get = client
        .get(format!("http://{api_addr}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(api_get.status(), 200);
    assert_eq!(api_get.text().await.unwrap(), "OK");

    // Public web listener with `ping_on_web: false` MUST NOT intercept /ping; forwards to upstream!
    let web_pass = client
        .get(format!("http://{web_addr}/ping"))
        .header("Host", "ping.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(web_pass.status(), 200);
    let pass_json: serde_json::Value = web_pass.json().await.unwrap();
    assert_eq!(pass_json["tag"], "ping-upstream");
    assert_eq!(pass_json["path"], "/ping");

    // 2. Flip draining -> admin and Traefik API `/ping` MUST return 503 Service Unavailable
    handles.state_holder.load().metrics.set_draining();
    let adm_drain = client
        .get(format!("http://{admin_addr}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(adm_drain.status(), 503);
    let api_drain = client
        .get(format!("http://{api_addr}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(api_drain.status(), 503);

    let _ = srv_stop_tx.send(true);
    let _ = stop_tx.send(true);
    let _ = tokio::join!(web_task, admin_task, api_task);

    // 3. Opt-in `ping_on_web: true`: plain-HTTP web listener intercepts GET/HEAD /ping BEFORE routing!
    let (stop_tx2, stop_rx2) = watch::channel(false);
    let ctrl_cfg2 = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(50),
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
        ping_on_web: true,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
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
            storage_dir: std::env::temp_dir()
                .join(format!("axle-ping-web-test-{}", std::process::id())),
            dns_provider: None,
            static_cert_path: None,
            static_key_path: None,
            import_traefik_acme: None,
            ..Default::default()
        },
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };
    let handles2 = spawn_pangolin_reconciler(ctrl_cfg2, stop_rx2).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles2.reconciled.notified())
        .await
        .expect("reconciliation 2");

    let web_l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr2 = web_l2.local_addr().unwrap();
    let (srv_stop2_tx, mut srv_stop2_rx) = watch::channel(false);
    let h_web2 = Arc::clone(&handles2.state_holder);
    let web_task2 = tokio::spawn(async move {
        let _ = serve_with_listener(web_l2, h_web2, None, async move {
            let _ = srv_stop2_rx.changed().await;
        })
        .await;
    });

    // Even with Host matching `app-router`, `/ping` is intercepted locally and returns "OK"
    let web_ping = client
        .get(format!("http://{web_addr2}/ping"))
        .header("Host", "ping.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(web_ping.status(), 200);
    assert_eq!(
        web_ping.headers().get("content-type").unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(web_ping.text().await.unwrap(), "OK");

    let web_ping_head = client
        .head(format!("http://{web_addr2}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(web_ping_head.status(), 200);
    assert_eq!(web_ping_head.headers().get("content-length").unwrap(), "2");

    // Draining flips `--ping-on-web` to 503 too
    handles2.state_holder.load().metrics.set_draining();
    let web_ping_drain = client
        .get(format!("http://{web_addr2}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(web_ping_drain.status(), 503);

    let _ = srv_stop2_tx.send(true);
    let _ = stop_tx2.send(true);
    let _ = web_task2.await;
}

#[tokio::test]
async fn test_pangolin_traefik_v3_rest_api_endpoints_filtering_pagination_and_secret_redaction() {
    let (app_addr, _stop_app) = spawn_echo_backend("api-app").await;
    let tcp_port = find_free_tcp_port();
    let udp_port = find_free_udp_port();

    // Static @file config with CrowdSec LAPI key + secret headers
    let tmp_dir = std::env::temp_dir().join(format!(
        "axle-traefik-api-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_file = tmp_dir.join("lapi.key");
    std::fs::write(&key_file, "file-secret-key-contents").unwrap();
    let dyn_cfg_path = tmp_dir.join("dynamic_config.yml");
    std::fs::write(
        &dyn_cfg_path,
        format!(
            r#"
http:
  middlewares:
    crowdsec:
      plugin:
        crowdsec:
          enabled: false
          crowdsecMode: live
          crowdsecLapiHost: "http://lapiuser:lapipass@127.0.0.1:8080"
          crowdsecLapiKey: "super-secret-crowdsec-lapi-key"
          crowdsecLapiKeyFile: "{}"
    secret-hdrs:
      headers:
        customRequestHeaders:
          Authorization: "Bearer super-secret-bearer-token"
          X-Api-Key: "secret-api-key-value"
          X-Safe: "visible-header"
  routers:
    dash-router:
      rule: "Host(`dash.example.com`)"
      service: "dash-service"
      entryPoints:
        - web
      middlewares:
        - crowdsec
        - secret-hdrs
  services:
    dash-service:
      loadBalancer:
        servers:
          - url: "http://admin:dashpass@{app_addr}"
"#,
            key_file.display()
        ),
    )
    .unwrap();

    // Polled @http config with HTTP, TCP, and UDP routers/services
    let polled_cfg = serde_json::json!({
        "http": {
            "middlewares": {
                "add-v1": {
                    "addPrefix": { "prefix": "/v1" }
                }
            },
            "routers": {
                "alpha-router": {
                    "entryPoints": ["web"],
                    "middlewares": ["add-v1"],
                    "service": "alpha-svc",
                    "rule": "Host(`alpha.example.com`)",
                    "priority": 150
                },
                "beta-router": {
                    "entryPoints": ["web"],
                    "middlewares": ["add-v1"],
                    "service": "beta-svc",
                    "rule": "Host(`beta.example.com`) && PathPrefix(`/api`)",
                    "priority": 120
                }
            },
            "services": {
                "alpha-svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{app_addr}") }]
                    }
                },
                "beta-svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{app_addr}") }]
                    }
                }
            }
        },
        "tcp": {
            "routers": {
                "pg-tcp": {
                    "rule": "HostSNI(`*`)",
                    "entryPoints": [format!("tcp-{tcp_port}")],
                    "service": "pg-tcp-svc"
                }
            },
            "services": {
                "pg-tcp-svc": {
                    "loadBalancer": {
                        "servers": [{ "address": app_addr.to_string() }]
                    }
                }
            }
        },
        "udp": {
            "routers": {
                "wg-udp": {
                    "entryPoints": [format!("udp-{udp_port}")],
                    "service": "wg-udp-svc"
                }
            },
            "services": {
                "wg-udp-svc": {
                    "loadBalancer": {
                        "servers": [{ "address": app_addr.to_string() }]
                    }
                }
            }
        }
    });

    let (pangolin_addr, _stop_pangolin) = spawn_http_mock(move |_req| {
        let body = serde_json::to_vec(&polled_cfg).unwrap();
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
        poll_interval: Duration::from_millis(50),
        config_token: None,
        api_base_url: format!("http://{pangolin_addr}/api/v1"),
        dynamic_config_path: Some(dyn_cfg_path),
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
        traefik_api: true,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig {
            listen: "127.0.0.1:8080".into(),
            admin_listen: Some("127.0.0.1:0".into()),
            ..Default::default()
        },
        tls_enabled: false,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: false,
            email: String::new(),
            directory_url: String::new(),
            storage_dir: tmp_dir.join("acme"),
            dns_provider: None,
            static_cert_path: None,
            static_key_path: None,
            import_traefik_acme: None,
            ..Default::default()
        },
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconciliation");

    let admin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_l.local_addr().unwrap();
    let api_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_l.local_addr().unwrap();

    let (srv_stop_tx, srv_stop_rx) = watch::channel(false);
    let mut r1 = srv_stop_rx.clone();
    let h1 = Arc::clone(&handles.state_holder);
    let admin_task = tokio::spawn(async move {
        let _ = axle::server::serve_admin_with_listener(admin_l, h1, async move {
            let _ = r1.changed().await;
        })
        .await;
    });
    let mut r2 = srv_stop_rx;
    let h2 = Arc::clone(&handles.state_holder);
    let api_task = tokio::spawn(async move {
        let _ = axle::server::serve_traefik_api_with_listener(api_l, h2, async move {
            let _ = r2.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // 1. /api/version on BOTH --admin-listen (with --traefik-api) and dedicated --traefik-api-listen
    for base in [format!("http://{admin_addr}"), format!("http://{api_addr}")] {
        let resp = client
            .get(format!("{base}/api/version"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/json"
        );
        let v: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(v["Version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["Codename"], "axle");
        assert!(v["startDate"].as_str().is_some_and(|s| s.ends_with('Z')));
    }

    // 2. HEAD /api/version -> 200 empty body with Content-Length
    let head_v = client
        .head(format!("http://{api_addr}/api/version"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_v.status(), 200);
    assert!(head_v.headers().get("content-length").is_some());
    assert!(head_v.bytes().await.unwrap().is_empty());

    // 3. POST -> 405 Method Not Allowed with Allow: GET, HEAD; unknown item -> 404
    let post_resp = client
        .post(format!("http://{api_addr}/api/version"))
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), 405);
    assert_eq!(post_resp.headers().get("allow").unwrap(), "GET, HEAD");

    let missing_resp = client
        .get(format!("http://{api_addr}/api/http/routers/nope%40http"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), 404);

    // 4. /api/overview
    let ov: serde_json::Value = client
        .get(format!("http://{api_addr}/api/overview"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov["http"]["routers"]["total"], 3);
    assert_eq!(ov["http"]["services"]["total"], 3);
    assert_eq!(ov["http"]["middlewares"]["total"], 3);
    assert_eq!(ov["tcp"]["routers"]["total"], 1);
    assert_eq!(ov["tcp"]["services"]["total"], 1);
    assert_eq!(ov["udp"]["routers"]["total"], 1);
    assert_eq!(ov["udp"]["services"]["total"], 1);
    assert_eq!(ov["features"]["metrics"], "Prometheus");
    assert_eq!(ov["providers"], serde_json::json!(["File", "HTTP"]));

    // 5. /api/entrypoints & /api/entrypoints/{name}
    let eps: Vec<serde_json::Value> = client
        .get(format!("http://{api_addr}/api/entrypoints"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ep_names: Vec<&str> = eps.iter().filter_map(|e| e["name"].as_str()).collect();
    assert!(ep_names.contains(&"web"), "got {ep_names:?}");
    assert!(ep_names.contains(&format!("tcp-{tcp_port}").as_str()));
    assert!(ep_names.contains(&format!("udp-{udp_port}").as_str()));

    let web_ep: serde_json::Value = client
        .get(format!("http://{api_addr}/api/entrypoints/web"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(web_ep["name"], "web");

    // 6. /api/http/routers filtering + pagination + URL-decoded {name}
    let http_only: Vec<serde_json::Value> = client
        .get(format!("http://{api_addr}/api/http/routers?provider=http"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(http_only.len(), 2);

    let search_beta: Vec<serde_json::Value> = client
        .get(format!("http://{api_addr}/api/http/routers?search=beta"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_beta.len(), 1);
    assert_eq!(search_beta[0]["name"], "beta-router@http");

    let by_mw: Vec<serde_json::Value> = client
        .get(format!(
            "http://{api_addr}/api/http/routers?middlewareName=add-v1%40http"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(by_mw.len(), 2);

    let page1_resp = client
        .get(format!(
            "http://{api_addr}/api/http/routers?page=1&per_page=2"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(page1_resp.headers().get("x-next-page").unwrap(), "2");
    let page1: Vec<serde_json::Value> = page1_resp.json().await.unwrap();
    assert_eq!(page1.len(), 2);

    let page2_resp = client
        .get(format!(
            "http://{api_addr}/api/http/routers?page=2&per_page=2"
        ))
        .send()
        .await
        .unwrap();
    assert!(page2_resp.headers().get("x-next-page").is_none());
    let page2: Vec<serde_json::Value> = page2_resp.json().await.unwrap();
    assert_eq!(page2.len(), 1);

    let single_router: serde_json::Value = client
        .get(format!(
            "http://{api_addr}/api/http/routers/alpha-router%40http"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(single_router["name"], "alpha-router@http");
    assert_eq!(single_router["service"], "alpha-svc@http");
    assert_eq!(single_router["priority"], 150);

    // 7. /api/http/services & {name} including `serverStatus`
    let svc_item: serde_json::Value = client
        .get(format!(
            "http://{api_addr}/api/http/services/alpha-svc%40http"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(svc_item["name"], "alpha-svc@http");
    assert_eq!(svc_item["serverStatus"][format!("http://{app_addr}")], "UP");
    assert_eq!(svc_item["usedBy"], serde_json::json!(["alpha-router@http"]));

    // 8. /api/http/middlewares & {name} including `usedBy`
    let add_v1: serde_json::Value = client
        .get(format!(
            "http://{api_addr}/api/http/middlewares/add-v1%40http"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        add_v1["usedBy"],
        serde_json::json!(["alpha-router@http", "beta-router@http"])
    );

    // 9. TCP & UDP routers/services endpoints
    let tcp_r: serde_json::Value = client
        .get(format!("http://{api_addr}/api/tcp/routers/pg-tcp%40http"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tcp_r["service"], "pg-tcp-svc@http");
    let tcp_s: serde_json::Value = client
        .get(format!(
            "http://{api_addr}/api/tcp/services/pg-tcp-svc%40http"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tcp_s["usedBy"], serde_json::json!(["pg-tcp@http"]));

    let udp_r: serde_json::Value = client
        .get(format!("http://{api_addr}/api/udp/routers/wg-udp%40http"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(udp_r["service"], "wg-udp-svc@http");
    let udp_s: serde_json::Value = client
        .get(format!(
            "http://{api_addr}/api/udp/services/wg-udp-svc%40http"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(udp_s["usedBy"], serde_json::json!(["wg-udp@http"]));

    // 10. SECURITY CRITICAL: Verify ALL secrets are redacted in `/api/rawdata` AND `/api/http/middlewares`
    let rawdata_text = client
        .get(format!("http://{api_addr}/api/rawdata"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let mws_text = client
        .get(format!("http://{api_addr}/api/http/middlewares"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for secret in [
        "super-secret-crowdsec-lapi-key",
        "file-secret-key-contents",
        "lapipass",
        "super-secret-bearer-token",
        "secret-api-key-value",
        "dashpass",
    ] {
        assert!(
            !rawdata_text.contains(secret),
            "secret '{secret}' leaked into /api/rawdata!"
        );
        assert!(
            !mws_text.contains(secret),
            "secret '{secret}' leaked into /api/http/middlewares!"
        );
    }
    assert!(rawdata_text.contains("[REDACTED]"));
    assert!(mws_text.contains("[REDACTED]"));
    assert!(mws_text.contains("visible-header"));

    let _ = srv_stop_tx.send(true);
    let _ = stop_tx.send(true);
    let _ = tokio::join!(admin_task, api_task);
    handles.l4_manager.shutdown_all();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_pangolin_traefik_prometheus_metrics_certs_and_reload_pruning() {
    let (app_addr, _stop_app) = spawn_echo_backend("metrics-backend").await;

    // Generate a static self-signed cert via rcgen so AcmeManager has an active cert for
    // `traefik_tls_certs_not_after{cn, sans}`!
    let tmp_dir = std::env::temp_dir().join(format!(
        "axle-traefik-metrics-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let mut cert_params =
        rcgen::CertificateParams::new(vec!["m1.example.com".into(), "m2.example.com".into()])
            .unwrap();
    cert_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "m1.example.com");
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = cert_params.self_signed(&key_pair).unwrap();
    let cert_path = tmp_dir.join("static.crt");
    let key_path = tmp_dir.join("static.key");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();

    let cfg_v1 = serde_json::json!({
        "http": {
            "routers": {
                "r1": {
                    "entryPoints": ["web"],
                    "service": "s1",
                    "rule": "Host(`m1.example.com`)"
                },
                "r2": {
                    "entryPoints": ["web"],
                    "service": "s2",
                    "rule": "Host(`m2.example.com`)"
                }
            },
            "services": {
                "s1": {
                    "loadBalancer": { "servers": [{ "url": format!("http://{app_addr}") }] }
                },
                "s2": {
                    "loadBalancer": { "servers": [{ "url": format!("http://{app_addr}") }] }
                }
            }
        }
    });
    let shared_cfg = Arc::new(RwLock::new(cfg_v1));
    let mock_cfg = Arc::clone(&shared_cfg);
    let (pangolin_addr, _stop_pangolin) = spawn_http_mock(move |_req| {
        let body = serde_json::to_vec(&*mock_cfg.read()).unwrap();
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
        poll_interval: Duration::from_millis(50),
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
        traefik_api: true,
        traefik_api_listen: None,
        traefik_metrics: true,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig {
            admin_listen: Some("127.0.0.1:0".into()),
            ..Default::default()
        },
        tls_enabled: true,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: true,
            email: String::new(),
            directory_url: String::new(),
            storage_dir: tmp_dir.join("acme"),
            dns_provider: None,
            static_cert_path: Some(cert_path),
            static_key_path: Some(key_path),
            import_traefik_acme: None,
            ..Default::default()
        },
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconciliation v1");

    let web_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr = web_l.local_addr().unwrap();
    let admin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_l.local_addr().unwrap();
    let api_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_l.local_addr().unwrap();

    let (srv_stop_tx, srv_stop_rx) = watch::channel(false);
    let mut r1 = srv_stop_rx.clone();
    let h1 = Arc::clone(&handles.state_holder);
    let web_task = tokio::spawn(async move {
        let _ = serve_with_listener(web_l, h1, None, async move {
            let _ = r1.changed().await;
        })
        .await;
    });
    let mut r2 = srv_stop_rx.clone();
    let h2 = Arc::clone(&handles.state_holder);
    let admin_task = tokio::spawn(async move {
        let _ = axle::server::serve_admin_with_listener(admin_l, h2, async move {
            let _ = r2.changed().await;
        })
        .await;
    });
    let mut r3 = srv_stop_rx;
    let h3 = Arc::clone(&handles.state_holder);
    let api_task = tokio::spawn(async move {
        let _ = axle::server::serve_traefik_api_with_listener(api_l, h3, async move {
            let _ = r3.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // Send traffic through r1@http and r2@http
    let resp1 = client
        .get(format!("http://{web_addr}/hello"))
        .header("Host", "m1.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), 200);
    let resp2 = client
        .get(format!("http://{web_addr}/world"))
        .header("Host", "m2.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 200);

    // Scrape `/__metrics` on admin, `/metrics` on admin, and `/metrics` on `--traefik-api-listen`
    for url in [
        format!("http://{admin_addr}/__metrics"),
        format!("http://{admin_addr}/metrics"),
        format!("http://{api_addr}/metrics"),
    ] {
        let resp = client.get(&url).send().await.unwrap();
        assert_eq!(resp.status(), 200, "url={url}");
        let body = resp.text().await.unwrap();
        assert!(
            body.contains("axle_http_requests_total "),
            "missing axle_* on {url}"
        );
        assert!(
            body.contains(
                "traefik_entrypoint_requests_total{code=\"200\",entrypoint=\"web\",method=\"GET\",protocol=\"http\"} 2\n"
            ),
            "missing entrypoint counter on {url}:\n{body}"
        );
        assert!(
            body.contains(
                "traefik_router_requests_total{code=\"200\",method=\"GET\",protocol=\"http\",router=\"r1@http\",service=\"s1@http\"} 1\n"
            ),
            "missing r1 router counter on {url}:\n{body}"
        );
        assert!(
            body.contains(
                "traefik_router_requests_total{code=\"200\",method=\"GET\",protocol=\"http\",router=\"r2@http\",service=\"s2@http\"} 1\n"
            ),
            "missing r2 router counter on {url}:\n{body}"
        );
        assert!(
            body.contains(
                "traefik_service_requests_total{code=\"200\",method=\"GET\",protocol=\"http\",service=\"s1@http\"} 1\n"
            ),
            "missing s1 service counter on {url}:\n{body}"
        );
        assert!(
            body.contains(
                "traefik_router_request_duration_seconds_bucket{code=\"200\",method=\"GET\",protocol=\"http\",router=\"r1@http\",service=\"s1@http\",le=\"+Inf\"} 1\n"
            ),
            "missing duration bucket on {url}:\n{body}"
        );
        assert!(
            body.contains("traefik_open_connections{entrypoint=\"web\",protocol=\"tcp\"} "),
            "missing open connections gauge on {url}:\n{body}"
        );
        assert!(
            body.contains("traefik_config_reloads_total 1\n"),
            "missing config reloads total on {url}:\n{body}"
        );
        assert!(
            body.contains("traefik_config_last_reload_success "),
            "missing last reload success on {url}:\n{body}"
        );
        assert!(
            body.contains(
                "traefik_tls_certs_not_after{cn=\"m1.example.com\",sans=\"m1.example.com,m2.example.com\"} "
            ),
            "missing TLS cert expiry gauge on {url}:\n{body}"
        );
    }

    // Hot-reload removing r2/s2 -> reload counter increments to 2 AND r2/s2 metrics are pruned!
    *shared_cfg.write() = serde_json::json!({
        "http": {
            "routers": {
                "r1": {
                    "entryPoints": ["web"],
                    "service": "s1",
                    "rule": "Host(`m1.example.com`)"
                }
            },
            "services": {
                "s1": {
                    "loadBalancer": { "servers": [{ "url": format!("http://{app_addr}") }] }
                }
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconciliation v2");

    let after_metrics = client
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        after_metrics.contains("traefik_config_reloads_total 2\n"),
        "expected reload count 2, got:\n{after_metrics}"
    );
    assert!(after_metrics.contains("router=\"r1@http\""));
    assert!(
        !after_metrics.contains("router=\"r2@http\""),
        "removed router r2@http must be pruned on reload:\n{after_metrics}"
    );
    assert!(
        !after_metrics.contains("service=\"s2@http\""),
        "removed service s2@http must be pruned on reload:\n{after_metrics}"
    );

    let _ = srv_stop_tx.send(true);
    let _ = stop_tx.send(true);
    let _ = tokio::join!(web_task, admin_task, api_task);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_client_abort_499_logging_and_crowdsec_appsec_body_io_hardening() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "axle-pangolin-abort-499-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let dyn_path = tmp_dir.join("dynamic_config.yml");
    let access_log_path = tmp_dir.join("access.log");

    let slow_entered = Arc::new(tokio::sync::Notify::new());
    let slow_entered_srv = Arc::clone(&slow_entered);
    let (up_addr, _up_stop) = spawn_http_mock(move |req| {
        let entered = Arc::clone(&slow_entered_srv);
        async move {
            if req.uri().path() == "/slow" {
                entered.notify_one();
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"ok")))
                .unwrap()
        }
    })
    .await;

    let (appsec_addr, _appsec_stop) = spawn_http_mock(|req| async move {
        let _ = req.into_body().collect().await;
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;

    let dyn_yaml = format!(
        r#"
http:
  middlewares:
    crowdsec:
      plugin:
        crowdsec:
          enabled: true
          crowdsecMode: appsec
          crowdsecLapiKey: "test-appsec-key"
          crowdsecAppsecEnabled: true
          crowdsecAppsecHost: "{appsec_addr}"
          crowdsecAppsecBodyLimit: 1048576
          crowdsecAppsecUnreadableBodyBlock: true
"#
    );
    std::fs::write(&dyn_path, dyn_yaml).unwrap();

    let api_json = serde_json::json!({
        "http": {
            "routers": {
                "abort-app": {
                    "rule": "Host(`abort.example.com`)",
                    "service": "abort-svc",
                    "entryPoints": ["web"]
                }
            },
            "services": {
                "abort-svc": {
                    "loadBalancer": {
                        "servers": [{"url": format!("http://{up_addr}")}]
                    }
                }
            }
        }
    });
    let (api_addr, _api_stop) = spawn_http_mock(move |_req| {
        let payload = api_json.to_string();
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(payload)))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{api_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_secs(60),
        config_token: None,
        api_base_url: format!("http://{api_addr}"),
        dynamic_config_path: Some(dyn_path),
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec!["crowdsec@file".into()],
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: Some(access_log_path.clone()),
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: true,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig {
            timeout: Duration::from_secs(30),
            write_timeout: Duration::from_millis(250),
            metrics_enabled: true,
            ..Default::default()
        },
        tls_enabled: false,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: false,
            email: String::new(),
            directory_url: String::new(),
            storage_dir: tmp_dir.join("acme"),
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
        .expect("reconciled");

    let web_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr = web_l.local_addr().unwrap();
    let admin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_l.local_addr().unwrap();

    let (srv_stop_tx, srv_stop_rx) = watch::channel(false);
    let mut r1 = srv_stop_rx.clone();
    let h1 = Arc::clone(&handles.state_holder);
    let web_task = tokio::spawn(async move {
        let _ = serve_with_listener(web_l, h1, None, async move {
            let _ = r1.changed().await;
        })
        .await;
    });
    let mut r2 = srv_stop_rx;
    let h2 = Arc::clone(&handles.state_holder);
    let admin_task = tokio::spawn(async move {
        let _ = axle::server::serve_admin_with_listener(admin_l, h2, async move {
            let _ = r2.changed().await;
        })
        .await;
    });

    // Helper to poll access log JSON lines until predicate matches.
    let wait_for_log = |path: &str, expected_status: u64| {
        let log_path = access_log_path.clone();
        let expected_path = path.to_string();
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                if let Ok(text) = std::fs::read_to_string(&log_path) {
                    for line in text.lines().filter(|l| !l.trim().is_empty()) {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                            if v["RequestPath"] == expected_path
                                && v["DownstreamStatus"] == expected_status
                            {
                                return v;
                            }
                        }
                    }
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for access log entry path={expected_path} status={expected_status}; log:\n{}",
                    std::fs::read_to_string(&log_path).unwrap_or_default()
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    };

    // 1. Client disconnects while waiting on slow upstream -> 499 logged with matched RouterName
    {
        let mut stream = TcpStream::connect(web_addr).await.unwrap();
        stream
            .write_all(b"GET /slow HTTP/1.1\r\nHost: abort.example.com\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), slow_entered.notified())
            .await
            .expect("upstream received /slow");
        drop(stream);
    }
    let slow_log = wait_for_log("/slow", 499).await;
    assert_eq!(slow_log["RouterName"], "abort-app@http");
    assert_eq!(slow_log["RequestMethod"], "GET");

    // 2. Client disconnects mid-body during CrowdSec AppSec read (unreadableBodyBlock: true) ->
    //    must log 499 (NEVER 403 ban)
    {
        let mut stream = TcpStream::connect(web_addr).await.unwrap();
        stream
            .write_all(
                b"POST /abort-body HTTP/1.1\r\nHost: abort.example.com\r\nContent-Length: 100000\r\n\r\npartial-payload",
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let mut resp_buf = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut resp_buf)).await;
        let resp_text = String::from_utf8_lossy(&resp_buf);
        assert!(
            !resp_text.starts_with("HTTP/1.1 403"),
            "client disconnect must never trigger 403 AppSec ban, got: {resp_text}"
        );
    }
    let abort_body_log = wait_for_log("/abort-body", 499).await;
    assert_eq!(abort_body_log["RouterName"], "abort-app@http");

    // 3. Client stalls mid-body during CrowdSec AppSec read -> 408 within write_timeout (250ms),
    //    not hanging for 30s endpoint timeout and not returning 403 ban
    {
        let mut stream = TcpStream::connect(web_addr).await.unwrap();
        let started = std::time::Instant::now();
        stream
            .write_all(
                b"POST /stall-body HTTP/1.1\r\nHost: abort.example.com\r\nContent-Length: 100000\r\n\r\nhello",
            )
            .await
            .unwrap();
        let mut resp_buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut resp_buf))
            .await
            .expect("stalled body must time out before 3s")
            .unwrap();
        let resp_text = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(
            resp_text.starts_with("HTTP/1.1 408"),
            "expected 408 Request Timeout on stalled body, got: {resp_text}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "expected ~250ms write_timeout, elapsed={:?}",
            started.elapsed()
        );
    }
    let stall_log = wait_for_log("/stall-body", 408).await;
    assert_eq!(stall_log["RouterName"], "abort-app@http");

    // 4. Malformed chunked body with crowdsecAppsecUnreadableBodyBlock: true -> still 403 ban
    {
        let mut stream = TcpStream::connect(web_addr).await.unwrap();
        stream
            .write_all(
                b"POST /malformed-body HTTP/1.1\r\nHost: abort.example.com\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\n",
            )
            .await
            .unwrap();
        let mut resp_buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut resp_buf))
            .await
            .expect("malformed body response")
            .unwrap();
        let resp_text = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(
            resp_text.starts_with("HTTP/1.1 403"),
            "expected 403 ban on malformed chunked body, got: {resp_text}"
        );
    }
    let _ = wait_for_log("/malformed-body", 403).await;

    // 5. Verify metrics recorded 499 on abort-app@http router and in_flight returned to 0
    let metrics_body = reqwest::Client::new()
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_body.contains(
            "traefik_router_requests_total{code=\"499\",method=\"GET\",protocol=\"http\",router=\"abort-app@http\",service=\"abort-svc@http\"} 1\n"
        ),
        "missing 499 GET router metric:\n{metrics_body}"
    );
    assert!(
        metrics_body.contains("axle_http_in_flight_requests 0\n"),
        "in_flight gauge must return to 0 after client aborts:\n{metrics_body}"
    );

    let _ = srv_stop_tx.send(true);
    let _ = stop_tx.send(true);
    let _ = tokio::join!(web_task, admin_task);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn pangolin_strip_prefix_swr_refresh_and_host_rate_limit_normalization() {
    use axle::config::compiled::{CompiledPangolinEndpoint, CompiledPathOp};
    use axle::config::GatewayConfig;
    use axle::pangolin::rule::TraefikRule;
    use axle::proxy::l7::GatewayState;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let swr_paths = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let agg_paths = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let hits = Arc::new(AtomicUsize::new(0));
    let swr_bg = Arc::clone(&swr_paths);
    let agg_bg = Arc::clone(&agg_paths);
    let hits_bg = Arc::clone(&hits);

    let backend_addr = spawn_mock_http(move |req| {
        let swr_paths = Arc::clone(&swr_bg);
        let agg_paths = Arc::clone(&agg_bg);
        let hits = Arc::clone(&hits_bg);
        async move {
            let p = req.uri().path().to_string();
            let n = if p == "/users" {
                agg_paths.lock().await.push(p);
                0
            } else {
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                swr_paths.lock().await.push(p);
                n
            };
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .header("cache-control", "public, max-age=1")
                .body(full_body(format!(r#"{{"hit":{n}}}"#)))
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
  - path: "/v1/{{*rest}}"
    method: "GET"
    cache_ttl: "100ms"
    cache_stale_while_revalidate: "5s"
    backends:
      - hosts: ["http://{backend_addr}"]
  - path: "/agg/{{*rest}}"
    method: "GET"
    output_encoding: json
    backends:
      - hosts: ["http://{backend_addr}"]
        group: "data"
  - path: "/rl"
    method: "GET"
    rate_limit:
      per_second: 0.1
      burst: 1
      strategy: ip
    backends:
      - hosts: ["http://{backend_addr}"]
"#
    );
    let cfg = GatewayConfig::from_yaml_str(&yaml).expect("valid yaml");
    let extras = vec![
        Some(CompiledPangolinEndpoint {
            router_name: "swr-strip@http".into(),
            service_name: "svc@http".into(),
            path_ops: vec![CompiledPathOp::StripPrefix(vec!["/v1".into()]).into()],
            ..Default::default()
        }),
        Some(CompiledPangolinEndpoint {
            router_name: "agg-strip@http".into(),
            service_name: "svc@http".into(),
            path_ops: vec![CompiledPathOp::StripPrefix(vec!["/agg".into()]).into()],
            ..Default::default()
        }),
        Some(CompiledPangolinEndpoint {
            router_name: "host-rl@http".into(),
            service_name: "svc@http".into(),
            rate_limit_use_host: true,
            ..Default::default()
        }),
    ];
    let route_specs = vec![
        (
            "swr-strip@http".into(),
            TraefikRule::parse("PathPrefix(`/v1`)").unwrap(),
            10,
            None,
        ),
        (
            "agg-strip@http".into(),
            TraefikRule::parse("PathPrefix(`/agg`)").unwrap(),
            10,
            None,
        ),
        (
            "host-rl@http".into(),
            TraefikRule::parse("Path(`/rl`)").unwrap(),
            10,
            None,
        ),
    ];

    let state = GatewayState::from_pangolin(&cfg, extras, route_specs, None, None, None)
        .expect("pangolin state");
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axle::server::serve_with_listener(listener, holder, None, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });
    let base_url = format!("http://{gw_addr}");
    let client = reqwest::Client::new();

    // 1. SWR cache: r1 populates cache (hit 1), r2 serves stale (still hit 1) and triggers async
    //    SWR refresh on stripped `/items`, and subsequent requests observe the refreshed entry (hit 2).
    let r1 = client
        .get(format!("{base_url}/v1/items"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.text().await.unwrap(), r#"{"hit":1}"#);
    tokio::time::sleep(Duration::from_millis(160)).await;
    let r2 = client
        .get(format!("{base_url}/v1/items"))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(
        r2.text().await.unwrap(),
        r#"{"hit":1}"#,
        "r2 must serve the stale cached body while triggering background SWR refresh"
    );
    // Poll until the async SWR background fetch commits `{"hit":2}` into the cache.
    let swr_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let r_check = client
            .get(format!("{base_url}/v1/items"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_check.status(), 200);
        let body = r_check.text().await.unwrap();
        if body != r#"{"hit":1}"# {
            assert!(
                body.starts_with(r#"{"hit":"#),
                "unexpected refreshed SWR body: {body}"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < swr_deadline,
            "timed out waiting for background SWR refresh to populate cache"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    {
        let paths = swr_paths.lock().await;
        assert!(
            paths.len() >= 2,
            "expected initial fetch + SWR background refresh, got {:?}",
            *paths
        );
        assert!(
            paths.iter().all(|p| p == "/items"),
            "both initial request and SWR background refresh must preserve stripped path '/items', got {:?}",
            *paths
        );
    }

    // 2. JSON aggregate mode must also forward stripped effective_path `/users`
    let agg_resp = client
        .get(format!("{base_url}/agg/users"))
        .send()
        .await
        .unwrap();
    assert_eq!(agg_resp.status(), 200);
    let agg_body = agg_resp.text().await.unwrap();
    assert!(
        agg_body.contains("\"data\""),
        "expected grouped JSON aggregate body, got: {agg_body}"
    );
    {
        let paths = agg_paths.lock().await;
        assert_eq!(
            paths.as_slice(),
            &["/users"],
            "JSON aggregate mode must forward stripped effective_path '/users'"
        );
    }

    // 3. rate_limit_use_host normalizes case, strips :port, and RFC 5952-canonicalizes IPv6 hosts
    let rl1 = client
        .get(format!("{base_url}/rl"))
        .header("host", "App.Example.COM:443")
        .send()
        .await
        .unwrap();
    assert_eq!(rl1.status(), 200);
    let rl2 = client
        .get(format!("{base_url}/rl"))
        .header("host", "app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(
        rl2.status(),
        429,
        "Host 'App.Example.COM:443' and 'app.example.com' must share the same rate_limit_use_host bucket"
    );
    let rl_v6_1 = client
        .get(format!("{base_url}/rl"))
        .header("host", "[::1]:443")
        .send()
        .await
        .unwrap();
    assert_eq!(rl_v6_1.status(), 200);
    let rl_v6_2 = client
        .get(format!("{base_url}/rl"))
        .header("host", "[0:0:0:0:0:0:0:1]")
        .send()
        .await
        .unwrap();
    assert_eq!(
        rl_v6_2.status(),
        429,
        "IPv6 variants '[::1]:443' and '[0:0:0:0:0:0:0:1]' must canonicalize to the same rate_limit_use_host bucket"
    );

    let _ = shutdown_tx.send(());
}
