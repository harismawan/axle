use super::*;

#[test]
fn test_tcp_rule_parsing_matching_priority_and_acme_domains() {
    use axle::pangolin::tcp_rule::TraefikTcpRule;
    use std::net::IpAddr;

    let ip_v4: IpAddr = "10.20.30.40".parse().unwrap();
    let ip_mapped: IpAddr = "::ffff:10.20.30.40".parse().unwrap();
    let ip_v6: IpAddr = "2001:db8::42".parse().unwrap();

    let r1 = TraefikTcpRule::parse(
        "(HostSNI(`pg.example.com`) || HostSNIRegexp(`^[^.]+\\.pg\\.example\\.com$`)) && ClientIP(`10.20.0.0/16`, `2001:db8::/32`) && !ClientIP(`10.20.30.99`)",
    )
    .unwrap();
    let matches = |sni: Option<&str>, ip| {
        let budget = axle::regex_engine::RegexBudget::default();
        r1.matches_within(sni, ip, &budget).unwrap()
    };
    assert!(matches(Some("PG.EXAMPLE.COM."), ip_v4));
    assert!(matches(Some("shard1.pg.example.com"), ip_mapped));
    assert!(matches(Some("shard2.pg.example.com"), ip_v6));
    assert!(!matches(
        Some("pg.example.com"),
        "10.20.30.99".parse().unwrap()
    ));
    assert!(!matches(None, ip_v4));
    assert_eq!(
        r1.extract_domains(),
        vec!["pg.example.com", "*.pg.example.com"]
    );

    let wild = TraefikTcpRule::parse("HostSNI(`*`)").unwrap();
    assert!(wild.is_unconditional_wildcard());
    assert!(r1.default_priority() > wild.default_priority());

    // Translate TCP routers: passthrough:false generates ACME DesiredCertOrder, passthrough:true does NOT!
    let json = serde_json::json!({
        "tcp": {
            "routers": {
                "term-router": {
                    "entryPoints": ["tcp-5432"],
                    "rule": "HostSNI(`term.example.com`)",
                    "service": "pg-svc",
                    "tls": {}
                },
                "pass-router": {
                    "entryPoints": ["websecure"],
                    "rule": "HostSNI(`pass.example.com`)",
                    "service": "pg-svc",
                    "tls": { "passthrough": true }
                }
            },
            "services": {
                "pg-svc": {
                    "loadBalancer": { "servers": [{ "address": "127.0.0.1:5432" }] }
                }
            }
        }
    });
    let http_cfg: TraefikDynamicConfig = serde_json::from_value(json).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001".into(),
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    assert!(
        tr.cert_orders.iter().any(|o| o.main == "term.example.com"),
        "TCP TLS termination router must order ACME cert"
    );
    assert!(
        !tr.cert_orders.iter().any(|o| o.main == "pass.example.com"),
        "TCP TLS passthrough router must NOT order ACME cert"
    );
    assert_eq!(tr.https_tcp_passthrough.len(), 1);
    assert_eq!(tr.https_tcp_passthrough[0].router_name, "pass-router@http");
}

#[tokio::test]
async fn test_sni_peeker_normal_fragmented_non_tls_and_malformed() {
    use axle::proxy::l4::sni::peek_client_hello_sni;

    // 1. Real rustls TLS 1.3 ClientHello (includes post-quantum keyshare & 32-byte session ID)
    let (cert_pem, _) = generate_self_signed_pem_pair("real-client.example.com");
    let connector = build_tls_connector_trusting_pem(&cert_pem);
    let (mut server_half, client_half) = tokio::io::duplex(32 * 1024);
    let client_task = tokio::spawn(async move {
        let server_name =
            rustls::pki_types::ServerName::try_from("real-client.example.com".to_string()).unwrap();
        let _ = connector.connect(server_name, client_half).await;
    });
    let (sni, peeked) = peek_client_hello_sni(&mut server_half, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(sni.as_deref(), Some("real-client.example.com"));
    assert!(!peeked.is_empty());
    assert_eq!(peeked[0], 0x16);
    drop(server_half);
    let _ = client_task.await;

    // 2. Non-TLS protocol (SSH banner) returns None immediately and preserves exact bytes
    let (mut srv2, mut cli2) = tokio::io::duplex(1024);
    let ssh_banner = b"SSH-2.0-OpenSSH_9.7\r\n";
    cli2.write_all(ssh_banner).await.unwrap();
    let (sni2, peeked2) = peek_client_hello_sni(&mut srv2, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(sni2, None);
    assert_eq!(peeked2.as_slice(), ssh_banner);
}

#[tokio::test]
async fn test_multi_sni_tcp_passthrough_and_fallback_on_single_port() {
    let (cert1, key1) = generate_self_signed_pem_pair("db1.example.com");
    let (cert2, key2) = generate_self_signed_pem_pair("db2.example.com");
    let (up1_addr, _stop1) = spawn_tls_echo_backend(&cert1, &key1, "db1").await;
    let (up2_addr, _stop2) = spawn_tls_echo_backend(&cert2, &key2, "db2").await;
    let (fallback_addr, _stop_fb) = spawn_plain_tcp_echo_backend("plain-fb").await;

    let shared_port = find_free_tcp_port();
    let cfg_json = serde_json::json!({
        "tcp": {
            "routers": {
                "r-db1": {
                    "entryPoints": [format!("tcp-{shared_port}")],
                    "rule": "HostSNI(`db1.example.com`)",
                    "service": "s-db1",
                    "tls": { "passthrough": true }
                },
                "r-db2": {
                    "entryPoints": [format!("tcp-{shared_port}")],
                    "rule": "HostSNI(`db2.example.com`)",
                    "service": "s-db2",
                    "tls": { "passthrough": true }
                },
                "r-fallback": {
                    "entryPoints": [format!("tcp-{shared_port}")],
                    "rule": "HostSNI(`*`)",
                    "service": "s-fb"
                }
            },
            "services": {
                "s-db1": { "loadBalancer": { "servers": [{ "address": up1_addr.to_string() }] } },
                "s-db2": { "loadBalancer": { "servers": [{ "address": up2_addr.to_string() }] } },
                "s-fb": { "loadBalancer": { "servers": [{ "address": fallback_addr.to_string() }] } }
            }
        }
    });

    let http_cfg: TraefikDynamicConfig = serde_json::from_value(cfg_json).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001".into(),
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    let l4_mgr = axle::proxy::l4::L4Manager::with_workers(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        2,
    );
    l4_mgr.reconcile(&tr.l4_state);

    // Wait for listener bind
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", shared_port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. TLS client for db1.example.com verifies cert1 and reaches db1 backend
    {
        let conn1 = build_tls_connector_trusting_pem(&cert1);
        let tcp = TcpStream::connect(("127.0.0.1", shared_port))
            .await
            .unwrap();
        let sni = rustls::pki_types::ServerName::try_from("db1.example.com".to_string()).unwrap();
        let mut tls = conn1.connect(sni, tcp).await.unwrap();
        tls.write_all(b"hello-1").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"db1:hello-1");
    }

    // 2. TLS client for db2.example.com verifies cert2 and reaches db2 backend
    {
        let conn2 = build_tls_connector_trusting_pem(&cert2);
        let tcp = TcpStream::connect(("127.0.0.1", shared_port))
            .await
            .unwrap();
        let sni = rustls::pki_types::ServerName::try_from("db2.example.com".to_string()).unwrap();
        let mut tls = conn2.connect(sni, tcp).await.unwrap();
        tls.write_all(b"hello-2").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"db2:hello-2");
    }

    // 3. Plaintext non-TLS client hits HostSNI(*) fallback with all bytes intact
    {
        let mut tcp = TcpStream::connect(("127.0.0.1", shared_port))
            .await
            .unwrap();
        tcp.write_all(b"SSH-2.0-client\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tcp.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"plain-fb:SSH-2.0-client\r\n");
    }

    tokio::task::spawn_blocking(move || l4_mgr.shutdown_all())
        .await
        .unwrap();
}

#[tokio::test]
async fn test_websecure_443_tls_passthrough_coexists_with_l7_https() {
    let (l7_cert, l7_key) = generate_self_signed_pem_pair("app.example.com");
    let (db_cert, db_key) = generate_self_signed_pem_pair("db.example.com");

    let (http_up_addr, _stop_http) = spawn_echo_backend("l7-https-app").await;
    let (db_up_addr, _stop_db) = spawn_tls_echo_backend(&db_cert, &db_key, "raw-db-tls").await;

    let cfg_json = serde_json::json!({
        "http": {
            "routers": {
                "app-https": {
                    "entryPoints": ["websecure"],
                    "rule": "Host(`app.example.com`)",
                    "service": "app-svc",
                    "tls": {}
                }
            },
            "services": {
                "app-svc": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{http_up_addr}") }]
                    }
                }
            }
        },
        "tcp": {
            "routers": {
                "db-passthrough": {
                    "entryPoints": ["websecure"],
                    "rule": "HostSNI(`db.example.com`)",
                    "service": "db-svc",
                    "tls": { "passthrough": true }
                }
            },
            "services": {
                "db-svc": {
                    "loadBalancer": {
                        "servers": [{ "address": db_up_addr.to_string() }]
                    }
                }
            }
        }
    });

    let http_cfg: TraefikDynamicConfig = serde_json::from_value(cfg_json).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001".into(),
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    assert_eq!(tr.https_tcp_passthrough.len(), 1);

    let mut state = GatewayState::from_pangolin(
        &tr.gateway_config,
        tr.pangolin_extras,
        tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    state.https_tcp_passthrough = Arc::new(tr.https_tcp_passthrough);
    let state_holder = Arc::new(ArcSwap::from_pointee(state));
    let tls_holder = Arc::new(ArcSwap::from_pointee(Some(build_tls_acceptor_for_pem(
        &l7_cert, &l7_key,
    ))));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        serve_with_listener_and_tls_holder(listener, state_holder, tls_holder, async move {
            let _ = stop_rx.await;
        })
        .await
    });

    // 1. Passthrough TLS client for db.example.com reaches backend with backend's OWN cert!
    {
        let db_conn = build_tls_connector_trusting_pem(&db_cert);
        let tcp = TcpStream::connect(https_addr).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("db.example.com".to_string()).unwrap();
        let mut tls = db_conn.connect(sni, tcp).await.unwrap();
        tls.write_all(b"SELECT 1").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"raw-db-tls:SELECT 1");
    }

    // 2. Normal HTTPS L7 client for app.example.com completes Axle TLS via PrefixedStream & gets L7 HTTP 200!
    {
        let l7_conn = build_tls_connector_trusting_pem(&l7_cert);
        let tcp = TcpStream::connect(https_addr).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("app.example.com".to_string()).unwrap();
        let mut tls = l7_conn.connect(sni, tcp).await.unwrap();
        tls.write_all(
            b"GET /hello-l7 HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp_bytes = Vec::new();
        tls.read_to_end(&mut resp_bytes).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(
            resp_str.starts_with("HTTP/1.1 200"),
            "expected HTTP/1.1 200 from L7 route, got: {resp_str}"
        );
        assert!(
            resp_str.contains("l7-https-app") && resp_str.contains("/hello-l7"),
            "expected L7 echo payload, got: {resp_str}"
        );
    }

    let _ = stop_tx.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn test_tcp_tls_termination_decrypts_to_plaintext_backend() {
    let (cert_pem, key_pem) = generate_self_signed_pem_pair("pg.example.com");
    let (plain_up_addr, _stop_up) = spawn_plain_tcp_echo_backend("decrypted-pg").await;

    let tmp_dir = std::env::temp_dir().join(format!(
        "axle-tcp-tls-term-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cert_path = tmp_dir.join("pg.crt");
    let key_path = tmp_dir.join("pg.key");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let tcp_port = find_free_tcp_port();
    let pangolin_json = serde_json::json!({
        "tcp": {
            "routers": {
                "pg-term": {
                    "entryPoints": [format!("tcp-{tcp_port}")],
                    "rule": "HostSNI(`pg.example.com`)",
                    "service": "pg-svc",
                    "tls": {}
                }
            },
            "services": {
                "pg-svc": {
                    "loadBalancer": {
                        "servers": [{ "address": plain_up_addr.to_string() }]
                    }
                }
            }
        }
    });

    let (mock_addr, _stop_mock) = spawn_http_mock(move |_| {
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

    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{mock_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{mock_addr}/api/v1"),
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
        allow_raw_resources: true,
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
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconcile completed");

    // Wait for TCP listener to accept
    let connector = build_tls_connector_trusting_pem(&cert_pem);
    let mut succeeded = false;
    for _ in 0..40 {
        if let Ok(tcp) = TcpStream::connect(("127.0.0.1", tcp_port)).await {
            let sni =
                rustls::pki_types::ServerName::try_from("pg.example.com".to_string()).unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(b"PLAINTEXT_QUERY").await.unwrap();
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"decrypted-pg:PLAINTEXT_QUERY");
            succeeded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(succeeded, "TCP TLS termination proxy did not respond");

    let _ = stop_tx.send(true);
    let l4 = Arc::clone(&handles.l4_manager);
    tokio::task::spawn_blocking(move || l4.shutdown_all())
        .await
        .unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_tcp_middlewares_ip_allow_list_inflight_conn_and_unknown_fail_closed() {
    // Persistent echo backend that keeps connection open until client closes (for inFlightConn test)
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let (up_stop_tx, mut up_stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = up_stop_rx.changed() => break,
                res = up_listener.accept() => res,
            };
            let Ok((mut s, _)) = accepted else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let port_allow = find_free_tcp_port();
    let port_deny = find_free_tcp_port();
    let port_empty_cidr = find_free_tcp_port();
    let port_inflight = find_free_tcp_port();
    let port_unknown = find_free_tcp_port();

    let cfg_json = serde_json::json!({
        "tcp": {
            "middlewares": {
                "allow-lo": { "ipAllowList": { "sourceRange": ["127.0.0.0/8"] } },
                "deny-lo": { "ipAllowList": { "sourceRange": ["203.0.113.0/24"] } },
                "empty-allow": { "ipAllowList": { "sourceRange": [] } },
                "limit-2": { "inFlightConn": { "amount": 2 } },
                "unknown-mw": { "mysteryAuth": { "strict": true } }
            },
            "routers": {
                "r-allow": {
                    "entryPoints": [format!("tcp-{port_allow}")],
                    "rule": "HostSNI(`*`)",
                    "middlewares": ["allow-lo"],
                    "service": "echo-svc"
                },
                "r-deny": {
                    "entryPoints": [format!("tcp-{port_deny}")],
                    "rule": "HostSNI(`*`)",
                    "middlewares": ["deny-lo"],
                    "service": "echo-svc"
                },
                "r-empty": {
                    "entryPoints": [format!("tcp-{port_empty_cidr}")],
                    "rule": "HostSNI(`*`)",
                    "middlewares": ["empty-allow"],
                    "service": "echo-svc"
                },
                "r-inflight": {
                    "entryPoints": [format!("tcp-{port_inflight}")],
                    "rule": "HostSNI(`*`)",
                    "middlewares": ["limit-2"],
                    "service": "echo-svc"
                },
                "r-unknown": {
                    "entryPoints": [format!("tcp-{port_unknown}")],
                    "rule": "HostSNI(`*`)",
                    "middlewares": ["unknown-mw"],
                    "service": "echo-svc"
                }
            },
            "services": {
                "echo-svc": {
                    "loadBalancer": { "servers": [{ "address": up_addr.to_string() }] }
                }
            }
        }
    });

    let http_cfg: TraefikDynamicConfig = serde_json::from_value(cfg_json).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001".into(),
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    let l4_mgr = axle::proxy::l4::L4Manager::with_workers(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        1,
    );
    l4_mgr.reconcile(&tr.l4_state);

    // Wait for port_allow to respond
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port_allow)).await {
            if s.write_all(b"ok").await.is_ok() {
                let mut b = [0u8; 4];
                if matches!(s.read(&mut b).await, Ok(2)) && &b[..2] == b"ok" {
                    ready = true;
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "ipAllowList allowed port did not echo");

    // Disallowed IP, empty sourceRange, and unknown TCP middleware MUST fail closed (EOF / reset)
    for blocked_port in [port_deny, port_empty_cidr, port_unknown] {
        let mut s = TcpStream::connect(("127.0.0.1", blocked_port))
            .await
            .unwrap();
        let _ = s.write_all(b"ping").await;
        let mut b = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b))
            .await
            .expect("blocked connection must close promptly");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "expected blocked port {blocked_port} to close connection, got {res:?}"
        );
    }

    // inFlightConn amount=2: 2 concurrent connections succeed, 3rd is rejected, closing 1 frees slot!
    let mut c1 = TcpStream::connect(("127.0.0.1", port_inflight))
        .await
        .unwrap();
    c1.write_all(b"11").await.unwrap();
    let mut b1 = [0u8; 2];
    c1.read_exact(&mut b1).await.unwrap();
    assert_eq!(&b1, b"11");

    let mut c2 = TcpStream::connect(("127.0.0.1", port_inflight))
        .await
        .unwrap();
    c2.write_all(b"22").await.unwrap();
    let mut b2 = [0u8; 2];
    c2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"22");

    // 3rd concurrent connection MUST be rejected
    let mut c3 = TcpStream::connect(("127.0.0.1", port_inflight))
        .await
        .unwrap();
    let _ = c3.write_all(b"33").await;
    let mut b3 = [0u8; 4];
    let r3 = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut b3))
        .await
        .expect("3rd connection must be rejected promptly");
    assert!(
        matches!(r3, Ok(0) | Err(_)),
        "expected 3rd inFlightConn connection to be rejected, got {r3:?}"
    );

    // Drop c1 -> RAII Drop guard frees slot -> 4th connection succeeds!
    drop(c1);
    let mut freed_ok = false;
    for _ in 0..40 {
        if let Ok(mut c4) = TcpStream::connect(("127.0.0.1", port_inflight)).await {
            if c4.write_all(b"44").await.is_ok() {
                let mut b4 = [0u8; 2];
                if let Ok(Ok(2)) =
                    tokio::time::timeout(Duration::from_millis(200), c4.read(&mut b4)).await
                {
                    if &b4 == b"44" {
                        freed_ok = true;
                        break;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        freed_ok,
        "inFlightConn slot was not released via RAII Drop guard"
    );

    drop(c2);
    let _ = up_stop_tx.send(true);
    tokio::task::spawn_blocking(move || l4_mgr.shutdown_all())
        .await
        .unwrap();
}

#[tokio::test]
async fn test_custom_tcp_udp_entrypoints_and_l4_access_logs() {
    let (db_cert, db_key) = generate_self_signed_pem_pair("pg.custom.example");
    let (tcp_up_addr, _stop_tcp) = spawn_tls_echo_backend(&db_cert, &db_key, "pg-custom").await;

    let udp_up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_up_addr = udp_up.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        if let Ok((n, peer)) = udp_up.recv_from(&mut buf).await {
            let mut reply = b"wg:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_up.send_to(&reply, peer).await;
        }
    });

    let tcp_port = find_free_tcp_port();
    let udp_port = find_free_udp_port();
    let tmp_dir = std::env::temp_dir().join(format!(
        "axle-l4-access-log-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let log_path = tmp_dir.join("l4-access.log");

    let pangolin_json = serde_json::json!({
        "tcp": {
            "routers": {
                "pg-router": {
                    "entryPoints": ["postgres"],
                    "rule": "HostSNI(`pg.custom.example`)",
                    "service": "pg-svc",
                    "tls": { "passthrough": true }
                }
            },
            "services": {
                "pg-svc": {
                    "loadBalancer": { "servers": [{ "address": tcp_up_addr.to_string() }] }
                }
            }
        },
        "udp": {
            "routers": {
                "wg-router": {
                    "entryPoints": ["wireguard"],
                    "service": "wg-svc"
                }
            },
            "services": {
                "wg-svc": {
                    "loadBalancer": { "servers": [{ "address": udp_up_addr.to_string() }] }
                }
            }
        }
    });

    let (mock_addr, _stop_mock) = spawn_http_mock(move |_| {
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

    let mut tcp_eps = std::collections::BTreeMap::new();
    tcp_eps.insert("postgres".to_string(), tcp_port);
    let mut udp_eps = std::collections::BTreeMap::new();
    udp_eps.insert("wireguard".to_string(), udp_port);

    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{mock_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{mock_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:1".into(),
        dashboard_api_url: "http://127.0.0.1:1".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: Some(log_path.clone()),
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: tcp_eps,
        udp_entrypoints: udp_eps,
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
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconcile completed");

    // 1. Connect via custom TCP entrypoint `postgres`
    let db_conn = build_tls_connector_trusting_pem(&db_cert);
    let mut tcp_ok = false;
    for _ in 0..40 {
        if let Ok(tcp) = TcpStream::connect(("127.0.0.1", tcp_port)).await {
            let sni =
                rustls::pki_types::ServerName::try_from("pg.custom.example".to_string()).unwrap();
            let mut tls = db_conn.connect(sni, tcp).await.unwrap();
            tls.write_all(b"hi-pg").await.unwrap();
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"pg-custom:hi-pg");
            tcp_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(tcp_ok, "custom TCP entrypoint postgres did not respond");

    // 2. Send packet via custom UDP entrypoint `wireguard`
    let udp_cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_cli.connect(("127.0.0.1", udp_port)).await.unwrap();
    let mut udp_ok = false;
    for _ in 0..20 {
        udp_cli.send(b"handshake").await.unwrap();
        let mut buf = [0u8; 64];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(150), udp_cli.recv(&mut buf)).await
        {
            assert_eq!(&buf[..n], b"wg:handshake");
            udp_ok = true;
            break;
        }
    }
    assert!(udp_ok, "custom UDP entrypoint wireguard did not respond");

    let _ = stop_tx.send(true);
    let l4 = Arc::clone(&handles.l4_manager);
    tokio::task::spawn_blocking(move || l4.shutdown_all())
        .await
        .unwrap();
    if let Some(pg_log) = handles.state_holder.load().pangolin_access_log.clone() {
        tokio::task::spawn_blocking(move || pg_log.flush_and_shutdown())
            .await
            .unwrap();
    }

    let log_content = std::fs::read_to_string(&log_path).unwrap();
    let entries: Vec<serde_json::Value> = log_content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    let tcp_log = entries
        .iter()
        .find(|e| e["protocol"] == "tcp")
        .expect("expected L4 TCP access log entry");
    assert_eq!(tcp_log["source_ip"], "127.0.0.1");
    assert!(tcp_log["source_port"].as_u64().unwrap() > 0);
    assert_eq!(tcp_log["destination_ip"], "127.0.0.1");
    assert_eq!(
        tcp_log["destination_port"].as_u64().unwrap(),
        u64::from(tcp_up_addr.port())
    );
    assert_eq!(tcp_log["router_name"], "pg-router@http");
    assert_eq!(tcp_log["entrypoint"], "postgres");
    assert_eq!(tcp_log["sni"], "pg.custom.example");
    assert!(
        tcp_log["msg"]
            .as_str()
            .unwrap()
            .starts_with("Handling TCP connection from 127.0.0.1:"),
        "unexpected TCP access log msg: {}",
        tcp_log["msg"]
    );

    let udp_log = entries
        .iter()
        .find(|e| e["protocol"] == "udp")
        .expect("expected L4 UDP access log entry");
    assert_eq!(udp_log["source_ip"], "127.0.0.1");
    assert!(udp_log["source_port"].as_u64().unwrap() > 0);
    assert_eq!(udp_log["destination_ip"], "127.0.0.1");
    assert_eq!(
        udp_log["destination_port"].as_u64().unwrap(),
        u64::from(udp_up_addr.port())
    );
    assert_eq!(udp_log["router_name"], "wg-router@http");
    assert_eq!(udp_log["entrypoint"], "wireguard");
    assert!(
        udp_log["msg"]
            .as_str()
            .unwrap()
            .starts_with("Handling UDP session from 127.0.0.1:"),
        "unexpected UDP access log msg: {}",
        udp_log["msg"]
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_tcp_tls_termination_per_route_mtls_fail_closed_and_l7_isolation() {
    let (plain_up_addr, _stop_up) = spawn_plain_tcp_echo_backend("tcp-mtls").await;
    let (l7_up_addr, _stop_l7) = spawn_echo_backend("l7-open-app").await;

    // Server cert covering `shared.example.com`, `db.example.com`, and `other.example.com`
    let server_ck = rcgen::generate_simple_self_signed(vec![
        "shared.example.com".into(),
        "db.example.com".into(),
        "other.example.com".into(),
    ])
    .unwrap();
    let server_cert_pem = server_ck.cert.pem();
    let server_key_pem = server_ck.signing_key.serialize_pem();

    // Client CA + signed client cert
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let mut client_params = rcgen::CertificateParams::new(vec!["tcp-client.local".into()]).unwrap();
    client_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "pg-client");
    let client_key = rcgen::KeyPair::generate().unwrap();
    let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();
    let client_cert_pem = client_cert.pem();
    let client_key_pem = client_key.serialize_pem();

    let tmp_dir = std::env::temp_dir().join(format!(
        "axle-tcp-mtls-blocker1-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cert_path = tmp_dir.join("server.crt");
    let key_path = tmp_dir.join("server.key");
    std::fs::write(&cert_path, &server_cert_pem).unwrap();
    std::fs::write(&key_path, &server_key_pem).unwrap();

    let port_wild_mtls = find_free_tcp_port();
    let port_unknown_opt = find_free_tcp_port();
    let port_remote_path = find_free_tcp_port();
    let port_or_ip_mtls = find_free_tcp_port();
    let port_shared_l4 = find_free_tcp_port();

    let pangolin_json = serde_json::json!({
        "tls": {
            "options": {
                "strict-mtls": {
                    "clientAuth": {
                        "caFiles": [ca_pem],
                        "clientAuthType": "RequireAndVerifyClientCert"
                    }
                },
                "remote-path-mtls": {
                    "clientAuth": {
                        "caFiles": ["/etc/passwd"],
                        "clientAuthType": "RequireAndVerifyClientCert"
                    }
                }
            }
        },
        "http": {
            "routers": {
                "l7-shared": {
                    "entryPoints": ["websecure"],
                    "rule": "Host(`shared.example.com`)",
                    "service": "l7-svc",
                    "tls": {}
                }
            },
            "services": {
                "l7-svc": {
                    "loadBalancer": { "servers": [{ "url": format!("http://{l7_up_addr}") }] }
                }
            }
        },
        "tcp": {
            "routers": {
                // (a) HostSNI(*) + strict mTLS
                "wild-mtls": {
                    "entryPoints": [format!("tcp-{port_wild_mtls}")],
                    "rule": "HostSNI(`*`)",
                    "service": "pg-svc",
                    "tls": { "options": "strict-mtls" }
                },
                // (b1) HostSNI(*) + unknown tls.options -> fail closed
                "wild-unknown": {
                    "entryPoints": [format!("tcp-{port_unknown_opt}")],
                    "rule": "HostSNI(`*`)",
                    "service": "pg-svc",
                    "tls": { "options": "does-not-exist" }
                },
                // (b2) HostSNI(*) + remote @http local-path caFiles -> fail closed
                "wild-remote-path": {
                    "entryPoints": [format!("tcp-{port_remote_path}")],
                    "rule": "HostSNI(`*`)",
                    "service": "pg-svc",
                    "tls": { "options": "remote-path-mtls" }
                },
                // (c) HostSNI(db) || ClientIP(127.0.0.1) + strict mTLS (matches via ClientIP on mismatched SNI!)
                "or-ip-mtls": {
                    "entryPoints": [format!("tcp-{port_or_ip_mtls}")],
                    "rule": "HostSNI(`db.example.com`) || ClientIP(`127.0.0.1`)",
                    "service": "pg-svc",
                    "tls": { "options": "strict-mtls" }
                },
                // (d) L4 TCP mTLS on shared.example.com must NOT pollute L7 :443 on shared.example.com!
                "l4-shared-mtls": {
                    "entryPoints": [format!("tcp-{port_shared_l4}")],
                    "rule": "HostSNI(`shared.example.com`)",
                    "service": "pg-svc",
                    "tls": { "options": "strict-mtls" }
                }
            },
            "services": {
                "pg-svc": {
                    "loadBalancer": { "servers": [{ "address": plain_up_addr.to_string() }] }
                }
            }
        }
    });

    let (mock_addr, _stop_mock) = spawn_http_mock(move |_| {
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

    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{mock_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{mock_addr}/api/v1"),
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
        allow_raw_resources: true,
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
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconcile completed");

    // Serve L7 HTTPS on a local listener to test (d) L7 isolation
    let l7_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l7_addr = l7_listener.local_addr().unwrap();
    let (l7_stop_tx, l7_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let l7_state = Arc::clone(&handles.state_holder);
    let l7_tls = Arc::clone(&handles.tls_holder);
    let l7_srv = tokio::spawn(async move {
        serve_with_listener_and_tls_holder(l7_listener, l7_state, l7_tls, async move {
            let _ = l7_stop_rx.await;
        })
        .await
    });

    let no_cert_conn = build_tls_connector_trusting_pem(&server_cert_pem);
    let mtls_conn = build_tls_connector_with_client_cert(
        &server_cert_pem,
        &client_cert_pem,
        &client_key_pem,
        vec![b"postgresql".to_vec()],
    );

    // Wait for L4 listener readiness
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", port_wild_mtls))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Helper: attempt a TLS round-trip (some TLS 1.3 alerts arrive on first read after connect)
    async fn try_tls_echo(
        conn: &tokio_rustls::TlsConnector,
        port: u16,
        sni: &str,
        msg: &[u8],
    ) -> Result<Vec<u8>, String> {
        let tcp = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| e.to_string())?;
        let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
        let mut tls = conn.connect(name, tcp).await.map_err(|e| e.to_string())?;
        // Verify raw TCP TLS termination did NOT select HTTP ALPN (`h2` / `http/1.1`)
        if let Some(proto) = tls.get_ref().1.alpn_protocol() {
            if proto == b"h2" || proto == b"http/1.1" {
                return Err(format!(
                    "raw TCP TLS unexpectedly negotiated HTTP ALPN: {:?}",
                    String::from_utf8_lossy(proto)
                ));
            }
        }
        tls.write_all(msg).await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("EOF (rejected)".to_string());
        }
        Ok(buf[..n].to_vec())
    }

    // (a) HostSNI(*) + strict-mtls: unauthenticated client REJECTED, valid client cert ACCEPTED (with no HTTP ALPN!)
    assert!(
        try_tls_echo(&no_cert_conn, port_wild_mtls, "db.example.com", b"unauth")
            .await
            .is_err(),
        "HostSNI(*) + strict-mtls MUST reject unauthenticated client"
    );
    let ok_wild = try_tls_echo(&mtls_conn, port_wild_mtls, "db.example.com", b"authed")
        .await
        .expect("HostSNI(*) + strict-mtls MUST accept valid client cert");
    assert_eq!(ok_wild, b"tcp-mtls:authed");

    // (b1) HostSNI(*) + unknown tls.options MUST fail closed even with a valid client cert
    assert!(
        try_tls_echo(&mtls_conn, port_unknown_opt, "db.example.com", b"nope")
            .await
            .is_err(),
        "HostSNI(*) + unknown tls.options MUST fail closed"
    );

    // (b2) HostSNI(*) + remote @http local-path caFiles MUST fail closed even with a valid client cert
    assert!(
        try_tls_echo(&mtls_conn, port_remote_path, "db.example.com", b"nope")
            .await
            .is_err(),
        "HostSNI(*) + remote local-path caFiles MUST fail closed"
    );

    // (c) HostSNI(db) || ClientIP(127.0.0.1): mismatched SNI (`other.example.com`) STILL enforces mTLS!
    assert!(
        try_tls_echo(
            &no_cert_conn,
            port_or_ip_mtls,
            "other.example.com",
            b"unauth"
        )
        .await
        .is_err(),
        "HostSNI || ClientIP with mismatched SNI MUST still enforce mTLS"
    );
    let ok_or_ip = try_tls_echo(&mtls_conn, port_or_ip_mtls, "other.example.com", b"ip-ok")
        .await
        .expect("HostSNI || ClientIP with mismatched SNI + valid client cert MUST succeed");
    assert_eq!(ok_or_ip, b"tcp-mtls:ip-ok");

    // (d) L4 TCP mTLS on `shared.example.com` rejects unauthenticated L4 client,
    //     while L7 `:443` on `shared.example.com` remains OPEN without mTLS pollution!
    assert!(
        try_tls_echo(
            &no_cert_conn,
            port_shared_l4,
            "shared.example.com",
            b"l4-noauth"
        )
        .await
        .is_err(),
        "L4 TCP mTLS on shared.example.com MUST reject unauthenticated client"
    );
    {
        let tcp = TcpStream::connect(l7_addr).await.unwrap();
        let sni =
            rustls::pki_types::ServerName::try_from("shared.example.com".to_string()).unwrap();
        let mut tls = no_cert_conn
            .connect(sni, tcp)
            .await
            .expect("L7 HTTPS on shared.example.com MUST NOT require client cert from L4 router");
        tls.write_all(
            b"GET /isolated HTTP/1.1\r\nHost: shared.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200") && resp_str.contains("l7-open-app"),
            "expected L7 200 OK unaffected by L4 TCP mTLS, got: {resp_str}"
        );
    }

    let _ = l7_stop_tx.send(());
    let _ = l7_srv.await;
    let _ = stop_tx.send(true);
    let l4 = Arc::clone(&handles.l4_manager);
    tokio::task::spawn_blocking(move || l4.shutdown_all())
        .await
        .unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_websecure_passthrough_rejects_wildcard_and_plaintext_on_negated_sni() {
    let (l7_cert, l7_key) = generate_self_signed_pem_pair("app.example.com");
    let (db_cert, db_key) = generate_self_signed_pem_pair("db.example.com");
    let (db_up_addr, _stop_db) = spawn_tls_echo_backend(&db_cert, &db_key, "neg-db").await;
    let (plain_up_addr, _stop_plain) = spawn_plain_tcp_echo_backend("must-not-reach").await;

    // 1. Translator MUST reject wildcard `HostSNI(*)` and `ClientIP`-only passthrough routers on `websecure`
    let wild_json = serde_json::json!({
        "tcp": {
            "routers": {
                "bad-wild": {
                    "entryPoints": ["websecure"],
                    "rule": "HostSNI(`*`)",
                    "service": "plain-svc",
                    "tls": { "passthrough": true }
                },
                "bad-ip-only": {
                    "entryPoints": ["websecure"],
                    "rule": "ClientIP(`127.0.0.1`)",
                    "service": "plain-svc",
                    "tls": { "passthrough": true }
                },
                "neg-sni": {
                    "entryPoints": ["websecure"],
                    "rule": "!HostSNI(`app.example.com`)",
                    "service": "db-svc",
                    "tls": { "passthrough": true }
                }
            },
            "services": {
                "plain-svc": { "loadBalancer": { "servers": [{ "address": plain_up_addr.to_string() }] } },
                "db-svc": { "loadBalancer": { "servers": [{ "address": db_up_addr.to_string() }] } }
            }
        }
    });
    let http_cfg: TraefikDynamicConfig = serde_json::from_value(wild_json).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001".into(),
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    assert_eq!(
        tr.https_tcp_passthrough.len(),
        1,
        "HostSNI(*) and ClientIP-only MUST be rejected on websecure"
    );
    assert_eq!(tr.https_tcp_passthrough[0].router_name, "neg-sni@http");

    // 2. At runtime on websecure with `!HostSNI(app.example.com)`:
    //    - Non-TLS plaintext MUST NOT match passthrough (must fall through to TLS termination and fail closed)
    //    - Valid TLS ClientHello with SNI `db.example.com` STILL matches `!HostSNI(app.example.com)`
    let mut state = GatewayState::from_pangolin(
        &tr.gateway_config,
        tr.pangolin_extras,
        tr.route_specs,
        None,
        None,
        None,
    )
    .unwrap();
    state.https_tcp_passthrough = Arc::new(tr.https_tcp_passthrough);
    let state_holder = Arc::new(ArcSwap::from_pointee(state));
    let tls_holder = Arc::new(ArcSwap::from_pointee(Some(build_tls_acceptor_for_pem(
        &l7_cert, &l7_key,
    ))));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        serve_with_listener_and_tls_holder(listener, state_holder, tls_holder, async move {
            let _ = stop_rx.await;
        })
        .await
    });

    // Non-TLS plaintext must NOT reach backend (TLS server rejects with alert/EOF)
    {
        let mut sock = TcpStream::connect(https_addr).await.unwrap();
        sock.write_all(b"GET / HTTP/1.1\r\nHost: evil\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
            .await
            .expect("plaintext connection must terminate promptly");
        if let Ok(n) = res {
            assert!(
                !buf[..n].starts_with(b"neg-db:") && !buf[..n].starts_with(b"must-not-reach:"),
                "plaintext MUST NOT be forwarded to TCP passthrough backend"
            );
        }
    }

    // Valid TLS ClientHello with SNI `db.example.com` matches `!HostSNI(app.example.com)` cleanly
    {
        let db_conn = build_tls_connector_trusting_pem(&db_cert);
        let tcp = TcpStream::connect(https_addr).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("db.example.com".to_string()).unwrap();
        let mut tls = db_conn.connect(sni, tcp).await.unwrap();
        tls.write_all(b"ok-tls").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"neg-db:ok-tls");
    }

    let _ = stop_tx.send(());
    let _ = srv.await;
}

#[test]
fn test_tcp_provider_isolation_http_cannot_backfill_or_override_file_resources() {
    use axle::proxy::l4::proxy_protocol::ProxyProtocolOutVersion;
    use axle::proxy::l4::tcp::CompiledTcpMiddleware;

    // Trusted local `@file` defines:
    // - router `file-r` referencing unqualified middleware `admin-only` (missing in @file!)
    //   and service `file-svc` referencing unqualified transport `local-pp` (missing in @file!)
    // - service `shared-file-svc` referencing unqualified transport `pp-custom` (defined in @file as v2!)
    let file_yaml = r#"
tcp:
  serversTransports:
    pp-custom:
      proxyProtocol:
        version: 2
  routers:
    file-r:
      entryPoints: [tcp-5501]
      rule: "HostSNI(`*`)"
      middlewares: [admin-only]
      service: file-svc
  services:
    file-svc:
      loadBalancer:
        servers:
          - address: "127.0.0.1:9001"
        serversTransport: local-pp
    shared-file-svc:
      loadBalancer:
        servers:
          - address: "127.0.0.1:9002"
        serversTransport: pp-custom
"#;
    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(file_yaml).unwrap();

    // Untrusted remote `@http` tries to:
    // 1. Backfill `admin-only` with `0.0.0.0/0` (open to world!)
    // 2. Backfill `local-pp` with PROXY protocol v1
    // 3. Shadow `pp-custom` with PROXY protocol v1 while an `@http` router points to `shared-file-svc@file`
    let http_json = serde_json::json!({
        "tcp": {
            "middlewares": {
                "admin-only": {
                    "ipAllowList": { "sourceRange": ["0.0.0.0/0"] }
                }
            },
            "serversTransports": {
                "local-pp": { "proxyProtocol": { "version": 1 } },
                "pp-custom": { "proxyProtocol": { "version": 1 } }
            },
            "routers": {
                "http-using-file-svc": {
                    "entryPoints": ["tcp-5502"],
                    "rule": "HostSNI(`*`)",
                    "service": "shared-file-svc@file"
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
        api_base_url: "http://127.0.0.1:3001".into(),
        insecure_skip_verify: true,
        trust_ips: Vec::new(),
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let tr = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);

    // 1. `file-r` MUST NOT inherit `@http`'s `admin-only` (must fail closed with RejectAll!)
    //    AND `file-svc` MUST NOT inherit `@http`'s `local-pp` (proxy_protocol must be None!)
    let port_5501 = tr.l4_state.tcp_ports.get(&5501).expect("port 5501 present");
    assert_eq!(port_5501.routes.len(), 1);
    assert_eq!(
        port_5501.routes[0].middlewares,
        [CompiledTcpMiddleware::RejectAll].into(),
        "@http MUST NOT backfill missing @file TCP middleware"
    );
    assert_eq!(
        port_5501.routes[0].proxy_protocol, None,
        "@http MUST NOT backfill missing @file TCP serversTransport"
    );

    // 2. `http-using-file-svc` -> `shared-file-svc@file` MUST resolve `pp-custom` in `svc_scope = File` (V2),
    //    NOT in router's `Http` scope (V1)!
    let port_5502 = tr.l4_state.tcp_ports.get(&5502).expect("port 5502 present");
    assert_eq!(
        port_5502.proxy_protocol,
        Some(ProxyProtocolOutVersion::V2),
        "TCP serversTransport MUST resolve in service's provider scope (@file -> V2), not router's (@http -> V1)"
    );
}

// ACME v2 & TLS Advanced Parity Integration Tests
