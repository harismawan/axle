use super::*;

fn parity_opts(trusted_proxies: Vec<String>) -> TranslatorOptions {
    TranslatorOptions {
        server: ServerConfig {
            trusted_proxies,
            ..Default::default()
        },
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
    }
}

async fn serve_translated(
    file_yaml: &str,
    opts: &TranslatorOptions,
) -> (SocketAddr, watch::Sender<bool>) {
    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(file_yaml).unwrap();
    let translated = translate_pangolin_configs(&file_cfg, &TraefikDynamicConfig::default(), opts);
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, holder, None, async move {
            let _ = stop_rx.changed().await;
        })
        .await;
    });
    (addr, stop_tx)
}

#[tokio::test]
async fn test_headers_allowed_hosts_and_ssl_proxy_headers() {
    let (echo_addr, _stop_echo) = spawn_http_mock(|_req| async move {
        Response::builder()
            .header("strict-transport-security", "max-age=0")
            .body(Full::new(Bytes::from_static(b"ok")))
            .unwrap()
    })
    .await;
    let yaml = format!(
        r#"
http:
  middlewares:
    secure:
      headers:
        allowedHosts: ["app.example.com"]
        hostsProxyHeaders: ["X-Forwarded-Host"]
        sslProxyHeaders:
          X-Forwarded-Proto: https
        stsSeconds: 600
    to-https:
      redirectScheme: {{scheme: https}}
  routers:
    redirecting:
      rule: "PathPrefix(`/redirect`)"
      entryPoints: [web]
      middlewares: [to-https, secure]
      service: echo
    app:
      rule: "HostRegexp(`^[a-z]+\\.example\\.com$`)"
      entryPoints: [web]
      middlewares: [secure]
      service: echo
  services:
    echo:
      loadBalancer:
        servers:
          - url: "http://{echo_addr}"
"#
    );
    let (addr, _stop) = serve_translated(&yaml, &parity_opts(Vec::new())).await;
    let client = reqwest::Client::new();
    let ok = client
        .get(format!("http://{addr}/"))
        .header(HOST, "app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.headers()["strict-transport-security"], "max-age=0");

    let forged = client
        .get(format!("http://{addr}/redirect"))
        .header(HOST, "evil.test")
        .send()
        .await
        .unwrap();
    assert_eq!(
        forged.status(),
        500,
        "a forged Host must not reach Location"
    );

    let bad = client
        .get(format!("http://{addr}/"))
        .header(HOST, "other.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 500);
    assert!(bad.text().await.unwrap().contains("Bad Host"));

    let spoofed = client
        .get(format!("http://{addr}/"))
        .header(HOST, "other.example.com")
        .header("X-Forwarded-Host", "app.example.com")
        .header("X-Forwarded-Proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(
        spoofed.status(),
        500,
        "untrusted peer must not use X-Forwarded-Host"
    );

    let (trusted_addr, _stop_trusted) =
        serve_translated(&yaml, &parity_opts(vec!["127.0.0.1/32".into()])).await;
    let proxied = client
        .get(format!("http://{trusted_addr}/"))
        .header(HOST, "other.example.com")
        .header("X-Forwarded-Host", "app.example.com")
        .header("X-Forwarded-Proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(proxied.status(), 200);
    let hsts: Vec<_> = proxied
        .headers()
        .get_all("strict-transport-security")
        .iter()
        .collect();
    assert_eq!(
        hsts,
        ["max-age=600"],
        "the gateway value replaces the upstream's"
    );
}

#[tokio::test]
async fn test_tcp_weighted_service_dials_tls_upstreams() {
    let (cert, key) = generate_self_signed_pem_pair("db.internal");
    let (up_a, _stop_a) = spawn_tls_echo_backend(&cert, &key, "a").await;
    let (up_b, _stop_b) = spawn_tls_echo_backend(&cert, &key, "b").await;
    let ca_path = std::env::temp_dir().join(format!(
        "axle_tcp_tls_ca_{}_{}.pem",
        std::process::id(),
        up_a.port()
    ));
    std::fs::write(&ca_path, &cert).unwrap();

    let port = find_free_tcp_port();
    let yaml = format!(
        r#"
tcp:
  routers:
    db:
      rule: "HostSNI(`*`)"
      entryPoints: [tcp-{port}]
      service: db-w
  services:
    db-a:
      loadBalancer:
        serversTransport: tls-tr
        servers: [{{address: "{up_a}", tls: true}}]
    db-b:
      loadBalancer:
        serversTransport: tls-tr
        servers: [{{address: "{up_b}", tls: true}}]
    db-w:
      weighted:
        services:
          - {{name: db-a, weight: 3}}
          - {{name: db-b, weight: 1}}
  serversTransports:
    tls-tr:
      dialTimeout: 2s
      tls:
        serverName: db.internal
        rootCAs: ["{ca}"]
"#,
        ca = ca_path.display()
    );
    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(&yaml).unwrap();
    let mut opts = parity_opts(Vec::new());
    opts.allow_raw_resources = true;
    opts.insecure_skip_verify = false;
    let tr = translate_pangolin_configs(&file_cfg, &TraefikDynamicConfig::default(), &opts);
    assert!(tr.l4_state.tcp_ports.contains_key(&port));
    let l4_mgr = axle::proxy::l4::L4Manager::with_workers(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        1,
    );
    l4_mgr.reconcile(&tr.l4_state);
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let mut hits = std::collections::HashMap::new();
    for i in 0..8 {
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tcp.write_all(format!("ping{i}").as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let reply = String::from_utf8(buf).unwrap();
        let (tag, payload) = reply.split_once(':').unwrap();
        assert_eq!(payload, format!("ping{i}"));
        *hits.entry(tag.to_string()).or_insert(0) += 1;
    }
    assert_eq!(hits.get("a"), Some(&6), "{hits:?}");
    assert_eq!(hits.get("b"), Some(&2), "{hits:?}");

    tokio::task::spawn_blocking(move || l4_mgr.shutdown_all())
        .await
        .unwrap();
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn test_forward_auth_preserve_options_and_error_status_rewrites() {
    let (auth_addr, _stop_auth) = spawn_http_mock(|req| async move {
        Response::builder()
            .status(StatusCode::FOUND)
            .header(LOCATION, "/login?m=1")
            .header("X-Seen-Method", req.method().as_str())
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;
    let (failing_addr, _stop_failing) = spawn_http_mock(|_req| async move {
        Response::builder()
            .status(StatusCode::IM_A_TEAPOT)
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;
    let (pages_addr, _stop_pages) = spawn_http_mock(|req| async move {
        Response::new(Full::new(Bytes::from(req.uri().path().to_string())))
    })
    .await;
    let yaml = format!(
        r#"
http:
  middlewares:
    fa-default:
      forwardAuth: {{address: "http://{auth_addr}/check"}}
    fa-preserve:
      forwardAuth:
        address: "http://{auth_addr}/check"
        preserveLocationHeader: true
        preserveRequestMethod: true
    pages:
      errors:
        status: ["400-499"]
        statusRewrites: {{"418": 404, "400-499": 400}}
        service: pages
        query: "/{{status}}/{{originalStatus}}"
  routers:
    d: {{rule: "Host(`d.example.com`)", entryPoints: [web], middlewares: [fa-default], service: failing}}
    p: {{rule: "Host(`p.example.com`)", entryPoints: [web], middlewares: [fa-preserve], service: failing}}
    e: {{rule: "Host(`e.example.com`)", entryPoints: [web], middlewares: [pages], service: failing}}
  services:
    failing: {{loadBalancer: {{servers: [{{url: "http://{failing_addr}"}}]}}}}
    pages: {{loadBalancer: {{servers: [{{url: "http://{pages_addr}"}}]}}}}
"#
    );
    let (addr, _stop) = serve_translated(&yaml, &parity_opts(Vec::new())).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let send = |host: &'static str| {
        client
            .post(format!("http://{addr}/x"))
            .header(HOST, host)
            .send()
    };

    let d = send("d.example.com").await.unwrap();
    assert_eq!(d.status(), 302);
    assert_eq!(d.headers()["x-seen-method"], "GET");
    assert_eq!(
        d.headers()[LOCATION],
        format!("http://{auth_addr}/login?m=1")
    );

    let p = send("p.example.com").await.unwrap();
    assert_eq!(p.headers()["x-seen-method"], "POST");
    assert_eq!(p.headers()[LOCATION], "/login?m=1");

    let e = send("e.example.com").await.unwrap();
    assert_eq!(e.status(), 404);
    assert_eq!(e.text().await.unwrap(), "/404/418");
}

#[tokio::test]
async fn test_grpc_web_binary_and_text_round_trip() {
    use base64::Engine as _;
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use std::convert::Infallible;

    let b64 = base64::engine::general_purpose::STANDARD;
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = backend.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    assert_eq!(req.headers()["content-type"], "application/grpc+proto");
                    assert_eq!(req.headers()["te"], "trailers");
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", "0".parse().unwrap());
                    let frames = vec![
                        Ok::<_, Infallible>(Frame::data(body)),
                        Ok(Frame::trailers(trailers)),
                    ];
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("content-type", "application/grpc+proto")
                            .body(StreamBody::new(futures_util::stream::iter(frames)))
                            .unwrap(),
                    )
                });
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(TokioIo::new(sock), svc)
                        .await;
            });
        }
    });
    let yaml = format!(
        r#"
http:
  middlewares:
    web: {{grpcWeb: {{allowOrigins: ["https://app.example.com"]}}}}
    cors: {{headers: {{accessControlAllowOriginList: ["https://admin.example.com"], accessControlAllowMethods: [POST]}}}}
  routers:
    both: {{rule: "Host(`both.example.com`)", entryPoints: [web], middlewares: [cors, web], service: grpc}}
    g: {{rule: "Host(`g.example.com`)", entryPoints: [web], middlewares: [web], service: grpc}}
  services:
    grpc: {{loadBalancer: {{servers: [{{url: "h2c://{backend_addr}"}}]}}}}
"#
    );
    let (addr, _stop) = serve_translated(&yaml, &parity_opts(Vec::new())).await;
    let client = reqwest::Client::new();
    let msg = [0u8, 0, 0, 0, 3, b'a', b'b', b'c'];
    let mut expected = msg.to_vec();
    expected.extend_from_slice(&[0x80, 0, 0, 0, 16]);
    expected.extend_from_slice(b"grpc-status: 0\r\n");

    let preflight = |headers: &'static str| {
        client
            .request(http::Method::OPTIONS, format!("http://{addr}/pkg.Svc/Echo"))
            .header(HOST, "g.example.com")
            .header("origin", "https://app.example.com")
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", headers)
            .send()
    };
    let p = preflight("content-type,x-grpc-web,x-tenant-id")
        .await
        .unwrap();
    assert_eq!(p.status(), 204);
    assert_eq!(
        p.headers()["access-control-allow-headers"],
        "content-type,x-grpc-web,x-tenant-id"
    );
    assert_eq!(p.headers()["access-control-allow-credentials"], "true");
    let p = preflight("content-type").await.unwrap();
    assert!(
        !p.headers().contains_key("access-control-allow-origin"),
        "non gRPC-Web preflights are not answered by the grpcWeb policy"
    );

    let r = client
        .post(format!("http://{addr}/pkg.Svc/Echo"))
        .header(HOST, "g.example.com")
        .header("origin", "https://app.example.com")
        .header("content-type", "application/grpc-web+proto")
        .header("x-grpc-web", "1")
        .body(msg.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "application/grpc-web+proto");
    assert_eq!(
        r.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );
    assert_eq!(r.bytes().await.unwrap().as_ref(), expected.as_slice());

    let r = client
        .post(format!("http://{addr}/pkg.Svc/Echo"))
        .header(HOST, "g.example.com")
        .header("content-type", "application/grpc-web-text+proto")
        .body(b64.encode(msg))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.headers()["content-type"],
        "application/grpc-web-text+proto"
    );
    let text = r.text().await.unwrap();
    let split = b64.encode(msg).len();
    let mut decoded = b64.decode(&text[..split]).unwrap();
    decoded.extend(b64.decode(&text[split..]).unwrap());
    assert_eq!(decoded, expected);

    for (origin, credentials) in [
        ("https://app.example.com", true),
        ("https://admin.example.com", false),
    ] {
        let call = client
            .post(format!("http://{addr}/pkg.Svc/Echo"))
            .header(HOST, "both.example.com")
            .header("origin", origin)
            .header("content-type", "application/grpc-web+proto")
            .body(msg.to_vec())
            .send()
            .await
            .unwrap();
        let preflight = client
            .request(http::Method::OPTIONS, format!("http://{addr}/pkg.Svc/Echo"))
            .header(HOST, "both.example.com")
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "x-grpc-web")
            .send()
            .await
            .unwrap();
        for r in [call, preflight] {
            assert_eq!(r.headers()["access-control-allow-origin"], origin);
            // Only the grpcWeb policy allows credentials.
            assert_eq!(
                r.headers().contains_key("access-control-allow-credentials"),
                credentials,
                "{origin}"
            );
        }
    }

    let bad = client
        .post(format!("http://{addr}/pkg.Svc/Echo"))
        .header(HOST, "g.example.com")
        .header("content-type", "application/grpc-web-text")
        .body("abc")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
}

#[tokio::test]
async fn test_metric_exporters_and_router_observability() {
    use axle::pangolin::metrics_export::{MetricsExportConfig, OtlpTarget, StatsdTarget};

    let (echo_addr, _stop_echo) = spawn_echo_backend("obs").await;
    let statsd = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (otlp_tx, mut otlp_rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
    let (otlp_addr, _stop_otlp) = spawn_http_mock(move |req| {
        let tx = otlp_tx.clone();
        async move {
            assert_eq!(req.headers()["x-api-key"], "k");
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let _ = tx.send(serde_json::from_slice(&body).unwrap());
            Response::new(Full::new(Bytes::from_static(b"{}")))
        }
    })
    .await;
    let (pangolin_addr, _stop_pangolin) =
        spawn_http_mock(|_req| async move { Response::new(Full::new(Bytes::from_static(b"{}"))) })
            .await;

    let tmp = std::env::temp_dir().join(format!(
        "axle_obs_{}_{}",
        std::process::id(),
        otlp_addr.port()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let dynamic = tmp.join("dynamic.yml");
    std::fs::write(
        &dynamic,
        format!(
            r#"
http:
  routers:
    loud: {{rule: "Host(`loud.example.com`)", entryPoints: [web], service: echo}}
    quiet:
      rule: "Host(`quiet.example.com`)"
      entryPoints: [web]
      service: echo
      observability: {{accessLogs: false, metrics: false}}
  services:
    echo: {{loadBalancer: {{servers: [{{url: "http://{echo_addr}"}}]}}}}
"#
        ),
    )
    .unwrap();
    let log_path = tmp.join("access.log");
    let opts = parity_opts(Vec::new());
    let cfg = PangolinControllerConfig {
        endpoint: format!("http://{pangolin_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(200),
        config_token: None,
        api_base_url: opts.api_base_url.clone(),
        dynamic_config_path: Some(dynamic),
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        allow_encoded_slash: false,
        access_log_file: Some(log_path.clone()),
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: true,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: false,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            storage_dir: tmp.clone(),
            ..Default::default()
        },
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: MetricsExportConfig {
            push_interval: Duration::from_millis(200),
            statsd: Some(StatsdTarget {
                address: statsd.local_addr().unwrap().to_string(),
                prefix: "edge".into(),
            }),
            otlp: Some(OtlpTarget {
                endpoint: format!("http://{otlp_addr}/v1/metrics"),
                headers: vec![("x-api-key".parse().unwrap(), "k".parse().unwrap())],
            }),
            ..Default::default()
        },
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_pangolin_reconciler(cfg, stop_rx.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let holder = Arc::clone(&handles.state_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, holder, None, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    let client = reqwest::Client::new();
    for host in ["loud.example.com", "loud.example.com", "quiet.example.com"] {
        let r = client
            .get(format!("http://{addr}/"))
            .header(HOST, host)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut requests = 0u64;
    let mut buf = vec![0u8; 2048];
    while requests < 2 {
        let n = tokio::time::timeout_at(deadline, statsd.recv(&mut buf))
            .await
            .expect("StatsD counters within deadline")
            .unwrap();
        for line in std::str::from_utf8(&buf[..n]).unwrap().lines() {
            if let Some(v) = line.strip_prefix("edge.router.request.total:") {
                requests += v.trim_end_matches("|c").parse::<u64>().unwrap();
            }
        }
    }
    assert_eq!(
        requests, 2,
        "observability.metrics: false must not be counted"
    );

    loop {
        let payload = tokio::time::timeout_at(deadline, otlp_rx.recv())
            .await
            .expect("OTLP push within deadline")
            .unwrap()
            .to_string();
        if payload.contains("traefik_router_requests_total") {
            assert!(payload.contains("loud@file") && !payload.contains("quiet@file"));
            break;
        }
    }

    let mut log = String::new();
    while log.lines().count() < 2 {
        assert!(tokio::time::Instant::now() < deadline, "log: {log}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        log = std::fs::read_to_string(&log_path).unwrap_or_default();
    }
    assert!(!log.contains("quiet.example.com"), "{log}");
    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn test_grpc_health_probe_uses_http2_with_transport_overrides() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((sock, _)) = backend.accept().await {
            let seen = seen_tx.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let _ = seen.send(req.uri().path().to_string());
                    async move {
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::new())))
                    }
                });
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(TokioIo::new(sock), svc)
                        .await;
            });
        }
    });
    let yaml = format!(
        r#"
http:
  routers:
    g: {{rule: "Host(`g.example.com`)", entryPoints: [web], service: grpc}}
  services:
    grpc:
      loadBalancer:
        serversTransport: tr
        servers: [{{url: "http://{backend_addr}"}}]
        healthCheck: {{mode: grpc, interval: 1s}}
  serversTransports:
    tr: {{forwardingTimeouts: {{dialTimeout: 2s}}}}
"#
    );
    let (_addr, _stop) = serve_translated(&yaml, &parity_opts(Vec::new())).await;
    let path = tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
        .await
        .expect("probe must reach the backend over HTTP/2");
    assert_eq!(path.as_deref(), Some("/grpc.health.v1.Health/Check"));
}
