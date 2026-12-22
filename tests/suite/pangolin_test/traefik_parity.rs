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
    let (echo_addr, _stop_echo) = spawn_echo_backend("secure-echo").await;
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
  routers:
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
    assert!(ok.headers().get("strict-transport-security").is_none());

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
    assert_eq!(
        proxied
            .headers()
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok()),
        Some("max-age=600")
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
