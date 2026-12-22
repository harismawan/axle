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
