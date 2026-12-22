//! Certificate and key files replaced on disk while `axle pangolin` is running.

use super::*;
use axle::pangolin::controller::PangolinControllerHandles;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const POLL: Duration = Duration::from_millis(200);
const HOST: &str = "mtls.example.com";
/// As the polled body: accept the request but never respond.
const NEVER_ANSWER: &str = "never";

struct ClientCa {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl ClientCa {
    fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        let issuer = rcgen::Issuer::new(params, key);
        Self { issuer, pem }
    }
}

/// A running gateway whose HTTPS host and TCP route each require client certificates signed by the
/// CA in their own file.
struct Gateway {
    dir: PathBuf,
    http_ca: PathBuf,
    tcp_ca: PathBuf,
    dynamic_config: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    server_cert: String,
    https_port: u16,
    tcp_port: u16,
    /// What the Pangolin server answers.
    polled: Arc<RwLock<(StatusCode, String)>>,
    handles: PangolinControllerHandles,
    stops: Vec<watch::Sender<bool>>,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        for stop in &self.stops {
            let _ = stop.send(true);
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Gateway {
    /// The HTTPS host uses `tls.options.<https_option>`.
    async fn start(name: &str, https_option: &str, ca: &ClientCa) -> Self {
        let (http_backend, stop_http) = spawn_echo_backend("rotate").await;
        let (tcp_backend, stop_tcp) = spawn_plain_tcp_echo_backend("rotate").await;
        let polled = Arc::new(RwLock::new((StatusCode::OK, "{}".to_string())));
        let answer = Arc::clone(&polled);
        let (pangolin, stop_pangolin) = spawn_http_mock(move |_| {
            let (status, body) = answer.read().clone();
            async move {
                if body == NEVER_ANSWER {
                    std::future::pending::<()>().await;
                }
                Response::builder()
                    .status(status)
                    .body(Full::new(Bytes::from(body)))
                    .unwrap()
            }
        })
        .await;

        let dir = std::env::temp_dir().join(format!("axle_ca_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (server_cert, server_key) = generate_self_signed_pem_pair(HOST);
        let (cert_path, key_path) = (dir.join("server.crt"), dir.join("server.key"));
        std::fs::write(&cert_path, &server_cert).unwrap();
        std::fs::write(&key_path, &server_key).unwrap();
        let (http_ca, tcp_ca) = (dir.join("http-ca.pem"), dir.join("tcp-ca.pem"));
        for path in [&http_ca, &tcp_ca] {
            std::fs::write(path, &ca.pem).unwrap();
        }
        let tcp_port = find_free_tcp_port();
        let option = |ca: &PathBuf| {
            serde_json::json!({ "clientAuth": {
                "clientAuthType": "RequireAndVerifyClientCert",
                "caFiles": [ca.to_str().unwrap()]
            } })
        };
        let dynamic = serde_json::json!({
            "tls": {
                "options": { https_option: option(&http_ca), "tcp-only": option(&tcp_ca) },
                "certificates": [{ "certFile": cert_path, "keyFile": key_path }]
            },
            "http": {
                "routers": { "r": {
                    "rule": format!("Host(`{HOST}`)"),
                    "service": "s",
                    "entryPoints": ["websecure"],
                    "tls": { "options": https_option }
                } },
                "services": { "s": { "loadBalancer": {
                    "servers": [{ "url": format!("http://{http_backend}") }]
                } } }
            },
            "tcp": {
                "routers": { "r": {
                    "rule": "HostSNI(`*`)",
                    "service": "s",
                    "entryPoints": [format!("tcp-{tcp_port}")],
                    "tls": { "options": "tcp-only" }
                } },
                "services": { "s": { "loadBalancer": {
                    "servers": [{ "address": tcp_backend.to_string() }]
                } } }
            }
        });
        let dynamic_config = dir.join("dynamic.yml");
        std::fs::write(&dynamic_config, dynamic.to_string()).unwrap();

        let (stop_tx, stop_rx) = watch::channel(false);
        let handles = spawn_pangolin_reconciler(
            PangolinControllerConfig {
                endpoint: format!("http://{pangolin}/api/v1/traefik-config"),
                poll_interval: POLL,
                config_token: None,
                api_base_url: format!("http://{pangolin}/api/v1"),
                dynamic_config_path: Some(dynamic_config.clone()),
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
                insecure_skip_verify: false,
                trust_ips: vec![],
                disable_default_cf_ips: false,
                allow_raw_resources: true,
                l4_bind_ip: "127.0.0.1".parse().unwrap(),
                tcp_entrypoints: Default::default(),
                udp_entrypoints: Default::default(),
                default_rule_syntax: Default::default(),
                access_log_options: Default::default(),
                metrics_export: Default::default(),
                server: ServerConfig::default(),
                tls_enabled: true,
                tracing: Default::default(),
                acme: AcmeManagerConfig {
                    enabled: false,
                    tls_enabled: true,
                    storage_dir: dir.clone(),
                    ..Default::default()
                },
            },
            stop_rx.clone(),
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(10), handles.reconciled.notified())
            .await
            .expect("first reconcile");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_port = listener.local_addr().unwrap().port();
        let state = Arc::clone(&handles.state_holder);
        let tls = Arc::clone(&handles.tls_holder);
        let mut server_stop = stop_rx;
        tokio::spawn(async move {
            let stop = async move {
                let _ = server_stop.changed().await;
            };
            let _ = serve_with_listener_and_tls_holder(listener, state, tls, stop).await;
        });
        Self {
            dir,
            http_ca,
            tcp_ca,
            dynamic_config,
            cert_path,
            key_path,
            server_cert,
            https_port,
            tcp_port,
            polled,
            handles,
            stops: vec![stop_http, stop_tcp, stop_pangolin, stop_tx],
        }
    }

    fn client(&self, ca: &ClientCa, alpn: &[&str]) -> TlsConnector {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["client.local".into()])
            .unwrap()
            .signed_by(&key, &ca.issuer)
            .unwrap();
        let alpn = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        build_tls_connector_with_client_cert(
            &self.server_cert,
            &cert.pem(),
            &key.serialize_pem(),
            alpn,
        )
    }

    async fn https_ok(&self, client: &TlsConnector) -> bool {
        match connect(client, self.https_port).await {
            Ok(mut stream) => get(&mut stream).await.is_some_and(|l| l.contains("200")),
            Err(_) => false,
        }
    }

    async fn tcp_ok(&self, client: &TlsConnector) -> bool {
        let Ok(mut stream) = connect(client, self.tcp_port).await else {
            return false;
        };
        let mut buf = [0u8; 64];
        stream.write_all(b"ping").await.is_ok()
            && matches!(stream.read(&mut buf).await, Ok(n) if &buf[..n] == b"rotate:ping")
    }

    fn tls_generation(&self) -> u64 {
        self.handles
            .acme_manager
            .tls_generation()
            .load(Ordering::SeqCst)
    }
}

async fn connect(client: &TlsConnector, port: u16) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let name = rustls::pki_types::ServerName::try_from(HOST).unwrap();
    client.connect(name, tcp).await
}

/// Returns the status line, or `None` when the server refused the connection.
async fn get(stream: &mut TlsStream<TcpStream>) -> Option<String> {
    let request = format!("GET /x HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut buf = vec![0u8; 16 * 1024];
    let n = stream.read(&mut buf).await.ok().filter(|n| *n > 0)?;
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    text.lines().next().map(String::from)
}

/// Wait until `check` returns true.
macro_rules! eventually {
    ($check:expr, $what:expr) => {{
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while !$check {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out: {}",
                $what
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }};
}

#[tokio::test]
async fn rotated_client_ca_files_revoke_open_and_new_connections() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("rotation", "https", &old_ca).await;
    let (old, new) = (gw.client(&old_ca, &[]), gw.client(&new_ca, &[]));
    let mut open = connect(&old, gw.https_port).await.unwrap();
    assert!(get(&mut open).await.unwrap().contains("200"));
    assert!(gw.tcp_ok(&old).await);

    std::fs::write(&gw.http_ca, &new_ca.pem).unwrap();
    eventually!(gw.https_ok(&new).await, "new CA trusted for HTTPS");
    assert!(
        !gw.https_ok(&old).await,
        "the removed CA must not be trusted, not even through a resumed session"
    );
    assert!(
        get(&mut open).await.unwrap().contains("421"),
        "an open connection must be forced to handshake again"
    );
    assert!(gw.tcp_ok(&old).await, "the TCP route uses another CA file");

    std::fs::write(&gw.tcp_ca, &new_ca.pem).unwrap();
    eventually!(gw.tcp_ok(&new).await, "new CA trusted for TCP");
    assert!(!gw.tcp_ok(&old).await);
}

#[tokio::test]
async fn unrelated_reloads_keep_the_tls_state() {
    let ca = ClientCa::new();
    let gw = Gateway::start("unrelated", "https", &ca).await;
    let generation = gw.tls_generation();
    let endpoints = || gw.handles.state_holder.load().config.endpoints.len();
    let before = endpoints();
    let unrelated = serde_json::json!({ "http": {
        "routers": { "other": {
            "rule": "Host(`other.example.com`)", "service": "o", "entryPoints": ["web"]
        } },
        "services": { "o": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:1" }] } } }
    } });
    gw.polled.write().1 = unrelated.to_string();
    eventually!(endpoints() == before + 1, "unrelated router added");
    assert_eq!(gw.tls_generation(), generation);
    assert!(gw.https_ok(&gw.client(&ca, &[])).await);
}

#[tokio::test]
async fn server_certificate_under_a_new_path_is_served_once_it_loads() {
    let ca = ClientCa::new();
    let gw = Gateway::start("server", "https", &ca).await;
    let old = gw.client(&ca, &[]);
    assert!(gw.https_ok(&old).await);

    let (cert_path, key_path) = (gw.dir.join("new.crt"), gw.dir.join("new.key"));
    let mut dynamic: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&gw.dynamic_config).unwrap()).unwrap();
    dynamic["tls"]["certificates"] =
        serde_json::json!([{ "certFile": cert_path, "keyFile": key_path }]);
    // Shows when the reload has been applied.
    dynamic["http"]["routers"]["marker"] = serde_json::json!({
        "rule": "Host(`marker.example.com`)", "service": "s", "entryPoints": ["web"]
    });
    let endpoints = || gw.handles.state_holder.load().config.endpoints.len();
    let before = endpoints();
    std::fs::write(&gw.dynamic_config, dynamic.to_string()).unwrap();
    eventually!(endpoints() == before + 1, "reload applied");
    for _ in 0..5 {
        assert!(
            gw.https_ok(&old).await,
            "the previous certificate is served"
        );
        tokio::time::sleep(POLL).await;
    }
    // Client CAs can still be changed meanwhile.
    let next_ca = ClientCa::new();
    std::fs::write(&gw.http_ca, &next_ca.pem).unwrap();
    let old = gw.client(&next_ca, &[]);
    eventually!(gw.https_ok(&old).await, "new client CA, same certificate");

    // The new files are picked up even though the Pangolin server no longer answers.
    gw.polled.write().0 = StatusCode::INTERNAL_SERVER_ERROR;
    tokio::time::sleep(POLL * 3).await;
    let (cert, key) = generate_self_signed_pem_pair(HOST);
    std::fs::write(&cert_path, &cert).unwrap();
    std::fs::write(&key_path, &key).unwrap();
    // This client accepts only the previous certificate.
    eventually!(!gw.https_ok(&old).await, "new certificate served");
    let name = rustls::pki_types::ServerName::try_from(HOST).unwrap();
    let trusting_new = build_tls_connector_trusting_pem(&cert);
    let tcp = TcpStream::connect(("127.0.0.1", gw.https_port)).await;
    let served = trusting_new.connect(name, tcp.unwrap()).await;
    assert!(served.is_ok(), "{:?}", served.err());
}

/// Echoes over TLS for as long as a connection is open.
async fn spawn_tls_tunnel_backend(cert: &str, key: &str) -> SocketAddr {
    let acceptor = build_tls_acceptor_for_pem(cert, key);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(sock).await {
                    let (mut read, mut write) = tokio::io::split(stream);
                    let mut buf = [0u8; 64];
                    while let Ok(n @ 1..) = read.read(&mut buf).await {
                        let _ = write.write_all(&buf[..n]).await;
                        let _ = write.flush().await;
                    }
                }
            });
        }
    });
    addr
}

/// Send `data` through a plain connection and expect it back.
async fn echoes(stream: &mut TcpStream, data: &[u8]) -> bool {
    let mut buf = vec![0u8; data.len()];
    stream.write_all(data).await.is_ok()
        && tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .is_ok_and(|r| r.is_ok())
        && buf == data
}

#[tokio::test]
async fn tcp_tunnels_survive_while_an_upstream_ca_file_is_missing() {
    let gw = Gateway::start("upstream", "https", &ClientCa::new()).await;
    // A listener that is removed cuts its tunnels at once.
    gw.handles
        .l4_manager
        .drain_timeout_ms()
        .store(0, Ordering::SeqCst);
    let (cert, key) = generate_self_signed_pem_pair("up.example.com");
    let backend = spawn_tls_tunnel_backend(&cert, &key).await;
    let (fallback, _stop_fallback) = spawn_plain_tcp_echo_backend("fallback").await;
    let ca_path = gw.dir.join("up-ca.pem");
    std::fs::write(&ca_path, &cert).unwrap();

    let mut dynamic: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&gw.dynamic_config).unwrap()).unwrap();
    let port = find_free_tcp_port();
    let router = |service: &str, priority: i64| {
        serde_json::json!({
            "rule": "HostSNI(`*`)",
            "service": service,
            "priority": priority,
            "entryPoints": [format!("tcp-{port}")]
        })
    };
    let tcp = &mut dynamic["tcp"];
    tcp["serversTransports"] = serde_json::json!({ "up": { "tls": {
        "serverName": "up.example.com", "rootCAs": [ca_path]
    } } });
    tcp["routers"]["up"] = router("up", 10);
    tcp["routers"]["fallback"] = router("fallback", 1);
    tcp["services"]["up"] = serde_json::json!({ "loadBalancer": {
        "serversTransport": "up",
        "servers": [{ "address": backend.to_string(), "tls": true }]
    } });
    tcp["services"]["fallback"] = serde_json::json!({ "loadBalancer": {
        "servers": [{ "address": fallback.to_string() }]
    } });
    std::fs::write(&gw.dynamic_config, dynamic.to_string()).unwrap();

    let open = async || TcpStream::connect(("127.0.0.1", port)).await;
    let works = async || match open().await {
        Ok(mut stream) => echoes(&mut stream, b"ping").await,
        Err(_) => false,
    };
    let errors = || {
        let snapshot = gw.handles.traefik_api_snapshot.load();
        snapshot.tcp_routers["up@file"].error.len()
    };
    eventually!(works().await, "TLS upstream reachable");
    let mut tunnel = open().await.unwrap();
    assert!(echoes(&mut tunnel, b"before").await);

    std::fs::remove_file(&ca_path).unwrap();
    eventually!(errors() == 1, "the failure is reported");
    for _ in 0..5 {
        let mut refused = open().await.expect("the port stays open");
        let _ = refused.write_all(b"ping").await;
        let mut answer = Vec::new();
        let _ = refused.read_to_end(&mut answer).await;
        assert!(
            answer.is_empty(),
            "closed without an answer, not even from the other router: {answer:?}"
        );
        assert!(echoes(&mut tunnel, b"meanwhile").await);
        tokio::time::sleep(POLL).await;
    }

    std::fs::write(&ca_path, &cert).unwrap();
    eventually!(works().await, "new connections work again");
    assert_eq!(errors(), 0);
    assert!(echoes(&mut tunnel, b"after").await);
}

#[tokio::test]
async fn mismatched_upstream_client_certificate_does_not_block_reloads() {
    let gw = Gateway::start("mismatch", "https", &ClientCa::new()).await;
    let (cert, _) = generate_self_signed_pem_pair("up.example.com");
    let (_, other_key) = generate_self_signed_pem_pair("up.example.com");
    let (cert_path, key_path) = (gw.dir.join("up.crt"), gw.dir.join("up.key"));
    std::fs::write(&cert_path, cert).unwrap();
    std::fs::write(&key_path, other_key).unwrap();

    let mut dynamic: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&gw.dynamic_config).unwrap()).unwrap();
    let router = |service: &str| {
        serde_json::json!({
            "rule": format!("Host(`{service}.example.com`)"),
            "service": service,
            "entryPoints": ["web"]
        })
    };
    let http = &mut dynamic["http"];
    http["serversTransports"] = serde_json::json!({ "up": {
        "certificates": [{ "certFile": cert_path, "keyFile": key_path }]
    } });
    http["routers"]["up"] = router("up");
    http["routers"]["plain"] = router("plain");
    http["services"]["up"] = serde_json::json!({ "loadBalancer": {
        "serversTransport": "up", "servers": [{ "url": "https://127.0.0.1:1" }]
    } });
    http["services"]["plain"] =
        serde_json::json!({ "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:1" }] } });
    std::fs::write(&gw.dynamic_config, dynamic.to_string()).unwrap();

    let status = |name: &str| {
        let state = gw.handles.state_holder.load();
        let path = format!("/__pangolin/{name}@file");
        let endpoint = state.config.endpoints.iter().find(|e| e.path == path)?;
        Some(endpoint.static_status.map(|s| s.as_u16()))
    };
    eventually!(status("plain") == Some(None), "unrelated router added");
    assert_eq!(status("up"), Some(Some(503)));

    let (cert, key) = generate_self_signed_pem_pair("up.example.com");
    std::fs::write(&cert_path, cert).unwrap();
    std::fs::write(&key_path, key).unwrap();
    eventually!(status("up") == Some(None), "matching files picked up");
}

#[tokio::test]
async fn rotated_default_client_ca_revokes_an_open_http2_connection() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("default", "default", &old_ca).await;
    let stream = connect(&gw.client(&old_ca, &["h2"]), gw.https_port)
        .await
        .unwrap();
    let (mut h2, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(connection);
    let mut status = async || {
        let request = Request::get(format!("https://{HOST}/x"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        h2.send_request(request).await.unwrap().status()
    };
    assert_eq!(status().await, StatusCode::OK);

    std::fs::write(&gw.http_ca, &new_ca.pem).unwrap();
    let new = gw.client(&new_ca, &[]);
    eventually!(gw.https_ok(&new).await, "new default CA trusted");
    assert_eq!(status().await, StatusCode::MISDIRECTED_REQUEST);
    assert!(!gw.https_ok(&gw.client(&old_ca, &[])).await);
}

#[tokio::test]
async fn client_ca_rotation_does_not_depend_on_successful_reloads() {
    let mut ca = ClientCa::new();
    let gw = Gateway::start("failing", "https", &ca).await;
    for failure in ["poll", "JSON", "dynamic config"] {
        *gw.polled.write() = match failure {
            "poll" => (StatusCode::INTERNAL_SERVER_ERROR, String::new()),
            "JSON" => (StatusCode::OK, "{".into()),
            _ => (StatusCode::OK, "{}".into()),
        };
        if failure == "dynamic config" {
            std::fs::write(&gw.dynamic_config, "http: [").unwrap();
        }
        // Let a tick that started before the failure finish.
        tokio::time::sleep(POLL * 3).await;

        let next = ClientCa::new();
        for path in [&gw.http_ca, &gw.tcp_ca] {
            std::fs::write(path, &next.pem).unwrap();
        }
        let (old, new) = (gw.client(&ca, &[]), gw.client(&next, &[]));
        eventually!(gw.https_ok(&new).await, format!("HTTPS, failing {failure}"));
        eventually!(gw.tcp_ok(&new).await, format!("TCP, failing {failure}"));
        assert!(!gw.https_ok(&old).await && !gw.tcp_ok(&old).await);
        ca = next;
    }
}

#[tokio::test]
async fn client_ca_file_that_disappears_rejects_until_it_is_back() {
    let ca = ClientCa::new();
    let gw = Gateway::start("missing", "https", &ca).await;
    let client = gw.client(&ca, &[]);
    assert!(gw.https_ok(&client).await && gw.tcp_ok(&client).await);
    // No reload happens, so only the check of the files themselves can notice.
    gw.polled.write().0 = StatusCode::INTERNAL_SERVER_ERROR;
    tokio::time::sleep(POLL * 3).await;

    for path in [&gw.http_ca, &gw.tcp_ca] {
        std::fs::remove_file(path).unwrap();
    }
    eventually!(!gw.https_ok(&client).await, "HTTPS rejects");
    eventually!(!gw.tcp_ok(&client).await, "TCP rejects");
    // Both files may have been noticed on different ticks.
    tokio::time::sleep(POLL * 3).await;
    let generation = gw.tls_generation();
    tokio::time::sleep(POLL * 5).await;
    assert_eq!(
        gw.tls_generation(),
        generation,
        "a file that stays missing must not cause rebuilds"
    );

    for path in [&gw.http_ca, &gw.tcp_ca] {
        std::fs::write(path, &ca.pem).unwrap();
    }
    eventually!(gw.https_ok(&client).await, "HTTPS recovers");
    eventually!(gw.tcp_ok(&client).await, "TCP recovers");
}

/// An `AcmeManager` with one mTLS host, driven directly instead of by the controller.
struct Manager {
    dir: PathBuf,
    ca: PathBuf,
    manager: Arc<axle::acme::manager::AcmeManager>,
    live: Arc<RwLock<Option<Arc<axle::tls::PerHostTlsConfig>>>>,
    acceptor: axle::server::TlsAcceptorHolder,
}

impl Drop for Manager {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Manager {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("axle_ca_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let acceptor = Arc::new(ArcSwap::from_pointee(None));
        let manager = axle::acme::manager::AcmeManager::new(
            AcmeManagerConfig {
                enabled: false,
                tls_enabled: true,
                storage_dir: dir.clone(),
                ..Default::default()
            },
            Arc::new(axle::acme::challenge::AcmeChallengeStore::new()),
            Arc::clone(&acceptor),
        )
        .unwrap();
        let live = Arc::new(RwLock::new(None));
        let published = Arc::clone(&live);
        manager.set_per_host_tls_callback(move |per_host| *published.write() = per_host);
        Self {
            ca: dir.join("ca.pem"),
            dir,
            manager,
            live,
            acceptor,
        }
    }

    /// Apply a configuration using the given server certificate, if any.
    fn update(&self, identity: Option<&(String, String)>) {
        self.update_with(identity, None);
    }

    /// Also set the options of the listener default.
    fn update_with(
        &self,
        identity: Option<&(String, String)>,
        default: Option<axle::tls::TlsServerOptions>,
    ) {
        let ca = self.ca.to_str().unwrap().to_string();
        let certs = identity.map(|(cert, key)| {
            let path = |name: &str| self.dir.join(name).to_str().unwrap().to_string();
            std::fs::write(path("server.crt"), cert).unwrap();
            std::fs::write(path("server.key"), key).unwrap();
            axle::acme::manager::FileTlsCertRef {
                cert_file: path("server.crt"),
                key_file: path("server.key"),
                is_default: false,
            }
        });
        self.manager.update_desired_full(
            Default::default(),
            vec![axle::tls::PerHostTlsEntry {
                host: HOST.into(),
                options: Arc::new(axle::tls::TlsServerOptions {
                    default_client_auth: Some((vec![ca.clone()], true)),
                    ..Default::default()
                }),
            }],
            default,
            certs.into_iter().collect(),
            [ca].into(),
        );
    }

    fn write_new_ca(&self) {
        std::fs::write(&self.ca, ClientCa::new().pem).unwrap();
    }

    fn policy(&self) -> u64 {
        let live = self.live.read();
        live.as_ref().unwrap().policy_hash_for_host(Some(HOST))
    }

    fn generation(&self) -> u64 {
        self.manager.tls_generation().load(Ordering::SeqCst)
    }

    /// Check the CA files several times and return what was logged.
    fn refresh_repeatedly(&self) -> String {
        #[derive(Clone, Default)]
        struct Sink(Arc<RwLock<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.write().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..3 {
                self.manager.refresh_client_cas();
            }
        });
        let logs = sink.0.read().clone();
        String::from_utf8(logs).unwrap()
    }
}

/// The file is unreadable exactly while an unrelated reload rebuilds the TLS state, so the reload
/// after it sees nothing new.
#[test]
fn client_ca_file_unreadable_during_a_reload_is_loaded_later() {
    let m = Manager::new("unreadable");
    m.update(None);
    let (rejecting, before) = (m.policy(), m.generation());
    assert_eq!(m.refresh_repeatedly(), "", "still missing: nothing to do");
    assert_eq!(m.generation(), before);

    m.write_new_ca();
    m.manager.refresh_client_cas();
    let first = m.policy();
    assert_ne!(first, rejecting);
    assert_eq!(m.generation(), before + 1);
    assert_eq!(m.refresh_repeatedly(), "", "unchanged: nothing to do");
    assert_eq!(m.generation(), before + 1);

    m.write_new_ca();
    m.manager.refresh_client_cas();
    assert!(![rejecting, first].contains(&m.policy()));
}

#[test]
fn unusable_server_certificates_do_not_block_client_ca_changes() {
    for healthy_before in [true, false] {
        let m = Manager::new(&format!("unusable_{healthy_before}"));
        m.write_new_ca();
        if healthy_before {
            m.update(Some(&generate_self_signed_pem_pair(HOST)));
        }
        let resolver = m.manager.sni_resolver_holder();
        let served = || {
            let key = resolver.load().resolve_name(Some(HOST))?;
            Some(key.cert[0].to_vec())
        };
        let certificate = served();
        assert_eq!(certificate.is_some(), healthy_before);

        m.update(Some(&unusable_identity()));
        assert_eq!(served(), certificate, "live certificates are kept");
        let (policy, generation) = (m.policy(), m.generation());
        m.write_new_ca();
        m.manager.refresh_client_cas();
        assert_ne!(m.policy(), policy);
        assert_eq!(m.generation(), generation + 1);
        assert_eq!(served(), certificate);

        assert_eq!(m.refresh_repeatedly(), "", "unchanged: nothing to do");
        assert_eq!(m.generation(), generation + 1);
    }
}

#[tokio::test]
async fn default_tls_options_rejected_by_rustls_fail_closed() {
    use axle::tls::{default_mtls_policy_hash_for_config, PerHostTlsConfig, SniCertResolver};

    // Valid names, but no protocol version is left that could use them.
    let file: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "tls": { "options": { "default": {
            "maxVersion": "VersionTLS12",
            "cipherSuites": ["TLS_AES_128_GCM_SHA256"]
        } } }
    }))
    .unwrap();
    let translator = TranslatorOptions {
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
    let unusable =
        translate_pangolin_configs(&file, &Default::default(), &translator).default_tls_options;
    assert!(!unusable.fail_closed, "the translator accepts them");

    let m = Manager::new("rejected");
    m.write_new_ca();
    let identity = generate_self_signed_pem_pair(HOST);
    m.update(Some(&identity));
    let client = build_tls_connector_trusting_pem(&identity.0);
    let acceptor = || m.acceptor.load().as_ref().clone().unwrap();
    let handshake = async || {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let name = rustls::pki_types::ServerName::try_from(HOST).unwrap();
        let (client, server) = tokio::join!(
            client.connect(name, client_io),
            acceptor().accept(server_io)
        );
        client.is_ok() && server.is_ok()
    };
    assert!(handshake().await);

    let generation = m.generation();
    m.update_with(Some(&identity), Some(unusable));
    assert_eq!(m.generation(), generation + 1);
    assert!(!handshake().await);
    let reject_all = PerHostTlsConfig::build_with_per_host_options(
        Arc::new(SniCertResolver::empty()),
        &[],
        &axle::tls::TlsServerOptions {
            fail_closed: true,
            ..Default::default()
        },
    )
    .default_policy_hash();
    assert_eq!(
        default_mtls_policy_hash_for_config(acceptor().config()),
        reject_all
    );
    let live = m.live.read().clone().unwrap();
    assert_eq!(live.default_policy_hash(), reject_all);
}

#[tokio::test]
async fn client_ca_rotation_does_not_wait_for_an_unresponsive_pangolin_server() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("hanging", "https", &old_ca).await;
    let (old, new) = (gw.client(&old_ca, &[]), gw.client(&new_ca, &[]));
    gw.polled.write().1 = NEVER_ANSWER.into();
    // The next poll now hangs until its 10 s timeout.
    tokio::time::sleep(POLL * 3).await;

    let rotated = tokio::time::Instant::now();
    for path in [&gw.http_ca, &gw.tcp_ca] {
        std::fs::write(path, &new_ca.pem).unwrap();
    }
    eventually!(gw.https_ok(&new).await, "new CA trusted for HTTPS");
    eventually!(gw.tcp_ok(&new).await, "new CA trusted for TCP");
    assert!(
        rotated.elapsed() < Duration::from_secs(5),
        "took {:?}, although the poll interval is {POLL:?}",
        rotated.elapsed()
    );
    assert!(!gw.https_ok(&old).await && !gw.tcp_ok(&old).await);
}

/// A certificate and key that match, for a name that cannot be used for SNI.
fn unusable_identity() -> (String, String) {
    generate_self_signed_pem_pair("bad..name")
}

#[tokio::test]
async fn client_ca_rotation_applies_while_no_server_certificate_is_usable() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("certificate", "https", &old_ca).await;
    let (old, new) = (gw.client(&old_ca, &[]), gw.client(&new_ca, &[]));
    let mut open = connect(&old, gw.https_port).await.unwrap();
    assert!(get(&mut open).await.unwrap().contains("200"));

    let (cert, key) = unusable_identity();
    std::fs::write(&gw.cert_path, cert).unwrap();
    std::fs::write(&gw.key_path, key).unwrap();
    let loaded = || {
        let certs = gw.handles.acme_manager.active_certs_metadata();
        certs.iter().any(|(_, sans, _)| sans == &["bad..name"])
    };
    eventually!(loaded(), "unusable certificate loaded");
    assert!(
        gw.https_ok(&old).await,
        "the previous certificate is served"
    );

    // These clients accept only the original server certificate.
    for path in [&gw.http_ca, &gw.tcp_ca] {
        std::fs::write(path, &new_ca.pem).unwrap();
    }
    eventually!(gw.https_ok(&new).await, "new CA trusted for HTTPS");
    eventually!(gw.tcp_ok(&new).await, "new CA trusted for TCP");
    assert!(!gw.https_ok(&old).await && !gw.tcp_ok(&old).await);
    assert!(get(&mut open).await.unwrap().contains("421"));

    tokio::time::sleep(POLL * 3).await;
    let generation = gw.tls_generation();
    tokio::time::sleep(POLL * 5).await;
    assert_eq!(gw.tls_generation(), generation, "nothing changed");
}
