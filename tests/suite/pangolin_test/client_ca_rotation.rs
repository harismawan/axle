//! Certificate and key files replaced on disk while `axle pangolin` is running.

use super::*;
use axle::pangolin::controller::PangolinControllerHandles;
use std::path::{Path, PathBuf};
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
        // CRLs are looked up by the name of the CA.
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let name = format!("CA {}", COUNT.fetch_add(1, Ordering::SeqCst));
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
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
        Self::start_polling_every(POLL, name, https_option, ca).await
    }

    async fn start_polling_every(
        poll_interval: Duration,
        name: &str,
        https_option: &str,
        ca: &ClientCa,
    ) -> Self {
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
                poll_interval,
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
        self.client_until(ca, alpn, Duration::from_secs(24 * 60 * 60))
    }

    /// A client whose certificate expires after `lifetime`.
    fn client_until(&self, ca: &ClientCa, alpn: &[&str], lifetime: Duration) -> TlsConnector {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["client.local".into()]).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + now.unwrap() + lifetime;
        let cert = params.signed_by(&key, &ca.issuer).unwrap();
        let alpn = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        build_tls_connector_with_client_cert(
            &self.server_cert,
            &cert.pem(),
            &key.serialize_pem(),
            alpn,
        )
    }

    /// Serve HTTP/3 as well, which always uses `tls.options.default`.
    fn serve_http3(&self) -> SocketAddr {
        let state = Arc::clone(&self.handles.state_holder);
        let tls = Arc::clone(&self.handles.tls_holder);
        let settings =
            axle::tls::QuicTransportSettings::from_server_config(&state.load().config.server);
        let any = "127.0.0.1:0".parse().unwrap();
        let (endpoint, shared) = axle::http3::bind_http3_endpoint(any, &tls, settings).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let mut stop = self.stops.last().unwrap().subscribe();
        tokio::spawn(async move {
            let stop = async move {
                let _ = stop.changed().await;
            };
            let permits = Arc::new(tokio::sync::Semaphore::new(100));
            axle::http3::serve_http3_listener(endpoint, shared, state, tls, false, permits, stop)
                .await
        });
        addr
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
        self.handles.acme_manager.tls_generation().load().number
    }
}

async fn connect(client: &TlsConnector, port: u16) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let name = rustls::pki_types::ServerName::try_from(HOST).unwrap();
    client.connect(name, tcp).await
}

/// Connect and see something echoed, as TLS 1.3 clients learn late that they were rejected.
async fn connect_and_use(client: &TlsConnector, port: u16) -> std::io::Result<()> {
    let mut stream = connect(client, port).await?;
    stream.write_all(b"x").await?;
    stream.read_u8().await.map(drop)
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

/// Replace a file at once, as one that is just being written may be read while it is empty. Without client
/// CAs, all clients are refused as if theirs were revoked, but open connections stay.
fn replace_file(path: &Path, contents: &str) {
    let new = path.with_extension("new");
    std::fs::write(&new, contents).unwrap();
    std::fs::rename(&new, path).unwrap();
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
    assert_eq!(get(&mut open).await, None, "an open connection is closed");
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
    gw.replace_dynamic_config(&dynamic);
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
    gw.replace_dynamic_config(&dynamic);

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
    gw.replace_dynamic_config(&dynamic);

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
        let response = h2.send_request(request).await.ok()?;
        // Requests in between do not get through either.
        assert!([200, 421].contains(&response.status().as_u16()));
        Some(response.status())
    };
    assert_eq!(status().await, Some(StatusCode::OK));

    std::fs::write(&gw.http_ca, &new_ca.pem).unwrap();
    let new = gw.client(&new_ca, &[]);
    eventually!(gw.https_ok(&new).await, "new default CA trusted");
    eventually!(status().await.is_none(), "the open connection is closed");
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
        self.manager.tls_generation().load().number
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

/// The limits of `inFlightConn` and `inFlightReq` hold over all generations of the configuration.
#[tokio::test]
async fn in_flight_limits_count_across_reloads() {
    let gw = Gateway::start("in_flight", "https", &ClientCa::new()).await;
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = sock.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    let (held_tx, mut held) = tokio::sync::mpsc::unbounded_channel();
    let http_backend = spawn_mock_http(move |request| {
        let held = held_tx.clone();
        async move {
            if request.uri().path() == "/hold" {
                let _ = held.send(());
                std::future::pending::<()>().await;
            }
            Response::new(full_body("ok"))
        }
    })
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let state = Arc::clone(&gw.handles.state_holder);
    tokio::spawn(serve_with_listener(
        listener,
        state,
        None,
        std::future::pending(),
    ));

    let ports = [find_free_tcp_port(), find_free_tcp_port()];
    // `generation` changes the second TCP route, but not the first one.
    let reload = async |tcp_amount: usize, http_amount: usize, generation: usize| {
        let tcp_router = |port: u16, priority: usize| {
            serde_json::json!({
                "rule": "HostSNI(`*`)", "service": "s", "priority": priority,
                "middlewares": ["limit"], "entryPoints": [format!("tcp-{port}")]
            })
        };
        let marker = format!("marker{generation}");
        let http_router = |host: &str| {
            serde_json::json!({
                "rule": format!("Host(`{host}.example.com`)"), "service": "s",
                "middlewares": ["limit"], "entryPoints": ["web"]
            })
        };
        let cfg = serde_json::json!({
            "tcp": {
                "middlewares": { "limit": { "inFlightConn": { "amount": tcp_amount } } },
                "routers": { "a": tcp_router(ports[0], 1), "b": tcp_router(ports[1], generation) },
                "services": { "s": { "loadBalancer": {
                    "servers": [{ "address": echo_addr.to_string() }]
                } } }
            },
            "http": {
                "middlewares": { "limit": { "inFlightReq": { "amount": http_amount } } },
                "routers": { "app": http_router("app"), &marker: http_router(&marker) },
                "services": { "s": { "loadBalancer": {
                    "servers": [{ "url": format!("http://{http_backend}") }]
                } } }
            }
        });
        gw.polled.write().1 = cfg.to_string();
        let marker = format!("{marker}@http");
        let is_applied = || {
            let snapshot = gw.handles.traefik_api_snapshot.load();
            snapshot.http_routers.contains_key(&marker)
        };
        eventually!(is_applied(), "reload applied");
    };
    let open = async |port: u16| {
        // It is bound a moment after the first reload.
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
        echoes(&mut stream, b"ping").await.then_some(stream)
    };
    let request = async |path: &str| {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n");
        let mut stream = TcpStream::connect(http_addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream
    };
    let status = async || {
        let mut answer = String::new();
        let mut stream = request("/").await;
        stream.read_to_string(&mut answer).await.unwrap();
        answer.split(' ').nth(1).unwrap_or_default().to_string()
    };

    reload(2, 1, 1).await;
    eventually!(open(ports[0]).await.is_some(), "the first port is bound");
    eventually!(open(ports[1]).await.is_some(), "the second port is bound");
    assert_eq!(status().await, "200");
    let mut tunnels = Vec::new();
    eventually!(
        {
            tunnels.extend(open(ports[0]).await);
            !tunnels.is_empty()
        },
        "a slot is free again"
    );
    let held_request = request("/hold").await;
    held.recv().await.unwrap();

    reload(2, 1, 2).await;
    eventually!(
        {
            tunnels.extend(open(ports[1]).await);
            tunnels.len() == 2
        },
        "a second connection is allowed"
    );
    for port in ports {
        assert!(open(port).await.is_none(), "both ports share the limit");
    }
    assert_eq!(status().await, "429", "the old request still counts");

    reload(3, 2, 3).await;
    tunnels.push(open(ports[0]).await.expect("the limit is higher"));
    assert!(open(ports[1]).await.is_none());
    assert_eq!(status().await, "200");

    reload(1, 1, 4).await;
    for tunnel in &mut tunnels {
        assert!(echoes(tunnel, b"still open").await);
    }
    assert!(open(ports[0]).await.is_none());
    assert_eq!(status().await, "429");
    tunnels.truncate(1);
    for port in ports {
        assert!(open(port).await.is_none(), "one connection is left");
    }
    drop((tunnels, held_request));
    eventually!(open(ports[1]).await.is_some(), "all slots are released");
    eventually!(status().await == "200", "the request has ended");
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
    assert_eq!(get(&mut open).await, None);

    tokio::time::sleep(POLL * 3).await;
    let generation = gw.tls_generation();
    tokio::time::sleep(POLL * 5).await;
    assert_eq!(gw.tls_generation(), generation, "nothing changed");
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

type H3Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// Something in progress on an open connection.
enum Live {
    /// A tunnel to a backend that sends everything back.
    Tunnel(Box<dyn Io>),
    /// A response that goes on forever.
    Http1(Box<dyn Io>),
    Http2(Incoming),
    Http3(Box<H3Stream>),
}

/// Part of every endless response, and increased by every check for one, so that something buffered
/// before does not count as a sign of life.
static CHECKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl Live {
    /// What the response goes on with.
    async fn read(&mut self) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 1024];
        match self {
            Self::Tunnel(io) | Self::Http1(io) => {
                let n = io.read(&mut buf).await.ok().filter(|n| *n > 0)?;
                buf.truncate(n);
                Some(buf)
            }
            Self::Http2(body) => Some(body.frame().await?.ok()?.into_data().ok()?.to_vec()),
            Self::Http3(stream) => {
                use bytes::Buf;
                let mut data = stream.recv_data().await.ok()??;
                Some(data.copy_to_bytes(data.remaining()).to_vec())
            }
        }
    }

    async fn is_open(&mut self) -> bool {
        let next = async {
            if let Self::Tunnel(io) = self {
                let sent = io.write_all(b"x").await.is_ok() && io.flush().await.is_ok();
                return sent && self.read().await.is_some();
            }
            let check = CHECKS.fetch_add(1, Ordering::SeqCst) + 1;
            let mut seen = Vec::new();
            loop {
                let Some(data) = self.read().await else {
                    return false;
                };
                seen.extend(data);
                let text = String::from_utf8_lossy(&seen);
                let checks = text.split('<').filter_map(|part| part.split_once('>'));
                if checks
                    .filter_map(|(n, _)| n.parse().ok())
                    .any(|n: u64| n >= check)
                {
                    return true;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), next)
            .await
            .unwrap_or(false)
    }
}

async fn all_open(connections: &mut [(&str, Live)]) -> bool {
    for (name, connection) in connections {
        if !connection.is_open().await {
            println!("{name} is closed");
            return false;
        }
    }
    true
}

async fn all_closed(connections: &mut [(&str, Live)]) -> bool {
    for (name, connection) in connections {
        if connection.is_open().await {
            println!("{name} is open");
            return false;
        }
    }
    true
}

/// Answers `/ws` with a WebSocket and `/stream` with an endless response. Anything that is not HTTP is
/// echoed. Counts its open connections.
async fn spawn_live_backend() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    async fn serve(mut stream: TcpStream) -> std::io::Result<()> {
        let mut buf = [0u8; 8192];
        let mut n = stream.read(&mut buf).await?;
        if buf.starts_with(b"GET ") {
            if buf.starts_with(b"GET /stream") {
                let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                stream.write_all(head.as_bytes()).await?;
                loop {
                    let check = format!("<{:06}>", CHECKS.load(Ordering::SeqCst));
                    stream
                        .write_all(format!("8\r\n{check}\r\n").as_bytes())
                        .await?;
                    tokio::select! {
                        n = stream.read(&mut buf) => if n? == 0 { return Ok(()) },
                        _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                    }
                }
            }
            if !buf.starts_with(b"GET /ws") {
                let answer = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                return stream.write_all(answer.as_bytes()).await;
            }
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let key = head.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| value.trim().to_string())
            });
            let accept = {
                use base64::prelude::*;
                let key = format!("{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key.unwrap());
                let digest = aws_lc_rs::digest::digest(
                    &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
                    key.as_bytes(),
                );
                BASE64_STANDARD.encode(digest)
            };
            let answer = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(answer.as_bytes()).await?;
            n = stream.read(&mut buf).await?;
        }
        while n > 0 {
            stream.write_all(&buf[..n]).await?;
            n = stream.read(&mut buf).await?;
        }
        Ok(())
    }
    let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&open);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let count = Arc::clone(&count);
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = serve(stream).await;
                count.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (addr, open)
}

impl Gateway {
    fn edit_dynamic_config(&self, edit: impl FnOnce(&mut serde_json::Value)) {
        let mut dynamic: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&self.dynamic_config).unwrap()).unwrap();
        edit(&mut dynamic);
        self.replace_dynamic_config(&dynamic);
    }

    fn replace_dynamic_config(&self, dynamic: &serde_json::Value) {
        replace_file(&self.dynamic_config, &dynamic.to_string());
    }

    /// Use a backend of `spawn_live_backend` for everything.
    async fn use_live_backend(&self, probe: &TlsConnector) -> Arc<std::sync::atomic::AtomicUsize> {
        let (addr, open) = spawn_live_backend().await;
        self.edit_dynamic_config(|dynamic| {
            for (protocol, server) in [
                (
                    "http",
                    serde_json::json!({ "url": format!("http://{addr}") }),
                ),
                ("tcp", serde_json::json!({ "address": addr.to_string() })),
            ] {
                dynamic[protocol]["services"]["s"]["loadBalancer"]["servers"] =
                    serde_json::json!([server]);
            }
        });
        eventually!(
            match connect(probe, self.tcp_port).await {
                Ok(tunnel) => {
                    let mut tunnel = Live::Tunnel(Box::new(tunnel));
                    tunnel.is_open().await && tunnel.is_open().await
                }
                Err(_) => false,
            },
            "live backend in use"
        );
        eventually!(open.load(Ordering::SeqCst) == 0, "probes are done");
        open
    }

    /// Open connections of every kind. HTTP/2 has several streams on one.
    async fn open_live(&self, ca: &ClientCa) -> Vec<(&'static str, Live)> {
        let http1 = self.client(ca, &["http/1.1"]);
        self.open_live_with(&http1, &self.client(ca, &["h2"])).await
    }

    async fn open_live_with(
        &self,
        http1: &TlsConnector,
        http2: &TlsConnector,
    ) -> Vec<(&'static str, Live)> {
        let request = |path: &str, headers: &str| {
            format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\n{headers}\r\n")
        };
        let mut stream = connect(http1, self.https_port).await.unwrap();
        let head = request("/stream", "");
        stream.write_all(head.as_bytes()).await.unwrap();
        let response = Live::Http1(Box::new(stream));

        let mut stream = connect(http1, self.https_port).await.unwrap();
        let head = request(
            "/ws",
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            answer.push(stream.read_u8().await.unwrap());
        }
        assert!(answer.starts_with(b"HTTP/1.1 101"));
        let web_socket = Live::Tunnel(Box::new(stream));

        let stream = connect(http2, self.https_port).await.unwrap();
        let (mut h2, connection) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(stream),
        )
        .await
        .unwrap();
        tokio::spawn(connection);
        let get = Request::get(format!("https://{HOST}/stream"));
        let get = get.body(Full::new(Bytes::new())).unwrap();
        let http2_response = Live::Http2(h2.send_request(get).await.unwrap().into_body());
        let mut upgrade = Request::connect(format!("https://{HOST}/ws"))
            .header("sec-websocket-version", "13")
            .body(Full::new(Bytes::new()))
            .unwrap();
        upgrade
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("websocket"));
        let mut answer = h2.send_request(upgrade).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let upgraded = hyper::upgrade::on(&mut answer).await.unwrap();
        let http2_web_socket = Live::Tunnel(Box::new(TokioIo::new(upgraded)));

        let tunnel = connect(http1, self.tcp_port).await.unwrap();
        vec![
            ("HTTP/1.1 response", response),
            ("HTTP/1.1 WebSocket", web_socket),
            ("HTTP/2 response", http2_response),
            ("HTTP/2 WebSocket", http2_web_socket),
            ("TCP tunnel", Live::Tunnel(Box::new(tunnel))),
        ]
    }

    fn write_client_cas(&self, cas: &[&ClientCa]) {
        let bundle: String = cas.iter().map(|ca| ca.pem.as_str()).collect();
        for path in [&self.http_ca, &self.tcp_ca] {
            replace_file(path, &bundle);
        }
    }
}

#[tokio::test]
async fn open_connections_are_closed_once_their_client_certificate_is_not_accepted() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("live", "https", &old_ca).await;
    let (old, new) = (gw.client(&old_ca, &[]), gw.client(&new_ca, &[]));
    let upstream = gw.use_live_backend(&old).await;
    let mut revoked = gw.open_live(&old_ca).await;
    let mut idle = connect(&old, gw.https_port).await.unwrap();
    assert!(get(&mut idle).await.unwrap().contains("200"));
    assert!(all_open(&mut revoked).await);

    gw.write_client_cas(&[&old_ca, &new_ca]);
    eventually!(gw.https_ok(&new).await, "another CA trusted for HTTPS");
    eventually!(
        connect_and_use(&new, gw.tcp_port).await.is_ok(),
        "and for TCP"
    );
    // Its certificate expires while the connections are open.
    let mut kept = {
        let lifetime = Duration::from_secs(4);
        let expiring = |alpn| gw.client_until(&new_ca, &[alpn], lifetime);
        gw.open_live_with(&expiring("http/1.1"), &expiring("h2"))
            .await
    };
    let expired = tokio::time::Instant::now() + Duration::from_secs(5);
    assert!(all_open(&mut revoked).await, "adding a CA changes nothing");

    for path in [&gw.http_ca, &gw.tcp_ca] {
        std::fs::remove_file(path).unwrap();
    }
    eventually!(!gw.https_ok(&new).await, "HTTPS rejects");
    eventually!(
        connect_and_use(&new, gw.tcp_port).await.is_err(),
        "TCP rejects"
    );
    tokio::time::sleep(POLL * 3).await;
    assert!(all_open(&mut revoked).await && all_open(&mut kept).await);

    tokio::time::sleep_until(expired).await;
    gw.write_client_cas(&[&new_ca]);
    eventually!(gw.https_ok(&new).await, "HTTPS accepts the new CA");
    eventually!(all_closed(&mut revoked).await, "revoked ones are closed");
    assert!(all_open(&mut kept).await);
    assert_eq!(get(&mut idle).await, None);
    // HTTP/2 streams have their own upstream connections.
    eventually!(
        upstream.load(Ordering::SeqCst) == kept.len(),
        "the backend connections of revoked ones are closed"
    );
}

/// The next regular check of client certificates is seconds away then.
#[tokio::test]
async fn a_reload_that_changes_client_cas_applies_to_connections_at_once() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let interval = Duration::from_secs(4);
    let gw = Gateway::start_polling_every(interval, "at_once", "https", &old_ca).await;
    let (old, new) = (gw.client(&old_ca, &[]), gw.client(&new_ca, &[]));
    let new_path = gw.dir.join("new-ca.pem");
    std::fs::write(&new_path, &new_ca.pem).unwrap();
    gw.use_live_backend(&old).await;
    let mut revoked = gw.open_live(&old_ca).await;

    gw.edit_dynamic_config(|dynamic| {
        for option in ["https", "tcp-only"] {
            dynamic["tls"]["options"][option]["clientAuth"]["caFiles"] =
                serde_json::json!([new_path]);
        }
        dynamic["http"]["routers"]["marker"] = dynamic["http"]["routers"]["r"].clone();
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let is_applied = || {
        let snapshot = gw.handles.traefik_api_snapshot.load();
        snapshot.http_routers.contains_key("marker@file")
    };
    while !is_applied() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let applied = tokio::time::Instant::now();
    for _ in 0..3 {
        connect_and_use(&new, gw.tcp_port).await.expect("TCP");
        assert!(gw.https_ok(&new).await);
    }
    assert!(connect_and_use(&old, gw.tcp_port).await.is_err());
    eventually!(all_closed(&mut revoked).await, "revoked ones are closed");
    assert!(applied.elapsed() < interval / 2, "{:?}", applied.elapsed());
}

/// Nothing but `tls.options.default` changes, which the TCP router does not even mention.
#[tokio::test]
async fn changed_default_options_apply_to_open_tunnels() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("default_options", "default", &old_ca).await;
    let (old, new) = (gw.client(&old_ca, &[]), gw.client(&new_ca, &[]));
    gw.use_live_backend(&old).await;
    gw.edit_dynamic_config(|dynamic| {
        dynamic["tcp"]["routers"]["r"]["tls"] = serde_json::json!({});
    });
    let new_path = gw.dir.join("new-ca.pem");
    std::fs::write(&new_path, &new_ca.pem).unwrap();
    let use_cas = |cas: &[&PathBuf]| {
        gw.edit_dynamic_config(|dynamic| {
            dynamic["tls"]["options"]["default"]["clientAuth"]["caFiles"] = serde_json::json!(cas);
        });
    };
    use_cas(&[&gw.http_ca, &new_path]);
    let is_accepted =
        async |client: &TlsConnector| connect_and_use(client, gw.tcp_port).await.is_ok();
    eventually!(
        is_accepted(&new).await,
        "the route uses the default options"
    );
    let open = async |client: &TlsConnector| {
        let stream = connect(client, gw.tcp_port).await.unwrap();
        [("TCP tunnel", Live::Tunnel(Box::new(stream)))]
    };
    let (mut revoked, mut kept) = (open(&old).await, open(&new).await);
    assert!(all_open(&mut revoked).await && all_open(&mut kept).await);
    use_cas(&[&new_path]);
    eventually!(all_closed(&mut revoked).await, "revoked ones are closed");
    assert!(all_open(&mut kept).await && !is_accepted(&old).await);
}

/// The certificate is not sent again when a TLS session is resumed.
#[tokio::test]
async fn resumed_sessions_are_revoked_as_well() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("resumed", "https", &old_ca).await;
    let old = gw.client(&old_ca, &[]);
    gw.use_live_backend(&old).await;
    let open = async |port: u16, request: String| {
        let mut stream = connect(&old, port).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        // The session tickets come with the first data.
        assert!(stream.read_u8().await.is_ok());
        let kind = stream.get_ref().1.handshake_kind().unwrap();
        (kind, stream)
    };
    let request = format!("GET /stream HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    let mut revoked = Vec::new();
    for (port, request) in [(gw.https_port, request), (gw.tcp_port, "x".to_string())] {
        let _first = open(port, request.clone()).await;
        let (kind, stream) = open(port, request.clone()).await;
        assert_eq!(kind, rustls::HandshakeKind::Resumed);
        revoked.push(match port == gw.tcp_port {
            true => ("TCP tunnel", Live::Tunnel(Box::new(stream))),
            false => ("HTTPS response", Live::Http1(Box::new(stream))),
        });
    }
    assert!(all_open(&mut revoked).await);
    gw.write_client_cas(&[&old_ca, &new_ca]);
    let new = gw.client(&new_ca, &[]);
    eventually!(gw.https_ok(&new).await, "another CA trusted for HTTPS");
    eventually!(connect_and_use(&new, gw.tcp_port).await.is_ok(), "and TCP");
    assert!(all_open(&mut revoked).await);
    gw.write_client_cas(&[&new_ca]);
    eventually!(all_closed(&mut revoked).await, "revoked ones are closed");
}

#[tokio::test]
async fn connections_without_a_certificate_are_closed_once_one_is_required() {
    let ca = ClientCa::new();
    let gw = Gateway::start("required", "https", &ca).await;
    let with_certificate = gw.client(&ca, &[]);
    gw.use_live_backend(&with_certificate).await;
    let set_type = |name: &str| {
        gw.edit_dynamic_config(|dynamic| {
            for option in ["https", "tcp-only"] {
                dynamic["tls"]["options"][option]["clientAuth"]["clientAuthType"] = name.into();
            }
        });
    };
    let anonymous = build_tls_connector_trusting_pem(&gw.server_cert);
    set_type("VerifyClientCertIfGiven");
    eventually!(gw.https_ok(&anonymous).await, "HTTPS without certificate");
    eventually!(
        connect_and_use(&anonymous, gw.tcp_port).await.is_ok(),
        "TCP without certificate"
    );
    let http2 = {
        let mut config = (**anonymous.config()).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        TlsConnector::from(Arc::new(config))
    };
    let mut without = gw.open_live_with(&anonymous, &http2).await;
    let mut with = gw.open_live(&ca).await;
    assert!(all_open(&mut without).await && all_open(&mut with).await);

    set_type("RequireAndVerifyClientCert");
    eventually!(all_closed(&mut without).await, "those without are closed");
    assert!(all_open(&mut with).await);

    // Neither removing the host and route nor their client authentication revokes anything.
    gw.edit_dynamic_config(|dynamic| {
        dynamic["http"]["routers"] = serde_json::json!({});
        dynamic["tcp"]["routers"]["r"]["tls"] = serde_json::json!({});
    });
    let endpoints = || gw.handles.state_holder.load().config.endpoints.len();
    eventually!(endpoints() == 0, "router removed");
    tokio::time::sleep(POLL * 3).await;
    assert!(all_open(&mut with).await);
}

/// Forwards to a server, but stops what the client sends in the middle of its handshake: after the
/// server has answered to it.
struct Pause {
    addr: SocketAddr,
    paused: watch::Receiver<bool>,
    release: watch::Sender<bool>,
}

impl Pause {
    async fn until_released(
        answered: bool,
        paused: &watch::Sender<bool>,
        released: &mut watch::Receiver<bool>,
    ) {
        if answered && !*released.borrow() {
            let _ = paused.send(true);
            let _ = released.wait_for(|released| *released).await;
        }
    }

    async fn tcp(port: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (paused_tx, paused) = watch::channel(false);
        let (release, mut released) = watch::channel(false);
        tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            let server = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (mut from_client, mut to_client) = client.into_split();
            let (mut from_server, mut to_server) = server.into_split();
            let (answered_tx, answered) = watch::channel(false);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                while let Ok(n @ 1..) = from_server.read(&mut buf).await {
                    let _ = answered_tx.send(true);
                    if to_client.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            let mut buf = vec![0u8; 16 * 1024];
            while let Ok(n @ 1..) = from_client.read(&mut buf).await {
                let is_answered = *answered.borrow();
                Self::until_released(is_answered, &paused_tx, &mut released).await;
                if to_server.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Self {
            addr,
            paused,
            release,
        }
    }

    async fn udp(server: SocketAddr) -> Self {
        let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        back.connect(server).await.unwrap();
        let (paused_tx, paused) = watch::channel(false);
        let (release, mut released) = watch::channel(false);
        tokio::spawn(async move {
            let (mut to_server, mut to_client) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
            let mut client = None;
            // The first answer is a Retry, before the handshake starts for the server.
            let mut answers = 0;
            loop {
                tokio::select! {
                    Ok((n, from)) = front.recv_from(&mut to_server) => {
                        client = Some(from);
                        Self::until_released(answers >= 2, &paused_tx, &mut released).await;
                        let _ = back.send(&to_server[..n]).await;
                    }
                    Ok(n) = back.recv(&mut to_client) => {
                        answers += 1;
                        let _ = front.send_to(&to_client[..n], client.unwrap()).await;
                    }
                }
            }
        });
        Self {
            addr,
            paused,
            release,
        }
    }

    async fn is_paused(&mut self) {
        let paused = self.paused.wait_for(|paused| *paused);
        let paused = tokio::time::timeout(Duration::from_secs(10), paused).await;
        paused.expect("the client gets an answer").unwrap();
    }
}

/// How many TLS handshakes were completed.
fn handshakes(state: &ArcSwap<GatewayState>) -> u64 {
    let metrics = state.load().metrics.render_prometheus();
    let count = metrics
        .lines()
        .find_map(|line| line.strip_prefix("axle_tls_handshakes_total{result=\"ok\"} "));
    count.unwrap().parse().unwrap()
}

/// Start a handshake with each client, call `reload`, and let them finish. Tells whether each of the
/// connections can be used then.
async fn finish_after(
    state: &ArcSwap<GatewayState>,
    port: u16,
    clients: [&TlsConnector; 2],
    is_http: bool,
    reload: impl AsyncFnOnce(),
) -> [bool; 2] {
    let mut started = Vec::new();
    for client in clients {
        let mut pause = Pause::tcp(port).await;
        let (client, port) = (client.clone(), pause.addr.port());
        let connection = tokio::spawn(async move { connect(&client, port).await });
        pause.is_paused().await;
        started.push((pause, connection));
    }
    reload().await;
    let before = handshakes(state);
    let mut results = [false; 2];
    for ((pause, connection), is_usable) in started.into_iter().zip(&mut results) {
        let _ = pause.release.send(true);
        let Ok(mut stream) = connection.await.unwrap() else {
            continue;
        };
        *is_usable = match is_http {
            // Perhaps with 421, since the policy has changed.
            true => get(&mut stream).await.is_some(),
            false => {
                let sent = stream.write_all(b"x").await;
                sent.is_ok() && stream.read_u8().await.is_ok()
            }
        };
    }
    let completed = handshakes(state) - before;
    assert_eq!(completed, 2, "they were refused only after the handshake");
    results
}

#[tokio::test]
async fn certificates_revoked_during_the_handshake_are_not_accepted() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let both = format!("{}{}", old_ca.pem, new_ca.pem);
    let gw = Gateway::start("handshake", "https", &old_ca).await;
    let (old, new) = (gw.client(&old_ca, &[]), gw.client(&new_ca, &[]));
    for (ca, port, is_http) in [
        (&gw.http_ca, gw.https_port, true),
        (&gw.tcp_ca, gw.tcp_port, false),
    ] {
        let is_accepted = async |client: &TlsConnector| match is_http {
            true => gw.https_ok(client).await,
            false => connect_and_use(client, port).await.is_ok(),
        };
        std::fs::write(ca, &both).unwrap();
        eventually!(is_accepted(&new).await, "both are trusted");
        let state = &gw.handles.state_holder;
        let usable = finish_after(state, port, [&old, &new], is_http, async || {
            replace_file(ca, &new_ca.pem);
            eventually!(!is_accepted(&old).await, "one is revoked");
        });
        assert_eq!(usable.await, [false, true], "HTTP: {is_http}");
    }
}

#[tokio::test]
async fn certificates_revoked_during_the_http3_handshake_are_not_accepted() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("handshake_h3", "default", &old_ca).await;
    let (old, new) = (gw.client(&old_ca, &[]), gw.client(&new_ca, &[]));
    let addr = gw.serve_http3();
    let is_accepted = async |client: &TlsConnector| match Http3Client::connect(client, addr).await {
        Some(mut h3) => h3.get("/x").await.is_some(),
        None => false,
    };
    std::fs::write(&gw.http_ca, format!("{}{}", old_ca.pem, new_ca.pem)).unwrap();
    eventually!(is_accepted(&new).await, "both are trusted");
    let mut started = Vec::new();
    for client in [&old, &new] {
        let mut pause = Pause::udp(addr).await;
        let (client, addr) = (client.clone(), pause.addr);
        let connection = tokio::spawn(async move { Http3Client::connect(&client, addr).await });
        pause.is_paused().await;
        started.push((pause, connection));
    }
    replace_file(&gw.http_ca, &new_ca.pem);
    eventually!(!is_accepted(&old).await, "one is revoked");
    let before = handshakes(&gw.handles.state_holder);
    let mut usable = Vec::new();
    for (pause, connection) in started {
        let _ = pause.release.send(true);
        usable.push(match connection.await.unwrap() {
            Some(mut h3) => h3.get("/x").await.is_some(),
            None => false,
        });
    }
    assert_eq!(usable, [false, true]);
    let completed = handshakes(&gw.handles.state_holder) - before;
    assert_eq!(completed, 2, "it was refused only after the handshake");
}

/// A host uses its own options if it has any, or else those of the wildcard that matches it.
#[tokio::test]
async fn exact_and_wildcard_hosts_are_revoked_separately() {
    let (exact_ca, wildcard_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("wildcard", "https", &exact_ca).await;
    let wildcard_path = gw.dir.join("wildcard-ca.pem");
    std::fs::write(&wildcard_path, &wildcard_ca.pem).unwrap();
    gw.edit_dynamic_config(|dynamic| {
        dynamic["tls"]["options"]["wildcard"] = dynamic["tls"]["options"]["https"].clone();
        dynamic["tls"]["options"]["wildcard"]["clientAuth"]["caFiles"] =
            serde_json::json!([wildcard_path]);
        dynamic["http"]["routers"]["wildcard"] = serde_json::json!({
            "rule": "HostRegexp(`^[^.]+\\.example\\.com$`)", "service": "s", "priority": 1,
            "entryPoints": ["websecure"], "tls": { "options": "wildcard" }
        });
    });
    let (exact, wildcard) = (gw.client(&exact_ca, &[]), gw.client(&wildcard_ca, &[]));
    let open = async |client: &TlsConnector, host: &str| {
        let tcp = TcpStream::connect(("127.0.0.1", gw.https_port))
            .await
            .ok()?;
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
        // The certificate of the server is only for the exact host.
        let mut config = (**client.config()).clone();
        let any = Arc::new(crate::common::NoVerifyCertVerifier);
        config.dangerous().set_certificate_verifier(any);
        let mut stream = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .ok()?;
        let request = format!("GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.ok()?;
        stream.read_u8().await.ok()?;
        Some(stream)
    };
    const OTHER: &str = "other.example.com";
    // Hosts without options accept everyone.
    eventually!(open(&exact, OTHER).await.is_none(), "the wildcard applies");
    assert!(open(&wildcard, OTHER).await.is_some() && open(&wildcard, HOST).await.is_none());
    let is_closed = async |stream: &mut TlsStream<TcpStream>| {
        let mut buf = [0u8; 4096];
        loop {
            let read = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf));
            match read.await {
                Ok(Ok(1..)) => {}
                Ok(_) => return true,
                Err(_) => return false,
            }
        }
    };
    let mut at_exact = open(&exact, HOST).await.unwrap();
    let mut at_wildcard = open(&wildcard, OTHER).await.unwrap();

    let new_ca = ClientCa::new();
    std::fs::write(&wildcard_path, &new_ca.pem).unwrap();
    eventually!(
        is_closed(&mut at_wildcard).await,
        "only this one is revoked"
    );
    assert!(!is_closed(&mut at_exact).await);

    // Without the exact host, the wildcard applies to it.
    gw.edit_dynamic_config(|dynamic| {
        dynamic["http"]["routers"]
            .as_object_mut()
            .unwrap()
            .remove("r");
    });
    eventually!(
        is_closed(&mut at_exact).await,
        "it does not accept this one"
    );
    // Policies are set a moment before new connections use the configuration that belongs to them.
    let new = gw.client(&new_ca, &[]);
    eventually!(open(&new, HOST).await.is_some(), "it accepts this one");
}

struct Http3Client {
    requests: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _endpoint: quinn::Endpoint,
}

impl Http3Client {
    async fn connect(client: &TlsConnector, addr: SocketAddr) -> Option<Self> {
        let mut tls = (**client.config()).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls)));
        let connection = endpoint.connect(addr, HOST).unwrap().await.ok()?;
        let connection = h3_quinn::Connection::new(connection);
        let (mut driver, requests) = h3::client::new(connection).await.ok()?;
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        Some(Self {
            requests,
            _endpoint: endpoint,
        })
    }

    async fn get(&mut self, path: &str) -> Option<(StatusCode, H3Stream)> {
        let request = Request::get(format!("https://{HOST}{path}"));
        let request = request.body(()).unwrap();
        let mut stream = self.requests.send_request(request).await.ok()?;
        stream.finish().await.ok()?;
        let status = stream.recv_response().await.ok()?.status();
        Some((status, stream))
    }
}

#[tokio::test]
async fn rotated_client_ca_files_revoke_http3_connections() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("http3", "default", &old_ca).await;
    let (old, new) = (gw.client(&old_ca, &[]), gw.client(&new_ca, &[]));
    gw.use_live_backend(&old).await;
    let addr = gw.serve_http3();
    let accepts = async |client: &TlsConnector| match Http3Client::connect(client, addr).await {
        Some(mut h3) => {
            let answer = h3.get("/x").await;
            answer.is_some_and(|(status, _)| status == StatusCode::OK)
        }
        None => false,
    };
    let anonymous = build_tls_connector_trusting_pem(&gw.server_cert);
    assert!(!accepts(&anonymous).await && !accepts(&new).await);

    // Two streams on one connection, and one connection without anything in progress.
    let mut busy = Http3Client::connect(&old, addr).await.unwrap();
    let mut revoked = Vec::new();
    for _ in 0..2 {
        let (status, stream) = busy.get("/stream").await.unwrap();
        assert_eq!(status, StatusCode::OK);
        revoked.push(("HTTP/3 response", Live::Http3(Box::new(stream))));
    }
    let mut idle = Http3Client::connect(&old, addr).await.unwrap();
    assert!(idle.get("/x").await.is_some());

    gw.write_client_cas(&[&old_ca, &new_ca]);
    eventually!(accepts(&new).await, "another CA is trusted");
    assert!(accepts(&old).await);
    let mut kept = Http3Client::connect(&new, addr).await.unwrap();
    let (_, stream) = kept.get("/stream").await.unwrap();
    let mut kept = [("kept HTTP/3 response", Live::Http3(Box::new(stream)))];
    assert!(all_open(&mut revoked).await, "adding a CA changes nothing");

    gw.write_client_cas(&[&new_ca]);
    eventually!(!accepts(&old).await, "the removed CA is not trusted");
    eventually!(all_closed(&mut revoked).await, "open connections end");
    assert!(idle.get("/x").await.is_none());
    // New connections can be a moment behind the policy.
    eventually!(accepts(&new).await, "the other CA still is");
    assert!(all_open(&mut kept).await);
}

/// The same for `server.tls.client_auth` of a standalone gateway, which changes on `SIGHUP`.
#[tokio::test]
async fn standalone_reloads_close_connections_whose_client_certificate_is_not_accepted() {
    let (old_ca, new_ca) = (ClientCa::new(), ClientCa::new());
    let dir = std::env::temp_dir().join(format!("axle_ca_standalone_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let (server_cert, server_key) = generate_self_signed_pem_pair(HOST);
    std::fs::write(path("server.crt"), &server_cert).unwrap();
    std::fs::write(path("server.key"), server_key).unwrap();
    let (backend, _open) = spawn_live_backend().await;
    let config = || {
        let yaml = format!(
            r#"
version: 1
server:
  listen: "127.0.0.1:0"
  tls:
    cert_path: "{}"
    key_path: "{}"
    client_auth: {{ mode: required, ca_file: "{}", crl_file: "{}" }}
endpoints:
  - path: "/"
    path_type: prefix
    output_encoding: no-op
    backends: [{{ hosts: ["http://{backend}"] }}]
"#,
            path("server.crt"),
            path("server.key"),
            path("ca.pem"),
            path("crl.pem")
        );
        axle::config::GatewayConfig::from_yaml_str(&yaml).unwrap()
    };
    std::fs::write(path("ca.pem"), format!("{}{}", old_ca.pem, new_ca.pem)).unwrap();
    let write_crls = |revoked: Option<rcgen::SerialNumber>| {
        let crl = |ca: &ClientCa, revoked: Option<rcgen::SerialNumber>| {
            let revoked = revoked.map(|serial_number| rcgen::RevokedCertParams {
                serial_number,
                revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                reason_code: None,
                invalidity_date: None,
            });
            let params = rcgen::CertificateRevocationListParams {
                this_update: rcgen::date_time_ymd(2020, 1, 1),
                next_update: rcgen::date_time_ymd(4000, 1, 1),
                crl_number: 1.into(),
                issuing_distribution_point: None,
                revoked_certs: revoked.into_iter().collect(),
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            };
            params.signed_by(&ca.issuer).unwrap().pem().unwrap()
        };
        let crls = crl(&old_ca, None) + &crl(&new_ca, revoked);
        std::fs::write(path("crl.pem"), crls).unwrap();
    };
    write_crls(None);
    let initial = config();
    let acceptor = axle::tls::build_tls_acceptor(initial.server.tls.as_ref().unwrap()).unwrap();
    let tls = Arc::new(ArcSwap::from_pointee(Some(acceptor)));
    let state = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&initial).unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (_stop, mut stopped) = watch::channel(false);
    let server = serve_with_listener_and_tls_holder(
        listener,
        Arc::clone(&state),
        Arc::clone(&tls),
        async move {
            let _ = stopped.changed().await;
        },
    );
    tokio::spawn(server);

    let open = async |ca: &ClientCa, serial: u64| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["client.local".into()]).unwrap();
        params.serial_number = Some(serial.into());
        let cert = params.signed_by(&key, &ca.issuer).unwrap().pem();
        let key = key.serialize_pem();
        let client = build_tls_connector_with_client_cert(&server_cert, &cert, &key, vec![]);
        let mut stream = connect(&client, port).await.unwrap();
        let request = format!("GET /stream HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        Live::Http1(Box::new(stream))
    };
    let mut revoked = [("revoked", open(&old_ca, 1).await)];
    let mut listed = [("listed in the CRL", open(&new_ca, 2).await)];
    let mut kept = [("kept", open(&new_ca, 3).await)];
    assert!(all_open(&mut revoked).await && all_open(&mut kept).await);

    std::fs::write(path("ca.pem"), &new_ca.pem).unwrap();
    axle::server::reload_state_from_config_with_tls(&state, Some(&tls), &config()).unwrap();
    eventually!(all_closed(&mut revoked).await, "revoked ones are closed");
    assert!(all_open(&mut listed).await && all_open(&mut kept).await);

    // The same for one that is revoked during the handshake.
    let connector = |ca: &ClientCa, serial: u64| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["client.local".into()]).unwrap();
        params.serial_number = Some(serial.into());
        let cert = params.signed_by(&key, &ca.issuer).unwrap().pem();
        build_tls_connector_with_client_cert(&server_cert, &cert, &key.serialize_pem(), vec![])
    };
    let clients = [&connector(&new_ca, 2), &connector(&new_ca, 3)];
    let usable = finish_after(&state, port, clients, true, async || {
        write_crls(Some(2.into()));
        axle::server::reload_state_from_config_with_tls(&state, Some(&tls), &config()).unwrap();
    });
    assert_eq!(usable.await, [false, true]);
    axle::server::reload_state_from_config_with_tls(&state, Some(&tls), &config()).unwrap();
    eventually!(all_closed(&mut listed).await, "so are those in the CRL");
    assert!(all_open(&mut kept).await);
    let _ = std::fs::remove_dir_all(dir);
}

/// Accepts only clients with a certificate from `ca`. Answers one HTTP request or TCP message per
/// connection with the common name in it.
async fn spawn_mtls_upstream(cert: &str, key: &str, ca: &ClientCa) -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let mut roots = rustls::RootCertStore::empty();
    let ca = CertificateDer::from_pem_slice(ca.pem.as_bytes()).unwrap();
    roots.add(ca).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots));
    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier.build().unwrap())
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut stream = acceptor.accept(stream).await.ok()?;
                let der = stream.get_ref().1.peer_certificates()?[0].to_vec();
                let name = ["old", "new"].into_iter().find(|name| {
                    let name = format!("client-{name}");
                    der.windows(name.len()).any(|part| part == name.as_bytes())
                })?;
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.ok()?;
                let answer = if buf[..n].starts_with(b"GET ") {
                    format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\n{name}"
                    )
                } else {
                    name.to_string()
                };
                stream.write_all(answer.as_bytes()).await.ok()?;
                stream.shutdown().await.ok()
            });
        }
    });
    addr
}

#[tokio::test]
async fn upstream_client_certificates_stay_in_use_while_their_files_are_replaced() {
    let (client_ca, upstream_ca) = (ClientCa::new(), ClientCa::new());
    let gw = Gateway::start("kept_identity", "https", &client_ca).await;
    let client = gw.client(&client_ca, &[]);
    let identity = |name: &str| {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![format!("client-{name}")]).unwrap();
        let cert = params.signed_by(&key, &upstream_ca.issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    };
    let (old, new) = (identity("old"), identity("new"));
    let paths = [gw.dir.join("up.crt"), gw.dir.join("up.key")];
    std::fs::write(&paths[0], &old.0).unwrap();
    std::fs::write(&paths[1], &old.1).unwrap();
    let (cert, key) = generate_self_signed_pem_pair("up.example.com");
    let root = gw.dir.join("up-root.pem");
    std::fs::write(&root, &cert).unwrap();
    let upstream = spawn_mtls_upstream(&cert, &key, &upstream_ca).await;
    gw.edit_dynamic_config(|dynamic| {
        let tls = serde_json::json!({
            "serverName": "up.example.com",
            "rootCAs": [root],
            "certificates": [{ "certFile": paths[0], "keyFile": paths[1] }]
        });
        dynamic["http"]["serversTransports"] = serde_json::json!({ "up": tls });
        dynamic["tcp"]["serversTransports"] = serde_json::json!({ "up": { "tls": tls } });
        dynamic["http"]["services"]["s"]["loadBalancer"] = serde_json::json!({
            "serversTransport": "up",
            "servers": [{ "url": format!("https://{upstream}") }]
        });
        dynamic["tcp"]["services"]["s"]["loadBalancer"] = serde_json::json!({
            "serversTransport": "up",
            "servers": [{ "address": upstream.to_string(), "tls": true }]
        });
    });
    // Which certificate the upstream server sees, over HTTP and TCP.
    let used = async || {
        let mut answers = Vec::new();
        for (port, request) in [
            (
                gw.https_port,
                format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"),
            ),
            (gw.tcp_port, "x".to_string()),
        ] {
            let mut stream = connect(&client, port).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            let _ = stream.read_to_end(&mut answer).await;
            let answer = String::from_utf8_lossy(&answer).into_owned();
            let name = ["old", "new"]
                .into_iter()
                .find(|name| answer.ends_with(name));
            answers.push(name);
        }
        answers
    };
    eventually!(used().await == [Some("old"); 2], "certificate in use");

    // The marker shows when a reload has read the files.
    let endpoints = || gw.handles.state_holder.load().config.endpoints.len();
    for (step, contents) in [("other key", Some(&new.1)), ("missing key", None)] {
        match contents {
            Some(contents) => std::fs::write(&paths[1], contents).unwrap(),
            None => std::fs::remove_file(&paths[1]).unwrap(),
        }
        let before = endpoints();
        gw.edit_dynamic_config(|dynamic| {
            dynamic["http"]["routers"][step] = serde_json::json!({
                "rule": "Host(`marker.example.com`)", "service": "s", "entryPoints": ["web"]
            });
        });
        eventually!(endpoints() == before + 1, "reload applied");
        assert_eq!(used().await, [Some("old"); 2], "{step}");
    }

    // No reload besides the one for these files is needed.
    std::fs::write(&paths[0], &new.0).unwrap();
    std::fs::write(&paths[1], &new.1).unwrap();
    eventually!(used().await == [Some("new"); 2], "new certificate in use");

    // Once the configuration has done without the certificate, it is not there to go on with.
    let set_certificates = |certificates: serde_json::Value| {
        gw.edit_dynamic_config(|dynamic| {
            dynamic["http"]["serversTransports"]["up"]["certificates"] = certificates.clone();
            dynamic["tcp"]["serversTransports"]["up"]["tls"]["certificates"] = certificates;
        });
    };
    let status = async || {
        let mut stream = connect(&client, gw.https_port).await.unwrap();
        get(&mut stream).await.unwrap_or_default()
    };
    set_certificates(serde_json::json!([]));
    eventually!(status().await.contains("502"), "refused by the upstream");
    std::fs::write(&paths[1], &old.1).unwrap();
    set_certificates(serde_json::json!([{ "certFile": paths[0], "keyFile": paths[1] }]));
    eventually!(status().await.contains("503"), "there is no usable one");
}
